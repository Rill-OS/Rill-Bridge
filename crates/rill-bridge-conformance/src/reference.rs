//! Minimal reference gRPC-over-UDS plugin implementing `RuntimeCore` and `JobService`.
//!
//! Demonstrates:
//! - Protocol version negotiation
//! - Non-blocking per-job progress/log streaming with `broadcast` + `CancellationToken`
//! - Short-lived mutexes (never held across `.await`)
//! - Session tracking, `Reattach`, and graceful/forced `Stop`

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Utc;
use tokio::net::UnixListener;
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_stream::wrappers::{BroadcastStream, UnixListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use rill_bridge_proto::negotiate_protocol_version;
use rill_bridge_proto::v1::job_service_server::{JobService, JobServiceServer};
use rill_bridge_proto::v1::runtime_core_server::{RuntimeCore, RuntimeCoreServer};
use rill_bridge_proto::v1::{
    CancelJobRequest, CancelJobResponse, Capability, GetJobRequest, HandshakeRequest,
    HandshakeResponse, HealthRequest, HealthResponse, JobEvent, JobHandle, JobInfo, JobState,
    LaunchPlan, LaunchRequest, LaunchResponse, ListSessionsRequest, ListSessionsResponse, LogLevel,
    Permission, ReattachRequest, ReattachResponse, SessionInfo, SessionState, StopRequest,
    StopResponse, WatchJobRequest,
};

pub const REFERENCE_PLUGIN_ID: &str = "reference";
pub const REFERENCE_PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The reference plugin deliberately implements v1 only so conformance tests continuously
/// prove that a v2-capable host (`[1, 2]`) stays backward-compatible with v1 plugins.
pub const REFERENCE_PLUGIN_MIN_PROTOCOL: u32 = 1;
pub const REFERENCE_PLUGIN_MAX_PROTOCOL: u32 = 1;

/// Sentinel CLI argument telling the reference plugin to simulate a slow launch
/// so conformance tests can exercise cancellation without global blocking.
pub const SLOW_LAUNCH_ARG: &str = "--rill-conformance-slow-launch";

struct JobEntry {
    info: JobInfo,
    events_tx: broadcast::Sender<JobEvent>,
    cancel: CancellationToken,
    history: Vec<JobEvent>,
}

#[derive(Default)]
struct PluginState {
    next_job_seq: AtomicU64,
    jobs: Mutex<HashMap<String, JobEntry>>,
    sessions: Mutex<HashMap<String, SessionInfo>>,
}

impl PluginState {
    fn next_job_id(&self) -> String {
        let n = self.next_job_seq.fetch_add(1, Ordering::Relaxed) + 1;
        format!("ref-job-{n}")
    }

    fn record_event(&self, job_id: &str, event: JobEvent) {
        let tx = {
            let mut jobs = self.jobs.lock().expect("jobs mutex poisoned");
            let Some(entry) = jobs.get_mut(job_id) else {
                return;
            };
            entry.info.state = event.state;
            entry.info.progress_percent = event.progress_percent;
            entry.info.message = event.message.clone();
            entry.info.updated_at_unix_ms = event.timestamp_unix_ms;
            entry.history.push(event.clone());
            entry.events_tx.clone()
        };
        let _ = tx.send(event);
    }
}

#[derive(Clone, Default)]
pub struct ReferencePlugin {
    state: Arc<PluginState>,
}

impl ReferencePlugin {
    pub fn new() -> Self {
        Self::default()
    }
}

fn now_ms() -> i64 {
    Utc::now().timestamp_millis()
}

fn is_terminal_job_state(state: i32) -> bool {
    matches!(
        JobState::try_from(state).ok(),
        Some(
            JobState::Succeeded
                | JobState::Failed
                | JobState::Cancelled
                | JobState::DeadlineExceeded
        )
    )
}

#[tonic::async_trait]
impl RuntimeCore for ReferencePlugin {
    async fn handshake(
        &self,
        request: Request<HandshakeRequest>,
    ) -> Result<Response<HandshakeResponse>, Status> {
        let req = request.into_inner();
        let range = req
            .host_protocol_range
            .ok_or_else(|| Status::invalid_argument("host_protocol_range is required"))?;

        let negotiated = negotiate_protocol_version(
            range.min,
            range.max,
            REFERENCE_PLUGIN_MIN_PROTOCOL,
            REFERENCE_PLUGIN_MAX_PROTOCOL,
        )
        .ok_or_else(|| {
            Status::failed_precondition(format!(
                "incompatible protocol range: host [{}, {}], plugin [{}, {}]",
                range.min, range.max, REFERENCE_PLUGIN_MIN_PROTOCOL, REFERENCE_PLUGIN_MAX_PROTOCOL
            ))
        })?;

        Ok(Response::new(HandshakeResponse {
            plugin_id: REFERENCE_PLUGIN_ID.to_owned(),
            plugin_version: REFERENCE_PLUGIN_VERSION.to_owned(),
            negotiated_protocol_version: negotiated,
            capabilities: vec![Capability::Core as i32],
            permissions: vec![Permission::SystemdScope as i32],
            protocol_features: vec!["launch_plan".to_owned()],
        }))
    }

    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let active_sessions = self
            .state
            .sessions
            .lock()
            .expect("sessions mutex poisoned")
            .values()
            .filter(|s| s.state == SessionState::Running as i32)
            .count() as u32;
        let active_jobs = self
            .state
            .jobs
            .lock()
            .expect("jobs mutex poisoned")
            .values()
            .filter(|j| !is_terminal_job_state(j.info.state))
            .count() as u32;

        Ok(Response::new(HealthResponse {
            healthy: true,
            message: "reference plugin healthy".to_owned(),
            active_sessions,
            active_jobs,
        }))
    }

    async fn launch(
        &self,
        request: Request<LaunchRequest>,
    ) -> Result<Response<LaunchResponse>, Status> {
        let req = request.into_inner();
        if req.session_id.trim().is_empty() || req.app_id.trim().is_empty() {
            return Err(Status::invalid_argument(
                "session_id and app_id are required",
            ));
        }

        let job_id = self.state.next_job_id();
        let created_at = now_ms();
        let slow = req.args.iter().any(|a| a == SLOW_LAUNCH_ARG);

        let session = SessionInfo {
            session_id: req.session_id.clone(),
            app_id: req.app_id.clone(),
            runtime_id: REFERENCE_PLUGIN_ID.to_owned(),
            unit_name: format!("rill-app-{}.scope", req.session_id),
            pid: std::process::id(),
            state: SessionState::Starting as i32,
            started_at_unix_ms: created_at,
            ended_at_unix_ms: 0,
            exit_code: 0,
            has_exit_code: false,
        };

        let (events_tx, _) = broadcast::channel(32);
        let cancel = CancellationToken::new();
        let initial_event = JobEvent {
            job_id: job_id.clone(),
            state: JobState::Queued as i32,
            progress_percent: 0,
            log_level: LogLevel::Info as i32,
            message: "launch queued".to_owned(),
            timestamp_unix_ms: created_at,
            error: None,
        };

        {
            let mut jobs = self.state.jobs.lock().expect("jobs mutex poisoned");
            jobs.insert(
                job_id.clone(),
                JobEntry {
                    info: JobInfo {
                        job_id: job_id.clone(),
                        operation: "launch".to_owned(),
                        state: JobState::Queued as i32,
                        progress_percent: 0,
                        message: "launch queued".to_owned(),
                        error: None,
                        created_at_unix_ms: created_at,
                        updated_at_unix_ms: created_at,
                        deadline_unix_ms: req.deadline_unix_ms,
                    },
                    events_tx,
                    cancel: cancel.clone(),
                    history: vec![initial_event],
                },
            );
        }

        {
            let mut sessions = self.state.sessions.lock().expect("sessions mutex poisoned");
            sessions.insert(req.session_id.clone(), session.clone());
        }

        // Run launch work in its own task so slow operations never hold any global lock.
        let state = self.state.clone();
        let session_id = req.session_id.clone();
        let spawned_job_id = job_id.clone();
        tokio::spawn(async move {
            let steps: &[(u32, &str, u64)] = if slow {
                &[
                    (20, "preparing environment (slow)", 2_000),
                    (60, "starting application (slow)", 2_000),
                ]
            } else {
                &[
                    (25, "preparing environment", 10),
                    (75, "starting application", 10),
                ]
            };

            for &(progress, msg, delay_ms) in steps {
                state.record_event(
                    &spawned_job_id,
                    JobEvent {
                        job_id: spawned_job_id.clone(),
                        state: JobState::Running as i32,
                        progress_percent: progress,
                        log_level: LogLevel::Info as i32,
                        message: msg.to_owned(),
                        timestamp_unix_ms: now_ms(),
                        error: None,
                    },
                );

                tokio::select! {
                    _ = cancel.cancelled() => {
                        state.record_event(
                            &spawned_job_id,
                            JobEvent {
                                job_id: spawned_job_id.clone(),
                                state: JobState::Cancelled as i32,
                                progress_percent: progress,
                                log_level: LogLevel::Warn as i32,
                                message: "launch cancelled".to_owned(),
                                timestamp_unix_ms: now_ms(),
                                error: None,
                            },
                        );
                        let mut sessions = state.sessions.lock().expect("sessions mutex poisoned");
                        if let Some(s) = sessions.get_mut(&session_id) {
                            s.state = SessionState::Stopped as i32;
                            s.ended_at_unix_ms = now_ms();
                        }
                        return;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                }
            }

            {
                let mut sessions = state.sessions.lock().expect("sessions mutex poisoned");
                if let Some(s) = sessions.get_mut(&session_id) {
                    s.state = SessionState::Running as i32;
                }
            }

            state.record_event(
                &spawned_job_id,
                JobEvent {
                    job_id: spawned_job_id.clone(),
                    state: JobState::Succeeded as i32,
                    progress_percent: 100,
                    log_level: LogLevel::Info as i32,
                    message: "application running".to_owned(),
                    timestamp_unix_ms: now_ms(),
                    error: None,
                },
            );
        });

        let plan = LaunchPlan {
            command: req.executable_path.clone(),
            args: req.args.clone(),
            env: req.env.clone(),
            working_dir: req.working_dir.clone(),
            mounts: Vec::new(),
            requested_permissions: vec![Permission::SystemdScope as i32],
        };

        Ok(Response::new(LaunchResponse {
            plan: Some(plan),
            job: Some(JobHandle {
                job_id,
                state: JobState::Queued as i32,
            }),
            session: Some(session),
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<StopResponse>, Status> {
        let req = request.into_inner();
        let mut sessions = self.state.sessions.lock().expect("sessions mutex poisoned");
        let session = sessions
            .get_mut(&req.session_id)
            .ok_or_else(|| Status::not_found(format!("session '{}' not found", req.session_id)))?;
        session.state = SessionState::Stopped as i32;
        session.ended_at_unix_ms = now_ms();
        session.exit_code = 0;
        session.has_exit_code = true;
        Ok(Response::new(StopResponse {
            stopped: true,
            session: Some(session.clone()),
        }))
    }

    async fn list_sessions(
        &self,
        _request: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let sessions = self
            .state
            .sessions
            .lock()
            .expect("sessions mutex poisoned")
            .values()
            .cloned()
            .collect();
        Ok(Response::new(ListSessionsResponse { sessions }))
    }

    async fn reattach(
        &self,
        request: Request<ReattachRequest>,
    ) -> Result<Response<ReattachResponse>, Status> {
        let req = request.into_inner();
        if req.session_id.trim().is_empty() || req.app_id.trim().is_empty() {
            return Err(Status::invalid_argument(
                "session_id and app_id are required",
            ));
        }

        // Verify the reported host PID exists in /proc rather than blindly claiming attached.
        let pid_alive = req.pid > 0 && Path::new(&format!("/proc/{}", req.pid)).exists();
        if !pid_alive {
            return Ok(Response::new(ReattachResponse {
                attached: false,
                session: None,
                message: format!("pid {} is not alive; cannot reattach", req.pid),
            }));
        }

        let session = SessionInfo {
            session_id: req.session_id.clone(),
            app_id: req.app_id,
            runtime_id: REFERENCE_PLUGIN_ID.to_owned(),
            unit_name: req.unit_name,
            pid: req.pid,
            state: SessionState::Running as i32,
            started_at_unix_ms: now_ms(),
            ended_at_unix_ms: 0,
            exit_code: 0,
            has_exit_code: false,
        };

        self.state
            .sessions
            .lock()
            .expect("sessions mutex poisoned")
            .insert(req.session_id, session.clone());

        Ok(Response::new(ReattachResponse {
            attached: true,
            session: Some(session),
            message: "reattached to host-owned session".to_owned(),
        }))
    }
}

#[tonic::async_trait]
impl JobService for ReferencePlugin {
    type WatchJobStream = Pin<Box<dyn Stream<Item = Result<JobEvent, Status>> + Send>>;

    async fn get_job(&self, request: Request<GetJobRequest>) -> Result<Response<JobInfo>, Status> {
        let job_id = request.into_inner().job_id;
        let jobs = self.state.jobs.lock().expect("jobs mutex poisoned");
        let entry = jobs
            .get(&job_id)
            .ok_or_else(|| Status::not_found(format!("job '{job_id}' not found")))?;
        Ok(Response::new(entry.info.clone()))
    }

    async fn watch_job(
        &self,
        request: Request<WatchJobRequest>,
    ) -> Result<Response<Self::WatchJobStream>, Status> {
        let job_id = request.into_inner().job_id;
        let (history, rx, already_done) = {
            let jobs = self.state.jobs.lock().expect("jobs mutex poisoned");
            let entry = jobs
                .get(&job_id)
                .ok_or_else(|| Status::not_found(format!("job '{job_id}' not found")))?;
            (
                entry.history.clone(),
                entry.events_tx.subscribe(),
                is_terminal_job_state(entry.info.state),
            )
        };

        let history_stream = tokio_stream::iter(history.into_iter().map(Ok));
        if already_done {
            return Ok(Response::new(Box::pin(history_stream)));
        }

        let live_stream =
            tokio_stream::StreamExt::filter_map(BroadcastStream::new(rx), |item| item.ok().map(Ok));
        let combined = tokio_stream::StreamExt::chain(history_stream, live_stream);
        let bounded = tokio_stream::StreamExt::take_while(combined, |item| match item {
            Ok(ev) => !is_terminal_job_state(ev.state) || ev.state != JobState::Unspecified as i32,
            Err(_) => false,
        });

        // Stop emitting right after the first terminal event so clients complete cleanly.
        let stream = async_stream_free_terminal_stream(bounded);
        Ok(Response::new(Box::pin(stream)))
    }

    async fn cancel_job(
        &self,
        request: Request<CancelJobRequest>,
    ) -> Result<Response<CancelJobResponse>, Status> {
        let job_id = request.into_inner().job_id;
        let (cancel, state) = {
            let jobs = self.state.jobs.lock().expect("jobs mutex poisoned");
            let entry = jobs
                .get(&job_id)
                .ok_or_else(|| Status::not_found(format!("job '{job_id}' not found")))?;
            (entry.cancel.clone(), entry.info.state)
        };

        if is_terminal_job_state(state) {
            return Ok(Response::new(CancelJobResponse {
                cancellation_requested: false,
                current_state: state,
            }));
        }

        cancel.cancel();
        Ok(Response::new(CancelJobResponse {
            cancellation_requested: true,
            current_state: state,
        }))
    }
}

fn async_stream_free_terminal_stream<S>(inner: S) -> impl Stream<Item = Result<JobEvent, Status>>
where
    S: Stream<Item = Result<JobEvent, Status>> + Send + 'static,
{
    let mut done = false;
    let mut pinned = Box::pin(inner);
    futures_poll_stream(move |cx| {
        if done {
            return std::task::Poll::Ready(None);
        }
        match pinned.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(ev))) => {
                if is_terminal_job_state(ev.state) {
                    done = true;
                }
                std::task::Poll::Ready(Some(Ok(ev)))
            }
            other => other,
        }
    })
}

fn futures_poll_stream<F, T>(f: F) -> impl Stream<Item = T>
where
    F: FnMut(&mut std::task::Context<'_>) -> std::task::Poll<Option<T>> + Unpin,
{
    struct PollFn<F>(F);
    impl<F, T> Stream for PollFn<F>
    where
        F: FnMut(&mut std::task::Context<'_>) -> std::task::Poll<Option<T>> + Unpin,
    {
        type Item = T;
        fn poll_next(
            self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            (self.get_mut().0)(cx)
        }
    }
    PollFn(f)
}

/// Binds a Unix domain socket with restrictive permissions (`0700` dir, `0600` socket)
/// and serves the reference plugin until `shutdown` resolves.
pub async fn serve_unix_socket<F>(
    socket_path: &Path,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send,
{
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if socket_path.exists() {
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    let incoming = UnixListenerStream::new(listener);

    let plugin = ReferencePlugin::new();
    let result = Server::builder()
        .add_service(RuntimeCoreServer::new(plugin.clone()))
        .add_service(JobServiceServer::new(plugin))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;

    let _ = fs::remove_file(socket_path);
    result?;
    Ok(())
}
