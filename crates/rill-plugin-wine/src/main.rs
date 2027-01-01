//! Out-of-process Wine runtime plugin for Rill Bridge.
//!
//! Serves `RuntimeCore` and `InspectorService` over a Unix domain socket.
//! `Launch` returns a declarative `LaunchPlan` describing the Wine invocation;
//! the host validates permissions and spawns the app in its own systemd scope
//! so killing this plugin never kills a running Windows application.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use clap::Parser;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use tracing_subscriber::EnvFilter;

use rill_bridge_api::RuntimeAdapter;
use rill_bridge_proto::v1::inspector_service_server::{InspectorService, InspectorServiceServer};
use rill_bridge_proto::v1::runtime_core_server::{RuntimeCore, RuntimeCoreServer};
use rill_bridge_proto::v1::{
    Capability, HandshakeRequest, HandshakeResponse, HealthRequest, HealthResponse, InspectRequest,
    InspectResponse, JobHandle, JobState, LaunchPlan, LaunchPlanMount, LaunchRequest,
    LaunchResponse, ListSessionsRequest, ListSessionsResponse, Permission, ReattachRequest,
    ReattachResponse, SessionInfo, SessionState, StopRequest, StopResponse,
};
use rill_bridge_proto::{
    PROTOCOL_VERSION_CURRENT, PROTOCOL_VERSION_MIN_SUPPORTED, negotiate_protocol_version,
};
use rill_bridge_wine::{WineConfig, WineRuntime, resolve_executable};

#[derive(Debug, Parser)]
#[command(name = "rill-plugin-wine", version)]
struct Args {
    #[arg(long)]
    socket: PathBuf,

    #[arg(long, env = "RILL_BRIDGE_WINE_RUNNER", default_value = "wine")]
    wine_runner: PathBuf,
}

#[derive(Clone)]
struct WinePlugin {
    runner_path: PathBuf,
    runtime: Arc<WineRuntime>,
    sessions: Arc<Mutex<HashMap<String, SessionInfo>>>,
}

impl WinePlugin {
    fn new(runner_path: PathBuf) -> Self {
        let cfg = WineConfig::new("/tmp/rill-plugin-wine-unused").with_runner_path(&runner_path);
        Self {
            runner_path,
            runtime: Arc::new(WineRuntime::new(cfg)),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[tonic::async_trait]
impl RuntimeCore for WinePlugin {
    async fn handshake(
        &self,
        request: Request<HandshakeRequest>,
    ) -> Result<Response<HandshakeResponse>, Status> {
        let range = request
            .into_inner()
            .host_protocol_range
            .ok_or_else(|| Status::invalid_argument("host_protocol_range is required"))?;

        let negotiated = negotiate_protocol_version(
            range.min,
            range.max,
            PROTOCOL_VERSION_MIN_SUPPORTED,
            PROTOCOL_VERSION_CURRENT,
        )
        .ok_or_else(|| Status::failed_precondition("incompatible protocol range"))?;

        Ok(Response::new(HandshakeResponse {
            plugin_id: "wine".to_owned(),
            plugin_version: env!("CARGO_PKG_VERSION").to_owned(),
            negotiated_protocol_version: negotiated,
            capabilities: vec![Capability::Core as i32, Capability::Inspect as i32],
            permissions: vec![
                Permission::Network as i32,
                Permission::Audio as i32,
                Permission::DisplayX11 as i32,
                Permission::DisplayWayland as i32,
                Permission::SystemdScope as i32,
            ],
            protocol_features: vec!["launch_plan".to_owned()],
        }))
    }

    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        let avail = self.runtime.availability();
        let active_sessions = self.sessions.lock().expect("sessions mutex poisoned").len() as u32;
        Ok(Response::new(HealthResponse {
            healthy: true,
            message: if avail.available {
                format!("wine available ({})", avail.version.unwrap_or_default())
            } else {
                "wine plugin healthy (wine binary not present on host)".to_owned()
            },
            active_sessions,
            active_jobs: 0,
        }))
    }

    async fn launch(
        &self,
        request: Request<LaunchRequest>,
    ) -> Result<Response<LaunchResponse>, Status> {
        let req = request.into_inner();
        let mut env = req.env;
        if !req.runtime_env_path.is_empty() {
            env.insert("WINEPREFIX".to_owned(), req.runtime_env_path.clone());
        }
        env.entry("WINEDEBUG".to_owned())
            .or_insert_with(|| "-all".to_owned());
        // Avoid blocking on Mono/Gecko download prompts when running without network.
        env.entry("WINEDLLOVERRIDES".to_owned())
            .or_insert_with(|| "mscoree,mshtml=".to_owned());

        let mut args = vec![req.executable_path.clone()];
        args.extend(req.args);

        let mut mounts = Vec::new();
        if !req.runtime_env_path.is_empty() {
            mounts.push(LaunchPlanMount {
                host_path: req.runtime_env_path.clone(),
                target_path: req.runtime_env_path,
                read_only: false,
            });
        }

        let resolved_runner = resolve_executable(&self.runner_path).ok_or_else(|| {
            Status::failed_precondition(format!(
                "Wine executable '{}' not found in PATH",
                self.runner_path.display()
            ))
        })?;

        let plan = LaunchPlan {
            command: resolved_runner.to_string_lossy().into_owned(),
            args,
            env,
            working_dir: req.working_dir,
            mounts,
            requested_permissions: vec![
                Permission::Audio as i32,
                Permission::DisplayWayland as i32,
                Permission::SystemdScope as i32,
            ],
        };

        let session = SessionInfo {
            session_id: req.session_id.clone(),
            app_id: req.app_id,
            runtime_id: "wine".to_owned(),
            unit_name: format!("rill-app-{}.scope", req.session_id),
            pid: 0,
            state: SessionState::Starting as i32,
            started_at_unix_ms: Utc::now().timestamp_millis(),
            ended_at_unix_ms: 0,
            exit_code: 0,
            has_exit_code: false,
        };
        self.sessions
            .lock()
            .expect("sessions mutex poisoned")
            .insert(req.session_id, session.clone());

        Ok(Response::new(LaunchResponse {
            plan: Some(plan),
            job: Some(JobHandle {
                job_id: "plan-ready".to_owned(),
                state: JobState::Succeeded as i32,
            }),
            session: Some(session),
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<StopResponse>, Status> {
        let session_id = request.into_inner().session_id;
        let mut sessions = self.sessions.lock().expect("sessions mutex poisoned");
        let s = sessions
            .get_mut(&session_id)
            .ok_or_else(|| Status::not_found(format!("session '{session_id}' not found")))?;
        s.state = SessionState::Stopped as i32;
        s.ended_at_unix_ms = Utc::now().timestamp_millis();
        Ok(Response::new(StopResponse {
            stopped: true,
            session: Some(s.clone()),
        }))
    }

    async fn list_sessions(
        &self,
        _request: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let sessions = self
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

        // The host owns the PID/scope outside bwrap --unshare-pid and verifies liveness
        // before calling Reattach; this plugin records the host-attested session.
        let session = SessionInfo {
            session_id: req.session_id.clone(),
            app_id: req.app_id,
            runtime_id: "wine".to_owned(),
            unit_name: req.unit_name,
            pid: req.pid,
            state: SessionState::Running as i32,
            started_at_unix_ms: Utc::now().timestamp_millis(),
            ended_at_unix_ms: 0,
            exit_code: 0,
            has_exit_code: false,
        };
        self.sessions
            .lock()
            .expect("sessions mutex poisoned")
            .insert(req.session_id, session.clone());

        Ok(Response::new(ReattachResponse {
            attached: true,
            session: Some(session),
            message: "reattached to live Wine session".to_owned(),
        }))
    }
}

#[tonic::async_trait]
impl InspectorService for WinePlugin {
    async fn inspect(
        &self,
        request: Request<InspectRequest>,
    ) -> Result<Response<InspectResponse>, Status> {
        let path = PathBuf::from(request.into_inner().path);
        let report = self
            .runtime
            .inspect(&path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        Ok(Response::new(InspectResponse {
            kind: report.kind.to_string(),
            architecture: report.architecture.to_string(),
            suggested_id: report.suggested_id.unwrap_or_default(),
            suggested_name: report.suggested_name.unwrap_or_default(),
            file_size: report.file_size,
            subsystem: report.subsystem.unwrap_or_default(),
            is_dll: report.is_dll,
            is_64bit: report.is_64bit,
            details: report.details.into_iter().collect(),
            warnings: report.warnings,
        }))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    if let Some(parent) = args.socket.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if args.socket.exists() {
        fs::remove_file(&args.socket)?;
    }

    let listener = UnixListener::bind(&args.socket)?;
    fs::set_permissions(&args.socket, fs::Permissions::from_mode(0o600))?;
    let incoming = UnixListenerStream::new(listener);

    let plugin = WinePlugin::new(args.wine_runner);
    let result = Server::builder()
        .add_service(RuntimeCoreServer::new(plugin.clone()))
        .add_service(InspectorServiceServer::new(plugin))
        .serve_with_incoming_shutdown(incoming, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;

    let _ = fs::remove_file(&args.socket);
    result?;
    Ok(())
}
