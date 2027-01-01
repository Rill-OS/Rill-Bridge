//! Reference gRPC-over-UDS plugin and reusable conformance test suite for Rill Bridge.
//!
//! Any plugin (in Rust, Go, Python, etc.) implementing `proto/rill/bridge/v1/bridge.proto`
//! can be checked against [`run_conformance_suite`] to verify protocol compliance.

pub mod reference;

use std::path::{Path, PathBuf};

use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio_stream::StreamExt;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use rill_bridge_proto::v1::job_service_client::JobServiceClient;
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_proto::v1::{
    CancelJobRequest, Capability, GetJobRequest, HandshakeRequest, HealthRequest, JobState,
    LaunchRequest, ListSessionsRequest, ProtocolRange, ReattachRequest, StopRequest,
    WatchJobRequest,
};
use rill_bridge_proto::{PROTOCOL_VERSION_CURRENT, PROTOCOL_VERSION_MIN_SUPPORTED};

/// Outcome of a single conformance check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceCheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregated report returned by [`run_conformance_suite`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub plugin_id: String,
    pub plugin_version: String,
    pub negotiated_protocol_version: u32,
    pub checks: Vec<ConformanceCheckResult>,
}

impl ConformanceReport {
    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

/// Connects a `tonic` gRPC channel to a plugin listening on a Unix domain socket.
pub async fn connect_unix_socket(socket_path: &Path) -> Result<Channel, String> {
    let path: PathBuf = socket_path.to_path_buf();
    let endpoint = Endpoint::try_from("http://[::]:50051")
        .map_err(|e| format!("failed to build placeholder endpoint: {e}"))?;

    endpoint
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| {
            format!(
                "failed to connect to Unix socket {}: {e}",
                socket_path.display()
            )
        })
}

/// Runs the core Rill Bridge v1 plugin conformance checks against a live plugin socket.
pub async fn run_conformance_suite(socket_path: &Path) -> Result<ConformanceReport, String> {
    let channel = connect_unix_socket(socket_path).await?;
    let mut core = RuntimeCoreClient::new(channel.clone());
    let mut jobs = JobServiceClient::new(channel);
    let mut checks = Vec::new();

    // 1. Handshake negotiates protocol version and declares CAPABILITY_CORE.
    let hs = core
        .handshake(HandshakeRequest {
            host_protocol_range: Some(ProtocolRange {
                min: PROTOCOL_VERSION_MIN_SUPPORTED,
                max: PROTOCOL_VERSION_CURRENT,
            }),
            host_version: env!("CARGO_PKG_VERSION").to_owned(),
            host_features: vec!["launch_plan".to_owned()],
        })
        .await
        .map_err(|e| format!("handshake failed: {e}"))?
        .into_inner();

    let core_declared = hs.capabilities.contains(&(Capability::Core as i32));
    let version_ok = (PROTOCOL_VERSION_MIN_SUPPORTED..=PROTOCOL_VERSION_CURRENT)
        .contains(&hs.negotiated_protocol_version);
    checks.push(ConformanceCheckResult {
        name: "handshake_negotiates_version_and_reports_core".to_owned(),
        passed: core_declared && version_ok && !hs.plugin_id.is_empty(),
        detail: format!(
            "plugin={} v{} protocol=v{} core_declared={}",
            hs.plugin_id, hs.plugin_version, hs.negotiated_protocol_version, core_declared
        ),
    });

    // 2. Incompatible protocol range is rejected cleanly.
    let incompat = core
        .handshake(HandshakeRequest {
            host_protocol_range: Some(ProtocolRange { min: 99, max: 100 }),
            host_version: env!("CARGO_PKG_VERSION").to_owned(),
            host_features: Vec::new(),
        })
        .await;
    let incompat_ok = matches!(
        incompat,
        Err(ref status)
            if matches!(status.code(), Code::FailedPrecondition | Code::InvalidArgument)
    );
    checks.push(ConformanceCheckResult {
        name: "handshake_rejects_incompatible_protocol_range".to_owned(),
        passed: incompat_ok,
        detail: match incompat {
            Err(s) => format!("rejected with {:?}", s.code()),
            Ok(_) => "unexpectedly accepted incompatible range [99, 100]".to_owned(),
        },
    });

    // 3. Health reports healthy.
    let health = core
        .health(HealthRequest {})
        .await
        .map_err(|e| format!("health RPC failed: {e}"))?
        .into_inner();
    checks.push(ConformanceCheckResult {
        name: "health_reports_healthy".to_owned(),
        passed: health.healthy,
        detail: health.message,
    });

    // 4. Launch streams progress monotonically to 100% and tracks session.
    let session_id = "conformance-session-1".to_owned();
    let launch_resp = core
        .launch(LaunchRequest {
            session_id: session_id.clone(),
            app_id: "conformance-app".to_owned(),
            executable_path: "/tmp/nonexistent-conformance.exe".to_owned(),
            runtime_env_path: String::new(),
            args: Vec::new(),
            env: Default::default(),
            working_dir: String::new(),
            deadline_unix_ms: 0,
        })
        .await
        .map_err(|e| format!("launch RPC failed: {e}"))?
        .into_inner();
    let plan_present = launch_resp
        .plan
        .as_ref()
        .is_some_and(|p| !p.command.is_empty());
    let job_id = launch_resp
        .job
        .ok_or_else(|| "launch response missing job handle".to_owned())?
        .job_id;

    let mut stream = jobs
        .watch_job(WatchJobRequest {
            job_id: job_id.clone(),
        })
        .await
        .map_err(|e| format!("watch_job RPC failed: {e}"))?
        .into_inner();

    let mut last_progress = 0u32;
    let mut monotonic = true;
    let mut final_state = JobState::Unspecified as i32;
    while let Some(item) = stream.next().await {
        let ev = item.map_err(|e| format!("watch_job stream error: {e}"))?;
        if ev.progress_percent < last_progress {
            monotonic = false;
        }
        last_progress = ev.progress_percent;
        final_state = ev.state;
    }

    let sessions = core
        .list_sessions(ListSessionsRequest {})
        .await
        .map_err(|e| format!("list_sessions failed: {e}"))?
        .into_inner()
        .sessions;
    let session_present = sessions.iter().any(|s| s.session_id == session_id);
    checks.push(ConformanceCheckResult {
        name: "launch_streams_job_progress_and_tracks_session".to_owned(),
        passed: plan_present
            && monotonic
            && final_state == JobState::Succeeded as i32
            && last_progress == 100
            && session_present,
        detail: format!(
            "plan_present={plan_present} final_state={final_state} progress={last_progress}% monotonic={monotonic} session_present={session_present}"
        ),
    });

    // 5. Slow launch can be cancelled cleanly.
    let slow_launch = core
        .launch(LaunchRequest {
            session_id: "conformance-session-slow".to_owned(),
            app_id: "conformance-slow-app".to_owned(),
            executable_path: "/tmp/slow.exe".to_owned(),
            runtime_env_path: String::new(),
            args: vec![reference::SLOW_LAUNCH_ARG.to_owned()],
            env: Default::default(),
            working_dir: String::new(),
            deadline_unix_ms: 0,
        })
        .await
        .map_err(|e| format!("slow launch failed: {e}"))?
        .into_inner();
    let slow_job_id = slow_launch
        .job
        .ok_or_else(|| "slow launch missing job handle".to_owned())?
        .job_id;
    let cancel_resp = jobs
        .cancel_job(CancelJobRequest {
            job_id: slow_job_id.clone(),
            reason: "conformance cancellation test".to_owned(),
        })
        .await
        .map_err(|e| format!("cancel_job failed: {e}"))?
        .into_inner();

    let mut slow_stream = jobs
        .watch_job(WatchJobRequest {
            job_id: slow_job_id,
        })
        .await
        .map_err(|e| format!("watch_job(slow) failed: {e}"))?
        .into_inner();
    let mut slow_final = JobState::Unspecified as i32;
    while let Some(item) = slow_stream.next().await {
        let ev = item.map_err(|e| format!("watch_job(slow) stream error: {e}"))?;
        slow_final = ev.state;
    }
    checks.push(ConformanceCheckResult {
        name: "cancel_job_works_without_blocking".to_owned(),
        passed: cancel_resp.cancellation_requested && slow_final == JobState::Cancelled as i32,
        detail: format!(
            "cancellation_requested={} final_state={slow_final}",
            cancel_resp.cancellation_requested
        ),
    });

    // 6. Reattach verifies a live PID and Stop cleans it up (dead PID is refused).
    let reattach_id = "host-owned-session-42".to_owned();
    let dead_reattach = core
        .reattach(ReattachRequest {
            session_id: "dead-session".to_owned(),
            app_id: "dead-app".to_owned(),
            unit_name: "rill-app-dead-session.scope".to_owned(),
            pid: 999_999_999,
        })
        .await
        .map_err(|e| format!("reattach(dead) RPC failed: {e}"))?
        .into_inner();
    let reattach_resp = core
        .reattach(ReattachRequest {
            session_id: reattach_id.clone(),
            app_id: "reattached-app".to_owned(),
            unit_name: "rill-app-host-owned-session-42.scope".to_owned(),
            pid: std::process::id(),
        })
        .await
        .map_err(|e| format!("reattach failed: {e}"))?
        .into_inner();
    let stop_resp = core
        .stop(StopRequest {
            session_id: reattach_id,
            force: false,
            grace_timeout_ms: 1000,
        })
        .await
        .map_err(|e| format!("stop failed: {e}"))?
        .into_inner();
    checks.push(ConformanceCheckResult {
        name: "reattach_recovers_session_and_stop_cleans_up".to_owned(),
        passed: !dead_reattach.attached && reattach_resp.attached && stop_resp.stopped,
        detail: format!(
            "dead_rejected={} attached={} stopped={}",
            !dead_reattach.attached, reattach_resp.attached, stop_resp.stopped
        ),
    });

    // 7. Unknown job returns NOT_FOUND.
    let missing = jobs
        .get_job(GetJobRequest {
            job_id: "does-not-exist".to_owned(),
        })
        .await;
    let missing_ok = matches!(missing, Err(ref status) if status.code() == Code::NotFound);
    checks.push(ConformanceCheckResult {
        name: "missing_job_returns_not_found".to_owned(),
        passed: missing_ok,
        detail: match missing {
            Err(s) => format!("returned {:?}", s.code()),
            Ok(_) => "unexpectedly returned OK for missing job".to_owned(),
        },
    });

    Ok(ConformanceReport {
        plugin_id: hs.plugin_id,
        plugin_version: hs.plugin_version,
        negotiated_protocol_version: hs.negotiated_protocol_version,
        checks,
    })
}
