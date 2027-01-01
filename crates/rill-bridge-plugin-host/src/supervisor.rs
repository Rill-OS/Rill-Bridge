//! Lazy plugin supervisor with health checks, exponential backoff, and circuit breaker.
//!
//! Each plugin owns its own async mutex so a slow or hung plugin cannot block RPCs or
//! lifecycle operations for other plugins.

use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{info, warn};

use rill_bridge_api::{BridgeError, BridgeResult, PluginManifest, RuntimeId};
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_proto::v1::{
    Capability, HandshakeRequest, HealthRequest, ProtocolRange as ProtoProtocolRange,
};
use rill_bridge_proto::{PROTOCOL_VERSION_CURRENT, PROTOCOL_VERSION_MIN_SUPPORTED};

/// Supervisor lifecycle state for a single plugin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisorState {
    Stopped,
    Starting,
    Ready,
    Degraded,
    Disabled,
}

/// Exponential backoff and circuit-breaker policy for plugin restarts.
#[derive(Debug, Clone)]
pub struct BackoffPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub max_failures: u32,
    pub failure_window: Duration,
    pub startup_timeout: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            max_failures: 3,
            failure_window: Duration::from_secs(60),
            startup_timeout: Duration::from_secs(5),
        }
    }
}

impl BackoffPolicy {
    /// Computes exponential backoff delay for `attempt` (1-indexed), capped at `max_delay`.
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        if attempt == 0 {
            return Duration::ZERO;
        }
        let exp = attempt.saturating_sub(1).min(20);
        let mult = 1u32 << exp;
        self.base_delay.saturating_mul(mult).min(self.max_delay)
    }
}

/// Read-only status snapshot for a supervised plugin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginStatus {
    pub id: RuntimeId,
    pub version: String,
    pub state: SupervisorState,
    pub pid: Option<u32>,
    pub socket_path: PathBuf,
    pub negotiated_protocol_version: Option<u32>,
    pub failure_count: u32,
    pub last_error: Option<String>,
}

struct ManagedPlugin {
    manifest: PluginManifest,
    entrypoint: PathBuf,
    socket_path: PathBuf,
    state: SupervisorState,
    child: Option<Child>,
    negotiated_protocol_version: Option<u32>,
    failure_timestamps: Vec<Instant>,
    last_error: Option<String>,
}

impl ManagedPlugin {
    fn snapshot(&self) -> PluginStatus {
        PluginStatus {
            id: self.manifest.id.clone(),
            version: self.manifest.version.clone(),
            state: self.state,
            pid: self.child.as_ref().and_then(Child::id),
            socket_path: self.socket_path.clone(),
            negotiated_protocol_version: self.negotiated_protocol_version,
            failure_count: self.failure_timestamps.len() as u32,
            last_error: self.last_error.clone(),
        }
    }

    fn prune_old_failures(&mut self, window: Duration) {
        let now = Instant::now();
        self.failure_timestamps
            .retain(|ts| now.duration_since(*ts) <= window);
    }

    fn record_failure(&mut self, policy: &BackoffPolicy, err: String) -> SupervisorState {
        self.prune_old_failures(policy.failure_window);
        self.failure_timestamps.push(Instant::now());
        self.last_error = Some(err);
        if self.failure_timestamps.len() as u32 >= policy.max_failures {
            self.state = SupervisorState::Disabled;
        } else {
            self.state = SupervisorState::Degraded;
        }
        self.state
    }

    fn is_child_alive(&mut self) -> bool {
        let Some(child) = self.child.as_mut() else {
            return false;
        };
        match child.try_wait() {
            Ok(None) => true,
            _ => {
                self.child = None;
                false
            }
        }
    }
}

/// Manages lazy startup, health probes, restarts with backoff, and circuit breaking
/// across multiple out-of-process gRPC runtime plugins.
pub struct PluginSupervisor {
    runtime_dir: PathBuf,
    policy: BackoffPolicy,
    plugins: RwLock<HashMap<RuntimeId, Arc<AsyncMutex<ManagedPlugin>>>>,
}

impl PluginSupervisor {
    pub fn new(runtime_dir: impl Into<PathBuf>, policy: BackoffPolicy) -> BridgeResult<Self> {
        let runtime_dir = runtime_dir.into();
        fs::create_dir_all(&runtime_dir).map_err(|e| {
            BridgeError::io(
                format!("creating plugin runtime dir {}", runtime_dir.display()),
                e,
            )
        })?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            BridgeError::io(
                format!("setting permissions on {}", runtime_dir.display()),
                e,
            )
        })?;
        Ok(Self {
            runtime_dir,
            policy,
            plugins: RwLock::new(HashMap::new()),
        })
    }

    /// Registers a plugin from its validated manifest **without** starting its process.
    pub fn register_manifest(
        &self,
        manifest: PluginManifest,
        plugin_dir: &Path,
    ) -> BridgeResult<()> {
        manifest.validate()?;
        let entrypoint = plugin_dir.join(&manifest.entrypoint);
        let socket_path = self.runtime_dir.join(format!("{}.sock", manifest.id));

        let managed = ManagedPlugin {
            state: SupervisorState::Stopped,
            manifest: manifest.clone(),
            entrypoint,
            socket_path,
            child: None,
            negotiated_protocol_version: None,
            failure_timestamps: Vec::new(),
            last_error: None,
        };

        let mut map = self.plugins.write().expect("plugins rwlock poisoned");
        map.insert(manifest.id, Arc::new(AsyncMutex::new(managed)));
        Ok(())
    }

    /// Returns the current status snapshot for one plugin.
    pub async fn status(&self, id: &RuntimeId) -> BridgeResult<PluginStatus> {
        let handle = self.plugin_handle(id)?;
        let guard = handle.lock().await;
        Ok(guard.snapshot())
    }

    /// Lists status snapshots for all registered plugins.
    pub async fn list_statuses(&self) -> Vec<PluginStatus> {
        let handles: Vec<_> = {
            let map = self.plugins.read().expect("plugins rwlock poisoned");
            map.values().cloned().collect()
        };
        let mut out = Vec::with_capacity(handles.len());
        for handle in handles {
            out.push(handle.lock().await.snapshot());
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Lazily starts a plugin if stopped/degraded, waits for its Unix socket, and verifies
    /// its gRPC handshake. Returns the socket path when ready.
    pub async fn ensure_started(&self, id: &RuntimeId) -> BridgeResult<PathBuf> {
        let handle = self.plugin_handle(id)?;
        let mut guard = handle.lock().await;

        guard.prune_old_failures(self.policy.failure_window);
        if guard.state == SupervisorState::Disabled {
            return Err(BridgeError::RuntimeUnavailable {
                id: id.clone(),
                reason: format!(
                    "plugin is disabled after {} failures (last error: {})",
                    guard.failure_timestamps.len(),
                    guard.last_error.as_deref().unwrap_or("unknown")
                ),
            });
        }

        if guard.state == SupervisorState::Ready && guard.is_child_alive() {
            return Ok(guard.socket_path.clone());
        }

        guard.state = SupervisorState::Starting;
        if guard.socket_path.exists() {
            let _ = fs::remove_file(&guard.socket_path);
        }

        if !guard.entrypoint.is_file() {
            let err = format!(
                "plugin entrypoint '{}' does not exist",
                guard.entrypoint.display()
            );
            guard.record_failure(&self.policy, err.clone());
            return Err(BridgeError::RuntimeUnavailable {
                id: id.clone(),
                reason: err,
            });
        }

        let child = match Command::new(&guard.entrypoint)
            .arg("--socket")
            .arg(&guard.socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                let err = format!("failed to spawn '{}': {e}", guard.entrypoint.display());
                guard.record_failure(&self.policy, err.clone());
                return Err(BridgeError::RuntimeUnavailable {
                    id: id.clone(),
                    reason: err,
                });
            }
        };
        guard.child = Some(child);

        // Wait for socket to appear and exit early if the process crashes during startup.
        let start = Instant::now();
        while start.elapsed() < self.policy.startup_timeout {
            if !guard.is_child_alive() {
                let err = "plugin process exited before creating its Unix socket".to_owned();
                guard.record_failure(&self.policy, err.clone());
                return Err(BridgeError::RuntimeUnavailable {
                    id: id.clone(),
                    reason: err,
                });
            }
            if guard.socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        if !guard.socket_path.exists() {
            if let Some(mut c) = guard.child.take() {
                let _ = c.kill().await;
            }
            let err = format!(
                "timed out waiting for plugin socket '{}' after {:?}",
                guard.socket_path.display(),
                self.policy.startup_timeout
            );
            guard.record_failure(&self.policy, err.clone());
            return Err(BridgeError::RuntimeUnavailable {
                id: id.clone(),
                reason: err,
            });
        }

        match perform_handshake(&guard.socket_path).await {
            Ok(negotiated) => {
                guard.negotiated_protocol_version = Some(negotiated);
                guard.state = SupervisorState::Ready;
                guard.last_error = None;
                info!(
                    plugin = %id,
                    protocol_version = negotiated,
                    socket = %guard.socket_path.display(),
                    "plugin started and passed handshake"
                );
                Ok(guard.socket_path.clone())
            }
            Err(err) => {
                if let Some(mut c) = guard.child.take() {
                    let _ = c.kill().await;
                }
                let state = guard.record_failure(&self.policy, err.clone());
                warn!(plugin = %id, ?state, error = %err, "plugin handshake failed");
                Err(BridgeError::RuntimeUnavailable {
                    id: id.clone(),
                    reason: err,
                })
            }
        }
    }

    /// Runs a live `RuntimeCore::Health` check against a running plugin.
    pub async fn health_check(&self, id: &RuntimeId) -> BridgeResult<bool> {
        let handle = self.plugin_handle(id)?;
        let mut guard = handle.lock().await;
        if guard.state != SupervisorState::Ready || !guard.is_child_alive() {
            let err = "plugin process is not running".to_owned();
            guard.record_failure(&self.policy, err.clone());
            return Err(BridgeError::RuntimeUnavailable {
                id: id.clone(),
                reason: err,
            });
        }

        let socket = guard.socket_path.clone();
        match connect_unix_socket(&socket).await {
            Ok(channel) => {
                let mut client = RuntimeCoreClient::new(channel);
                match client.health(HealthRequest {}).await {
                    Ok(resp) => {
                        let healthy = resp.into_inner().healthy;
                        if !healthy {
                            guard.record_failure(
                                &self.policy,
                                "plugin reported unhealthy".to_owned(),
                            );
                        }
                        Ok(healthy)
                    }
                    Err(status) => {
                        guard.record_failure(&self.policy, format!("health RPC failed: {status}"));
                        Ok(false)
                    }
                }
            }
            Err(err) => {
                guard.record_failure(&self.policy, err);
                Ok(false)
            }
        }
    }

    /// Manually resets a `Disabled` plugin back to `Stopped` and clears its failure window.
    pub async fn reset_disabled(&self, id: &RuntimeId) -> BridgeResult<()> {
        let handle = self.plugin_handle(id)?;
        let mut guard = handle.lock().await;
        guard.failure_timestamps.clear();
        guard.last_error = None;
        if guard.state == SupervisorState::Disabled {
            guard.state = SupervisorState::Stopped;
        }
        Ok(())
    }

    /// Stops a running plugin process and removes its socket file.
    pub async fn stop(&self, id: &RuntimeId) -> BridgeResult<()> {
        let handle = self.plugin_handle(id)?;
        let mut guard = handle.lock().await;
        if let Some(mut child) = guard.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        if guard.socket_path.exists() {
            let _ = fs::remove_file(&guard.socket_path);
        }
        if guard.state != SupervisorState::Disabled {
            guard.state = SupervisorState::Stopped;
        }
        Ok(())
    }

    /// Stops all managed plugin processes cleanly.
    pub async fn shutdown_all(&self) {
        let ids: Vec<_> = {
            let map = self.plugins.read().expect("plugins rwlock poisoned");
            map.keys().cloned().collect()
        };
        for id in ids {
            let _ = self.stop(&id).await;
        }
    }

    fn plugin_handle(&self, id: &RuntimeId) -> BridgeResult<Arc<AsyncMutex<ManagedPlugin>>> {
        self.plugins
            .read()
            .expect("plugins rwlock poisoned")
            .get(id)
            .cloned()
            .ok_or_else(|| BridgeError::RuntimeNotFound { id: id.clone() })
    }
}

/// Connects a `tonic` gRPC channel over a Unix domain socket.
pub async fn connect_unix_socket(socket_path: &Path) -> Result<Channel, String> {
    let path = socket_path.to_path_buf();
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
        .map_err(|e| format!("failed to connect to {}: {e}", socket_path.display()))
}

async fn perform_handshake(socket_path: &Path) -> Result<u32, String> {
    let channel = connect_unix_socket(socket_path).await?;
    let mut client = RuntimeCoreClient::new(channel);
    let resp = client
        .handshake(HandshakeRequest {
            host_protocol_range: Some(ProtoProtocolRange {
                min: PROTOCOL_VERSION_MIN_SUPPORTED,
                max: PROTOCOL_VERSION_CURRENT,
            }),
            host_version: env!("CARGO_PKG_VERSION").to_owned(),
        })
        .await
        .map_err(|e| format!("handshake RPC failed: {e}"))?
        .into_inner();

    if !resp.capabilities.contains(&(Capability::Core as i32)) {
        return Err("plugin handshake did not declare required CAPABILITY_CORE".to_owned());
    }
    Ok(resp.negotiated_protocol_version)
}
