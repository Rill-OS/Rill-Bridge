//! Lazy plugin supervisor with trust verification, per-plugin socket isolation,
//! drained stderr logging, optional `bwrap` sandboxing, health checks, exponential
//! backoff, and circuit breaker.
//!
//! Each plugin owns its own async mutex so a slow or hung plugin cannot block RPCs or
//! lifecycle operations for other plugins.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;
use tokio::net::UnixStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use tracing::{info, warn};

use rill_bridge_api::{BridgeError, BridgeResult, PluginManifest, PluginPermission, RuntimeId};
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_proto::v1::{
    Capability, HandshakeRequest, HealthRequest, ProtocolRange as ProtoProtocolRange,
};
use rill_bridge_proto::{PROTOCOL_VERSION_CURRENT, PROTOCOL_VERSION_MIN_SUPPORTED};
use rill_bridge_registry::PluginApproval;

use crate::sandbox::{build_bwrap_args_with_options, bwrap_available, runtime_install_root};
use crate::trust::{TrustViolation, verify_plugin_trust};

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

/// Controls whether plugins are spawned inside `bwrap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// Fail closed if `bwrap` is unavailable.
    Required,
    /// Use `bwrap` when available on the host; otherwise spawn directly with a warning.
    IfAvailable,
    /// Disable `bwrap` wrapping (intended only for controlled unit tests).
    Disabled,
}

/// Exponential backoff, circuit-breaker, trust, and sandbox policy for the supervisor.
#[derive(Debug, Clone)]
pub struct BackoffPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub max_failures: u32,
    pub failure_window: Duration,
    pub startup_timeout: Duration,
    /// Per-RPC timeout for plugin `Handshake` and `Health` calls.
    pub rpc_timeout: Duration,
    /// When `true` (default), `ensure_started` verifies SHA-256 and permission approval
    /// before executing any plugin binary.
    pub enforce_trust: bool,
    /// Controls `bwrap` sandboxing on the single plugin spawn path.
    pub sandbox_mode: SandboxMode,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            base_delay: Duration::from_millis(250),
            max_delay: Duration::from_secs(30),
            max_failures: 3,
            failure_window: Duration::from_secs(60),
            startup_timeout: Duration::from_secs(5),
            rpc_timeout: Duration::from_secs(15),
            enforce_trust: true,
            sandbox_mode: SandboxMode::Required,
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
    plugin_dir: PathBuf,
    entrypoint: PathBuf,
    socket_dir: PathBuf,
    socket_path: PathBuf,
    state: SupervisorState,
    child: Option<Child>,
    active_runner: Option<PathBuf>,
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

/// Manages lazy startup, trust checks, isolated socket directories, sandboxing,
/// drained stderr logging, health probes, and circuit breaking for plugins.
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
    ///
    /// If the plugin ID is already registered, the existing entry (including any live
    /// process handle and backoff/failure history) is preserved so concurrent launches
    /// reuse healthy plugins instead of clobbering them.
    pub fn register_manifest(
        &self,
        manifest: PluginManifest,
        plugin_dir: &Path,
    ) -> BridgeResult<()> {
        manifest.validate()?;
        let id = manifest.id.clone();

        // Fast path: preserve already-registered plugin process & backoff history.
        {
            let map = self.plugins.read().expect("plugins rwlock poisoned");
            if map.contains_key(&id) {
                return Ok(());
            }
        }

        let entrypoint = plugin_dir.join(&manifest.entrypoint);
        let socket_dir = self.runtime_dir.join(id.as_str());
        let socket_path = socket_dir.join("plugin.sock");

        let managed = ManagedPlugin {
            state: SupervisorState::Stopped,
            manifest,
            plugin_dir: plugin_dir.to_path_buf(),
            entrypoint,
            socket_dir,
            socket_path,
            child: None,
            active_runner: None,
            negotiated_protocol_version: None,
            failure_timestamps: Vec::new(),
            last_error: None,
        };

        let mut map = self.plugins.write().expect("plugins rwlock poisoned");
        map.entry(id)
            .or_insert_with(|| Arc::new(AsyncMutex::new(managed)));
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

    /// Single enforceable spawn path:
    /// 1. Check circuit breaker & liveness
    /// 2. Verify SHA-256 hash & explicit permission approval (when `enforce_trust` is true)
    /// 3. Create isolated per-plugin socket directory (`0700`)
    /// 4. Spawn directly or inside `bwrap` according to `sandbox_mode`
    /// 5. Drain stderr in a background task so pipe buffers never deadlock
    /// 6. Wait for socket readiness and perform gRPC `Handshake`
    pub async fn ensure_started(
        &self,
        id: &RuntimeId,
        approval: Option<&PluginApproval>,
    ) -> BridgeResult<PathBuf> {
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

        // Deterministically select an approved runner for the Wine plugin (never unapproved).
        let approved_runners: BTreeSet<PathBuf> = approval
            .map(|a| a.approved_runners.clone())
            .unwrap_or_default();
        let selected_wine_runner: Option<PathBuf> = if id.as_str() == "wine" {
            let env_choice = std::env::var_os("RILL_BRIDGE_WINE_RUNNER")
                .map(PathBuf::from)
                .filter(|p| approved_runners.contains(p));
            env_choice
                .or_else(|| {
                    approved_runners
                        .iter()
                        .find(|p| p.is_absolute() && !p.starts_with("/usr/"))
                        .cloned()
                })
                .or_else(|| approved_runners.iter().next().cloned())
        } else {
            None
        };

        if guard.state == SupervisorState::Ready && guard.is_child_alive() {
            if selected_wine_runner == guard.active_runner {
                return Ok(guard.socket_path.clone());
            }
            // Approved Wine runner selection changed — restart plugin cleanly.
            if let Some(mut old_child) = guard.child.take() {
                let _ = old_child.start_kill();
                let _ = old_child.wait().await;
            }
            guard.active_runner = None;
        }

        let extra_ro_mounts: Vec<PathBuf> = approved_runners
            .iter()
            .filter_map(|runner| runtime_install_root(runner))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let extra_plugin_args: Vec<String> = match &selected_wine_runner {
            Some(runner) => vec![
                "--wine-runner".to_owned(),
                runner.to_string_lossy().into_owned(),
            ],
            None => Vec::new(),
        };

        guard.state = SupervisorState::Starting;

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

        // Step 2: Trust check (fail closed before spawning anything).
        let approved_permissions: BTreeSet<PluginPermission> = if self.policy.enforce_trust {
            match verify_plugin_trust(&guard.manifest, &guard.entrypoint, approval)? {
                Ok(verified) => verified.approved_permissions,
                Err(violation) => {
                    let err = format_trust_violation(id, &violation);
                    guard.record_failure(&self.policy, err.clone());
                    return Err(BridgeError::RuntimeUnavailable {
                        id: id.clone(),
                        reason: err,
                    });
                }
            }
        } else {
            approval
                .map(|a| a.approved_permissions.clone())
                .unwrap_or_else(|| guard.manifest.permissions.clone())
        };

        // Step 3: Isolated per-plugin socket directory (mode 0700).
        fs::create_dir_all(&guard.socket_dir).map_err(|e| {
            BridgeError::io(
                format!("creating plugin socket dir {}", guard.socket_dir.display()),
                e,
            )
        })?;
        fs::set_permissions(&guard.socket_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            BridgeError::io(
                format!("setting permissions on {}", guard.socket_dir.display()),
                e,
            )
        })?;
        if guard.socket_path.exists() {
            let _ = fs::remove_file(&guard.socket_path);
        }

        // Step 4: Single spawn path with optional/required bubblewrap sandboxing.
        let mut cmd = match self.policy.sandbox_mode {
            SandboxMode::Required => {
                if !bwrap_available() {
                    let err =
                        "bwrap is required by sandbox policy but was not found on PATH".to_owned();
                    guard.record_failure(&self.policy, err.clone());
                    return Err(BridgeError::RuntimeUnavailable {
                        id: id.clone(),
                        reason: err,
                    });
                }
                let args = build_bwrap_args_with_options(
                    &guard.entrypoint,
                    &guard.socket_path,
                    &guard.plugin_dir,
                    &approved_permissions,
                    std::env::var_os("HOME").map(PathBuf::from).as_deref(),
                    &extra_ro_mounts,
                    &extra_plugin_args,
                );
                let mut c = Command::new("bwrap");
                c.args(args);
                c
            }
            SandboxMode::IfAvailable if bwrap_available() => {
                let args = build_bwrap_args_with_options(
                    &guard.entrypoint,
                    &guard.socket_path,
                    &guard.plugin_dir,
                    &approved_permissions,
                    std::env::var_os("HOME").map(PathBuf::from).as_deref(),
                    &extra_ro_mounts,
                    &extra_plugin_args,
                );
                let mut c = Command::new("bwrap");
                c.args(args);
                c
            }
            SandboxMode::IfAvailable => {
                warn!(
                    plugin = %id,
                    "bwrap not found on PATH; spawning plugin without bubblewrap sandbox"
                );
                let mut c = Command::new(&guard.entrypoint);
                c.arg("--socket").arg(&guard.socket_path);
                c.args(&extra_plugin_args);
                c
            }
            SandboxMode::Disabled => {
                let mut c = Command::new(&guard.entrypoint);
                c.arg("--socket").arg(&guard.socket_path);
                c.args(&extra_plugin_args);
                c
            }
        };

        // Clear inherited host environment for plugin processes so secrets never leak.
        cmd.env_clear();
        for key in [
            "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "USER", "LOGNAME",
        ] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }

        let mut child = match cmd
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

        // Step 5: Always drain plugin stderr with bounded chunked reads so a line with
        // no newline can never allocate unbounded memory or block the plugin pipe.
        if let Some(stderr) = child.stderr.take() {
            let log_id = id.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncReadExt;
                const MAX_LINE_BYTES: usize = 4096;
                let mut reader = BufReader::new(stderr);
                let mut line_buf = Vec::with_capacity(256);
                let mut chunk = [0u8; 1024];
                let mut truncated = false;
                while let Ok(n) = reader.read(&mut chunk).await {
                    if n == 0 {
                        if !line_buf.is_empty() {
                            let text = String::from_utf8_lossy(&line_buf);
                            warn!(plugin = %log_id, stream = "stderr", "{text}");
                        }
                        break;
                    }
                    for &byte in &chunk[..n] {
                        if byte == b'\n' {
                            if !line_buf.is_empty() {
                                let text = String::from_utf8_lossy(&line_buf);
                                if truncated {
                                    warn!(plugin = %log_id, stream = "stderr", "{text}...[truncated]");
                                } else {
                                    warn!(plugin = %log_id, stream = "stderr", "{text}");
                                }
                                line_buf.clear();
                            }
                            truncated = false;
                        } else if line_buf.len() < MAX_LINE_BYTES {
                            line_buf.push(byte);
                        } else {
                            truncated = true;
                        }
                    }
                }
            });
        }

        guard.child = Some(child);
        guard.active_runner = selected_wine_runner;

        // Step 6: Wait for socket and perform gRPC handshake.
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

        match tokio::time::timeout(
            self.policy.rpc_timeout,
            perform_handshake(&guard.socket_path),
        )
        .await
        {
            Ok(Ok(negotiated)) => {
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
            Ok(Err(err)) => {
                if let Some(mut c) = guard.child.take() {
                    let _ = c.kill().await;
                    let _ = c.wait().await;
                }
                let state = guard.record_failure(&self.policy, err.clone());
                warn!(plugin = %id, ?state, error = %err, "plugin handshake failed");
                Err(BridgeError::RuntimeUnavailable {
                    id: id.clone(),
                    reason: err,
                })
            }
            Err(_) => {
                if let Some(mut c) = guard.child.take() {
                    let _ = c.kill().await;
                    let _ = c.wait().await;
                }
                let err = format!(
                    "plugin handshake timed out after {:?}",
                    self.policy.rpc_timeout
                );
                let state = guard.record_failure(&self.policy, err.clone());
                warn!(plugin = %id, ?state, error = %err, "plugin handshake timed out");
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

fn format_trust_violation(id: &RuntimeId, violation: &TrustViolation) -> String {
    match violation {
        TrustViolation::MissingApproval {
            requested_permissions,
        } => {
            let perms: Vec<_> = requested_permissions.iter().map(|p| p.as_str()).collect();
            format!(
                "plugin '{id}' has not been approved (requests permissions: [{}])",
                perms.join(", ")
            )
        }
        TrustViolation::HashMismatch {
            source,
            expected,
            actual,
        } => format!(
            "plugin '{id}' SHA-256 mismatch against {source}: expected {expected}, got {actual}"
        ),
        TrustViolation::UnapprovedPermissions { missing } => {
            let perms: Vec<_> = missing.iter().map(|p| p.as_str()).collect();
            format!(
                "plugin '{id}' requests unapproved permissions: [{}]",
                perms.join(", ")
            )
        }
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
            host_features: vec!["launch_plan".to_owned()],
        })
        .await
        .map_err(|e| format!("handshake RPC failed: {e}"))?
        .into_inner();

    if !resp.capabilities.contains(&(Capability::Core as i32)) {
        return Err("plugin handshake did not declare required CAPABILITY_CORE".to_owned());
    }
    Ok(resp.negotiated_protocol_version)
}
