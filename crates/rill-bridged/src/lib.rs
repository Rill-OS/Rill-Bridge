//! Persistent unprivileged per-user daemon (`rill-bridged`) for Rill Bridge.
//!
//! Owns the SQLite registry, plugin discovery/approvals, lazy `PluginSupervisor`,
//! session reconciliation, `JobManager`, and lifecycle event stream over a
//! same-user-verified Unix domain socket at `$XDG_RUNTIME_DIR/rill-bridge/bridge.sock`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use rill_bridge_api::{
    AppId, ImportRequest, PluginPermission, RemoveOptions, RuntimeId, SessionState,
};
use rill_bridge_core::{BridgeConfig, BridgeService};
use rill_bridge_plugin_host::{
    BackoffPolicy, DiscoveredPlugin, JobManager, PluginSupervisor, SandboxMode,
    default_plugin_dirs, discover_plugins, verify_session_identity,
};
use rill_bridge_proto::host_v1::bridge_host_server::{BridgeHost, BridgeHostServer};
use rill_bridge_proto::host_v1::{
    AppPolicyRequest, AppPolicyResponse, AppResponse, ApprovePluginRequest, ApprovePluginResponse,
    DiscoveredPluginInfo, DoctorResponse, Empty, GetAppRequest, ImportAppRequest,
    InspectAppRequest, InspectAppResponse, LaunchAppRequest, LifecycleEvent, LifecycleEventKind,
    ListAppsResponse, ListPluginsResponse, ListSessionsRequest, ListSessionsResponse,
    RemoveAppRequest, RemoveAppResponse, RuntimesResponse, SessionResponse, StopSessionRequest,
    StopSessionResponse, UpdateAppPolicyRequest, WatchEventsRequest,
};
use rill_bridge_registry::AppPolicy;

/// Resolves the default host daemon socket path under `$XDG_RUNTIME_DIR/rill-bridge/bridge.sock`.
pub fn default_daemon_socket_path() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("rill-bridge/bridge.sock");
    }
    PathBuf::from(format!("/tmp/rill-bridge-{}/bridge.sock", current_uid()))
}

/// Returns the effective UID of the current process without adding extra crates.
pub fn current_uid() -> u32 {
    fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0)
}

/// Configuration for running [`serve_daemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub plugin_dirs: Vec<PathBuf>,
    pub sandbox_mode: SandboxMode,
}

impl DaemonConfig {
    pub fn from_defaults() -> Self {
        Self {
            socket_path: default_daemon_socket_path(),
            data_dir: None,
            plugin_dirs: default_plugin_dirs(),
            sandbox_mode: SandboxMode::Required,
        }
    }
}

/// Summary of startup session reconciliation.
#[derive(Debug, Clone, Default)]
pub struct ReconciliationSummary {
    pub active_kept: usize,
    pub stale_marked_stopped: usize,
}

/// Reconciles active SQLite sessions against live host kernel/systemd identity after
/// a daemon restart. Never relies solely on bare PID existence.
pub fn reconcile_sessions(service: &BridgeService) -> ReconciliationSummary {
    let mut summary = ReconciliationSummary::default();
    let Ok(active) = service.all_active_sessions() else {
        return summary;
    };
    for session in active {
        match verify_session_identity(&session) {
            Ok(()) => {
                summary.active_kept += 1;
            }
            Err(reason) => {
                warn!(
                    session_id = %session.session_id,
                    reason = %reason,
                    "marking stale session stopped during daemon reconciliation"
                );
                let _ = service.record_session(&rill_bridge_api::SessionRecord {
                    state: SessionState::Stopped,
                    ended_at: Some(Utc::now()),
                    ..session
                });
                summary.stale_marked_stopped += 1;
            }
        }
    }
    summary
}

struct DaemonInner {
    service: Mutex<BridgeService>,
    supervisor: Arc<PluginSupervisor>,
    _jobs: JobManager,
    plugin_dirs: Vec<PathBuf>,
    sandbox_mode: SandboxMode,
    events_tx: broadcast::Sender<LifecycleEvent>,
    /// In-flight session IDs reserved atomically across async plugin startup/RPCs.
    reserved_sessions: Mutex<HashSet<String>>,
}

/// RAII guard releasing an atomic session reservation on early return or panic.
struct SessionReservationGuard {
    inner: Arc<DaemonInner>,
    session_id: String,
}

impl Drop for SessionReservationGuard {
    fn drop(&mut self) {
        self.inner
            .reserved_sessions
            .lock()
            .expect("reserved_sessions mutex poisoned")
            .remove(&self.session_id);
    }
}

/// Acquires an exclusive non-blocking advisory lock (`flock`) to enforce single-instance
/// daemon ownership of `bridge.sock`.
fn acquire_instance_lock(lock_path: &Path) -> Result<File, String> {
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;

    let file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| {
            format!(
                "failed to open daemon lock file {}: {e}",
                lock_path.display()
            )
        })?;
    let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if rc != 0 {
        return Err(format!(
            "another rill-bridged instance holds lock '{}'",
            lock_path.display()
        ));
    }
    Ok(file)
}

impl DaemonInner {
    fn emit(
        &self,
        kind: LifecycleEventKind,
        app_id: &str,
        runtime_id: &str,
        session_id: &str,
        msg: impl Into<String>,
    ) {
        let ev = LifecycleEvent {
            kind: kind as i32,
            app_id: app_id.to_owned(),
            runtime_id: runtime_id.to_owned(),
            session_id: session_id.to_owned(),
            job_id: String::new(),
            progress_percent: 0,
            message: msg.into(),
            timestamp: Utc::now().to_rfc3339(),
        };
        let _ = self.events_tx.send(ev);
    }

    fn discover(&self) -> BTreeMap<RuntimeId, DiscoveredPlugin> {
        discover_plugins(&self.plugin_dirs)
    }
}

#[derive(Clone)]
pub struct BridgeDaemon {
    inner: Arc<DaemonInner>,
}

impl BridgeDaemon {
    pub fn open(config: &DaemonConfig) -> Result<(Self, ReconciliationSummary), String> {
        let bridge_cfg = match &config.data_dir {
            Some(dir) => BridgeConfig::from_data_dir(dir),
            None => BridgeConfig::from_xdg().map_err(|e| e.to_string())?,
        };
        let service = BridgeService::open(bridge_cfg).map_err(|e| e.to_string())?;
        let summary = reconcile_sessions(&service);

        let policy = BackoffPolicy {
            sandbox_mode: config.sandbox_mode,
            ..Default::default()
        };
        let supervisor = Arc::new(
            service
                .plugin_supervisor(policy)
                .map_err(|e| e.to_string())?,
        );
        let (events_tx, _) = broadcast::channel(256);

        let daemon = Self {
            inner: Arc::new(DaemonInner {
                service: Mutex::new(service),
                supervisor,
                _jobs: JobManager::new(),
                plugin_dirs: config.plugin_dirs.clone(),
                sandbox_mode: config.sandbox_mode,
                events_tx,
                reserved_sessions: Mutex::new(HashSet::new()),
            }),
        };
        Ok((daemon, summary))
    }

    pub fn supervisor(&self) -> Arc<PluginSupervisor> {
        self.inner.supervisor.clone()
    }
}

#[allow(clippy::result_large_err)]
fn to_json<T: serde::Serialize>(val: &T) -> Result<String, Status> {
    serde_json::to_string_pretty(val)
        .map_err(|e| Status::internal(format!("JSON serialization failed: {e}")))
}

#[allow(clippy::result_large_err)]
fn app_policy_to_response(
    app_id: &AppId,
    policy: Option<AppPolicy>,
) -> Result<AppPolicyResponse, Status> {
    let permissions: Vec<String> = policy
        .as_ref()
        .map(|p| p.permissions.iter().map(|perm| perm.to_string()).collect())
        .unwrap_or_default();
    let allow_unsandboxed = policy.as_ref().is_some_and(|p| p.allow_unsandboxed);
    let updated_at = policy
        .as_ref()
        .map(|p| p.updated_at.to_rfc3339())
        .unwrap_or_default();
    let json_val = serde_json::json!({
        "app_id": app_id.as_str(),
        "permissions": permissions,
        "allow_unsandboxed": allow_unsandboxed,
        "updated_at": if updated_at.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(updated_at.clone()) },
    });
    Ok(AppPolicyResponse {
        app_id: app_id.as_str().to_owned(),
        permissions,
        allow_unsandboxed,
        updated_at,
        json: to_json(&json_val)?,
    })
}

/// Synchronizes natural-exit callbacks with initial session persistence so
/// immediately exiting applications cannot race ahead of `record_session` or
/// emit `AppExited` before `AppLaunched`.
enum LaunchExitState {
    Pending { early_exit: Option<Option<i32>> },
    Recorded,
}

#[tonic::async_trait]
impl BridgeHost for BridgeDaemon {
    type WatchEventsStream = Pin<Box<dyn Stream<Item = Result<LifecycleEvent, Status>> + Send>>;

    async fn doctor(&self, _req: Request<Empty>) -> Result<Response<DoctorResponse>, Status> {
        let report = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .doctor();
        Ok(Response::new(DoctorResponse {
            healthy: report.healthy,
            json: to_json(&report)?,
        }))
    }

    async fn list_runtimes(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<RuntimesResponse>, Status> {
        let runtimes = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .runtimes();
        Ok(Response::new(RuntimesResponse {
            json: to_json(&runtimes)?,
        }))
    }

    async fn inspect(
        &self,
        req: Request<InspectAppRequest>,
    ) -> Result<Response<InspectAppResponse>, Status> {
        let path = PathBuf::from(req.into_inner().path);
        let report = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .inspect(&path)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(Response::new(InspectAppResponse {
            json: to_json(&report)?,
        }))
    }

    async fn import(
        &self,
        req: Request<ImportAppRequest>,
    ) -> Result<Response<AppResponse>, Status> {
        let r = req.into_inner();
        let app_id = if r.id.trim().is_empty() {
            None
        } else {
            Some(AppId::parse(&r.id).map_err(|e| Status::invalid_argument(e.to_string()))?)
        };
        let runtime_id = if r.runtime_id.trim().is_empty() {
            None
        } else {
            Some(
                RuntimeId::parse(&r.runtime_id)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?,
            )
        };
        let import_req = ImportRequest {
            source_path: PathBuf::from(r.source_path),
            executable_rel: (!r.executable_rel.trim().is_empty())
                .then(|| PathBuf::from(r.executable_rel)),
            id: app_id,
            name: (!r.name.trim().is_empty()).then_some(r.name),
            version: (!r.version.trim().is_empty()).then_some(r.version),
            runtime_id,
            copy_to_managed: r.copy_to_managed,
            prepare_env: r.prepare_env,
        };
        let record = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .import(import_req)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        self.inner.emit(
            LifecycleEventKind::AppImported,
            record.id.as_str(),
            record.runtime_id.as_str(),
            "",
            format!("imported '{}'", record.id),
        );
        Ok(Response::new(AppResponse {
            json: to_json(&record)?,
        }))
    }

    async fn list_apps(&self, _req: Request<Empty>) -> Result<Response<ListAppsResponse>, Status> {
        let apps = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .list()
            .map_err(|e| Status::internal(e.to_string()))?;
        Ok(Response::new(ListAppsResponse {
            json: to_json(&apps)?,
        }))
    }

    async fn get_app(&self, req: Request<GetAppRequest>) -> Result<Response<AppResponse>, Status> {
        let app_id = AppId::parse(req.into_inner().id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let app = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .info(&app_id)
            .map_err(|e| Status::not_found(e.to_string()))?;
        Ok(Response::new(AppResponse {
            json: to_json(&app)?,
        }))
    }

    async fn get_app_policy(
        &self,
        req: Request<AppPolicyRequest>,
    ) -> Result<Response<AppPolicyResponse>, Status> {
        let app_id = AppId::parse(req.into_inner().id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let policy = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            // Ensure the application exists.
            let _ = svc
                .info(&app_id)
                .map_err(|e| Status::not_found(e.to_string()))?;
            svc.app_policy(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?
        };
        Ok(Response::new(app_policy_to_response(&app_id, policy)?))
    }

    async fn update_app_policy(
        &self,
        req: Request<UpdateAppPolicyRequest>,
    ) -> Result<Response<AppPolicyResponse>, Status> {
        let r = req.into_inner();
        let app_id = AppId::parse(&r.id).map_err(|e| Status::invalid_argument(e.to_string()))?;

        let mut to_grant = Vec::with_capacity(r.grant_permissions.len());
        for raw in &r.grant_permissions {
            to_grant.push(
                raw.parse::<PluginPermission>()
                    .map_err(Status::invalid_argument)?,
            );
        }
        let mut to_revoke = Vec::with_capacity(r.revoke_permissions.len());
        for raw in &r.revoke_permissions {
            to_revoke.push(
                raw.parse::<PluginPermission>()
                    .map_err(Status::invalid_argument)?,
            );
        }

        let updated = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let _ = svc
                .info(&app_id)
                .map_err(|e| Status::not_found(e.to_string()))?;
            let existing = svc
                .app_policy(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            let mut perms = existing
                .as_ref()
                .map(|p| p.permissions.clone())
                .unwrap_or_default();
            for p in to_grant {
                perms.insert(p);
            }
            for p in to_revoke {
                perms.remove(&p);
            }
            let allow_unsandboxed = r
                .allow_unsandboxed
                .unwrap_or_else(|| existing.as_ref().is_some_and(|p| p.allow_unsandboxed));
            let policy = AppPolicy {
                app_id: app_id.clone(),
                permissions: perms,
                allow_unsandboxed,
                updated_at: Utc::now(),
            };
            svc.set_app_policy(&policy)
                .map_err(|e| Status::internal(e.to_string()))?;
            policy
        };

        Ok(Response::new(app_policy_to_response(
            &app_id,
            Some(updated),
        )?))
    }

    async fn launch(
        &self,
        req: Request<LaunchAppRequest>,
    ) -> Result<Response<SessionResponse>, Status> {
        let r = req.into_inner();
        let app_id = AppId::parse(&r.id).map_err(|e| Status::invalid_argument(e.to_string()))?;

        let (app, approval, app_policy, existing_active) = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let app = svc
                .info(&app_id)
                .map_err(|e| Status::not_found(e.to_string()))?;
            let approval = svc
                .plugin_approval(&app.runtime_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            let app_policy = svc
                .app_policy(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            let active = svc
                .all_active_sessions()
                .map_err(|e| Status::internal(e.to_string()))?;
            (app, approval, app_policy, active)
        };

        let session_id = if r.session_id.trim().is_empty() {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            format!("{app_id}-{ts}")
        } else {
            r.session_id
        };
        rill_bridge_plugin_host::validate_session_id(&session_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;

        // Prevent duplicate active session IDs atomically across concurrent Launch RPCs.
        if existing_active.iter().any(|s| s.session_id == session_id) {
            return Err(Status::already_exists(format!(
                "session '{session_id}' is already active"
            )));
        }
        {
            let mut reserved = self
                .inner
                .reserved_sessions
                .lock()
                .expect("reserved_sessions mutex poisoned");
            if !reserved.insert(session_id.clone()) {
                return Err(Status::already_exists(format!(
                    "session '{session_id}' launch is already in progress"
                )));
            }
        }
        let _reservation = SessionReservationGuard {
            inner: self.inner.clone(),
            session_id: session_id.clone(),
        };

        let discovered = self.inner.discover();
        let plugin = discovered.get(&app.runtime_id).ok_or_else(|| {
            Status::failed_precondition(format!(
                "no plugin manifest discovered for runtime '{}'",
                app.runtime_id
            ))
        })?;

        let approval = approval.ok_or_else(|| {
            Status::failed_precondition(format!(
                "plugin '{}' is not approved (run `rill-bridge plugin approve` first)",
                app.runtime_id
            ))
        })?;

        let mut extra_env: BTreeMap<String, String> = r.env.into_iter().collect();
        if r.disable_mono_gecko {
            extra_env.insert("WINEDLLOVERRIDES".to_owned(), "mscoree,mshtml=".to_owned());
        }

        // Gate sandbox opt-out behind an explicit persisted per-application trust policy.
        let allow_unsandboxed = app_policy.as_ref().is_some_and(|p| p.allow_unsandboxed);
        if r.no_sandbox && !allow_unsandboxed {
            return Err(Status::permission_denied(format!(
                "sandbox opt-out refused: app '{}' has no persisted allow_unsandboxed policy",
                app_id
            )));
        }
        let sandbox_mode = if r.no_sandbox {
            SandboxMode::Disabled
        } else {
            self.inner.sandbox_mode
        };

        // Compute effective application permissions as the intersection of the plugin's
        // approved permissions and the app's own persisted permission record (fail closed).
        let effective_app_permissions: BTreeSet<rill_bridge_api::PluginPermission> =
            match &app_policy {
                Some(p) => approval
                    .approved_permissions
                    .intersection(&p.permissions)
                    .copied()
                    .collect(),
                None => BTreeSet::new(),
            };

        let managed_app_dir = (app.managed_dir.is_dir()
            && app.executable_path.starts_with(&app.managed_dir))
        .then_some(app.managed_dir.clone());

        // Construct a single-launch LaunchPolicy using persisted approved runners.
        // We register the manifest on the daemon's persistent supervisor (no global lock across await).
        self.inner
            .supervisor
            .register_manifest(plugin.manifest.clone(), &plugin.plugin_dir)
            .map_err(|e| Status::internal(e.to_string()))?;

        let socket = self
            .inner
            .supervisor
            .ensure_started(&app.runtime_id, Some(&approval))
            .await
            .map_err(|e| Status::failed_precondition(e.to_string()))?;

        self.inner.emit(
            LifecycleEventKind::RuntimeStateChanged,
            "",
            app.runtime_id.as_str(),
            "",
            "ready",
        );

        let host_prefix_dir = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            svc.paths()
                .runtime_root(&app.runtime_id)
                .join(app_id.as_str())
        };
        fs::create_dir_all(&host_prefix_dir)
            .map_err(|e| Status::internal(format!("failed to create prefix dir: {e}")))?;

        let channel = rill_bridge_plugin_host::connect_unix_socket(&socket)
            .await
            .map_err(Status::unavailable)?;
        let mut client =
            rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient::new(channel);
        let working_dir = app
            .executable_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let launch_resp = tokio::time::timeout(
            Duration::from_secs(15),
            client.launch(rill_bridge_proto::v1::LaunchRequest {
                session_id: session_id.clone(),
                app_id: app_id.as_str().to_owned(),
                executable_path: app.executable_path.to_string_lossy().into_owned(),
                runtime_env_path: host_prefix_dir.to_string_lossy().into_owned(),
                args: r.args,
                env: extra_env.into_iter().collect(),
                working_dir,
                deadline_unix_ms: 0,
            }),
        )
        .await
        .map_err(|_| Status::deadline_exceeded("plugin Launch RPC timed out after 15s"))?
        .map_err(|s| Status::internal(format!("plugin Launch RPC failed: {s}")))?
        .into_inner();

        let plan = launch_resp
            .plan
            .ok_or_else(|| Status::internal("plugin did not return a LaunchPlan"))?;

        let (apps_dir, runtimes_dir, state_dir) = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            (
                svc.paths().apps_dir.clone(),
                svc.paths().runtimes_dir.clone(),
                svc.paths().state_dir.clone(),
            )
        };

        let policy = rill_bridge_plugin_host::LaunchPolicy::new(
            approval.approved_runners,
            effective_app_permissions,
            vec![apps_dir, runtimes_dir],
        );

        let mut host_mounts = Vec::new();
        if let Some(dir) = managed_app_dir {
            let dir_str = dir.to_string_lossy().into_owned();
            host_mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                host_path: dir_str.clone(),
                target_path: dir_str,
                read_only: true,
            });
        } else {
            let exe_str = app.executable_path.to_string_lossy().into_owned();
            host_mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                host_path: exe_str.clone(),
                target_path: exe_str,
                read_only: true,
            });
        }
        let prefix_str = host_prefix_dir.to_string_lossy().into_owned();
        host_mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
            host_path: prefix_str.clone(),
            target_path: prefix_str,
            read_only: false,
        });

        let log_path = state_dir.join("logs").join(format!("{session_id}.log"));
        let use_scope = !r.no_scope;
        let sid_owned = session_id.clone();
        let app_id_owned = app_id.clone();
        let rt_id_owned = app.runtime_id.clone();
        let inner_for_exit = self.inner.clone();
        let sid_for_exit = session_id.clone();
        let app_for_exit = app_id.as_str().to_owned();
        let rt_for_exit = app.runtime_id.as_str().to_owned();
        let exit_state = Arc::new(Mutex::new(LaunchExitState::Pending { early_exit: None }));
        let exit_state_for_cb = exit_state.clone();
        let on_exit: rill_bridge_plugin_host::ExitCallback = Box::new(move |exit_code| {
            let should_finalize = {
                let mut st = exit_state_for_cb.lock().expect("exit_state mutex poisoned");
                match &mut *st {
                    LaunchExitState::Pending { early_exit } => {
                        *early_exit = Some(exit_code);
                        false
                    }
                    LaunchExitState::Recorded => true,
                }
            };
            if should_finalize {
                let _ = inner_for_exit
                    .service
                    .lock()
                    .expect("service mutex poisoned")
                    .update_session_state(
                        &sid_for_exit,
                        SessionState::Stopped,
                        Some(Utc::now()),
                        exit_code,
                    );
                inner_for_exit.emit(
                    LifecycleEventKind::AppExited,
                    &app_for_exit,
                    &rt_for_exit,
                    &sid_for_exit,
                    format!("natural exit (code={exit_code:?})"),
                );
            }
        });
        let mut session = tokio::task::spawn_blocking(move || {
            rill_bridge_plugin_host::spawn_launch_plan_with_exit(
                &plan,
                &policy,
                &host_mounts,
                Some(&log_path),
                &sid_owned,
                &app_id_owned,
                &rt_id_owned,
                use_scope,
                sandbox_mode,
                Some(on_exit),
            )
        })
        .await
        .map_err(|e| Status::internal(format!("launch worker panicked: {e}")))?
        .map_err(|e| Status::failed_precondition(e.to_string()))?;

        {
            let mut st = exit_state.lock().expect("exit_state mutex poisoned");
            let early_exit = match *st {
                LaunchExitState::Pending { early_exit } => early_exit,
                LaunchExitState::Recorded => None,
            };
            if let Some(code) = early_exit {
                session.state = SessionState::Stopped;
                session.ended_at = Some(Utc::now());
                session.exit_code = code;
            }
            {
                let svc = self.inner.service.lock().expect("service mutex poisoned");
                svc.record_session(&session)
                    .map_err(|e| Status::internal(e.to_string()))?;
                let _ = svc.mark_app_ready(&app_id, &host_prefix_dir);
            }
            self.inner.emit(
                LifecycleEventKind::AppLaunched,
                app_id.as_str(),
                app.runtime_id.as_str(),
                &session.session_id,
                format!("launched '{}' (pid {:?})", app_id, session.pid),
            );
            if let Some(code) = early_exit {
                self.inner.emit(
                    LifecycleEventKind::AppExited,
                    app_id.as_str(),
                    app.runtime_id.as_str(),
                    &session.session_id,
                    format!("natural exit (code={code:?})"),
                );
            }
            *st = LaunchExitState::Recorded;
        }

        Ok(Response::new(SessionResponse {
            json: to_json(&session)?,
        }))
    }

    async fn list_sessions(
        &self,
        req: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let rt_filter = req.into_inner().runtime_id;
        let sessions = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            if rt_filter.trim().is_empty() {
                svc.all_active_sessions()
            } else {
                let rt_id = RuntimeId::parse(rt_filter)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?;
                svc.active_sessions(&rt_id)
            }
            .map_err(|e| Status::internal(e.to_string()))?
        };
        Ok(Response::new(ListSessionsResponse {
            json: to_json(&sessions)?,
        }))
    }

    async fn stop_session(
        &self,
        req: Request<StopSessionRequest>,
    ) -> Result<Response<StopSessionResponse>, Status> {
        let r = req.into_inner();
        let stopped = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .stop_session(&r.session_id, r.force)
            .map_err(|e| Status::not_found(e.to_string()))?;
        self.inner.emit(
            LifecycleEventKind::AppExited,
            "",
            "",
            &r.session_id,
            format!("stopped={stopped}"),
        );
        Ok(Response::new(StopSessionResponse {
            session_id: r.session_id,
            stopped,
        }))
    }

    async fn remove_app(
        &self,
        req: Request<RemoveAppRequest>,
    ) -> Result<Response<RemoveAppResponse>, Status> {
        let r = req.into_inner();
        let app_id = AppId::parse(&r.id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let res = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .remove(
                &app_id,
                &RemoveOptions {
                    purge_data: r.purge_data,
                },
            )
            .map_err(|e| Status::not_found(e.to_string()))?;
        self.inner.emit(
            LifecycleEventKind::AppRemoved,
            app_id.as_str(),
            "",
            "",
            format!("removed '{}' (purge={})", app_id, r.purge_data),
        );
        Ok(Response::new(RemoveAppResponse {
            json: to_json(&res)?,
        }))
    }

    async fn list_plugins(
        &self,
        _req: Request<Empty>,
    ) -> Result<Response<ListPluginsResponse>, Status> {
        let discovered = self.inner.discover();
        let mut plugins = Vec::with_capacity(discovered.len());
        for (id, d) in discovered {
            let approval = self
                .inner
                .service
                .lock()
                .expect("service mutex poisoned")
                .plugin_approval(&id)
                .ok()
                .flatten();
            let state = self
                .inner
                .supervisor
                .status(&id)
                .await
                .map(|s| format!("{:?}", s.state))
                .unwrap_or_else(|_| "Discovered".to_owned());
            plugins.push(DiscoveredPluginInfo {
                id: id.as_str().to_owned(),
                version: d.manifest.version,
                display_name: d.manifest.display_name.unwrap_or_default(),
                manifest_path: d.manifest_path.to_string_lossy().into_owned(),
                plugin_dir: d.plugin_dir.to_string_lossy().into_owned(),
                approved: approval.is_some(),
                approved_sha256: approval
                    .as_ref()
                    .and_then(|a| a.approved_sha256.clone())
                    .unwrap_or_default(),
                approved_permissions: approval
                    .as_ref()
                    .map(|a| {
                        a.approved_permissions
                            .iter()
                            .map(|p| p.to_string())
                            .collect()
                    })
                    .unwrap_or_default(),
                approved_runners: approval
                    .as_ref()
                    .map(|a| {
                        a.approved_runners
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect()
                    })
                    .unwrap_or_default(),
                supervisor_state: state,
            });
        }
        Ok(Response::new(ListPluginsResponse { plugins }))
    }

    async fn approve_plugin(
        &self,
        req: Request<ApprovePluginRequest>,
    ) -> Result<Response<ApprovePluginResponse>, Status> {
        let r = req.into_inner();
        let rt_id =
            RuntimeId::parse(&r.plugin_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let discovered = self.inner.discover();
        let plugin = discovered.get(&rt_id).ok_or_else(|| {
            Status::not_found(format!(
                "plugin '{rt_id}' was not found in plugin search dirs"
            ))
        })?;
        let runners: BTreeSet<PathBuf> =
            r.approved_runners.into_iter().map(PathBuf::from).collect();
        let approval = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .approve_plugin_with_runners(&plugin.manifest_path, &plugin.plugin_dir, runners)
            .map_err(|e| Status::internal(e.to_string()))?;
        self.inner.emit(
            LifecycleEventKind::RuntimeStateChanged,
            "",
            rt_id.as_str(),
            "",
            "approved",
        );
        Ok(Response::new(ApprovePluginResponse {
            json: to_json(&serde_json::json!({
                "plugin_id": approval.plugin_id,
                "plugin_version": approval.plugin_version,
                "approved_sha256": approval.approved_sha256,
                "approved_permissions": approval.approved_permissions,
                "approved_runners": approval.approved_runners,
                "approved_at": approval.approved_at,
            }))?,
        }))
    }

    async fn watch_events(
        &self,
        _req: Request<WatchEventsRequest>,
    ) -> Result<Response<Self::WatchEventsStream>, Status> {
        let rx = self.inner.events_tx.subscribe();
        let stream =
            tokio_stream::StreamExt::filter_map(BroadcastStream::new(rx), |item| item.ok().map(Ok));
        Ok(Response::new(Box::pin(stream)))
    }
}

/// Incoming Unix stream wrapper enforcing same-user peer credential verification
/// on every connection before `tonic` processes any RPC.
struct SameUidIncoming {
    listener: UnixListener,
    expected_uid: u32,
}

impl Stream for SameUidIncoming {
    type Item = Result<UnixStream, std::io::Error>;

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match this.listener.poll_accept(cx) {
                std::task::Poll::Ready(Ok((stream, _addr))) => match stream.peer_cred() {
                    Ok(cred) if cred.uid() == this.expected_uid => {
                        return std::task::Poll::Ready(Some(Ok(stream)));
                    }
                    Ok(cred) => {
                        warn!(
                            peer_uid = cred.uid(),
                            expected_uid = this.expected_uid,
                            "rejected daemon connection from different UID"
                        );
                        continue;
                    }
                    Err(err) => {
                        warn!(error = %err, "rejected daemon connection without peer credentials");
                        continue;
                    }
                },
                std::task::Poll::Ready(Err(err)) => {
                    return std::task::Poll::Ready(Some(Err(err)));
                }
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }
}

/// Binds `$XDG_RUNTIME_DIR/rill-bridge/bridge.sock` (mode `0700` dir, `0600` socket),
/// runs session reconciliation, enforces same-user peer credentials, and shuts down
/// gracefully without terminating running application scopes.
pub async fn serve_daemon<F>(
    config: DaemonConfig,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send,
{
    let (daemon, summary) = BridgeDaemon::open(&config)?;
    info!(
        active_kept = summary.active_kept,
        stale_marked_stopped = summary.stale_marked_stopped,
        socket = %config.socket_path.display(),
        "reconciled sessions on daemon startup"
    );

    let _instance_lock = if let Some(parent) = config.socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        Some(acquire_instance_lock(&parent.join("bridge.lock"))?)
    } else {
        None
    };
    if config.socket_path.exists() {
        fs::remove_file(&config.socket_path)?;
    }

    let listener = UnixListener::bind(&config.socket_path)?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;

    let incoming = SameUidIncoming {
        listener,
        expected_uid: current_uid(),
    };
    let supervisor = daemon.supervisor();

    let result = Server::builder()
        .add_service(BridgeHostServer::new(daemon))
        .serve_with_incoming_shutdown(incoming, shutdown)
        .await;

    // Stop supervised plugins cleanly on exit, NEVER stopping app systemd scopes.
    supervisor.shutdown_all().await;
    let _ = fs::remove_file(&config.socket_path);
    result?;
    Ok(())
}

/// Helper to check whether a daemon socket file path looks usable.
pub fn socket_exists(path: &Path) -> bool {
    path.exists()
}
