//! Persistent unprivileged per-user daemon (`rill-bridged`) for Rill Bridge.
//!
//! Owns the SQLite registry, plugin discovery/approvals, lazy `PluginSupervisor`,
//! session reconciliation, `JobManager`, and lifecycle event stream over a
//! same-user-verified Unix domain socket at `$XDG_RUNTIME_DIR/rill-bridge/bridge.sock`.

pub mod auth;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use tokio::net::UnixListener;
use tokio::sync::broadcast;
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use tracing::{info, warn};

pub use auth::{
    AuthorizedIncoming, CallerKind, CgroupCheck, PeerContext, SocketRole, admin_socket_for,
    classify_peer, detect_app_scope_from_cgroup, require_broker_admin, session_id_from_app_scope,
};
use rill_bridge_api::{
    AppId, ImportRequest, PermissionGrantKind, PermissionGrantRecord, PermissionRequestRecord,
    PermissionRequestStatus, PluginPermission, RemoveOptions, RuntimeId, SessionState,
    permission_requires_restart, validate_request_reason, validate_resource_scope,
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
    ListAppsResponse, ListPermissionGrantsRequest, ListPermissionGrantsResponse,
    ListPermissionRequestsRequest, ListPermissionRequestsResponse, ListPluginsResponse,
    ListSessionsRequest, ListSessionsResponse, PermissionDecision, PermissionGrantInfo,
    PermissionRequestInfo, PermissionRequestInput, RemoveAppRequest, RemoveAppResponse,
    ResolvePermissionRequestInput, ResolvePermissionRequestResponse, RevokePermissionRequest,
    RevokePermissionResponse, RuntimesResponse, SessionResponse, StopSessionRequest,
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

/// Maximum new permission requests accepted per app within [`PERMISSION_REQUEST_WINDOW`].
const MAX_PERMISSION_REQUESTS_PER_WINDOW: usize = 5;
/// Sliding window for per-application permission-request rate limiting.
const PERMISSION_REQUEST_WINDOW: Duration = Duration::from_secs(60);

struct DaemonInner {
    service: Mutex<BridgeService>,
    supervisor: Arc<PluginSupervisor>,
    _jobs: JobManager,
    plugin_dirs: Vec<PathBuf>,
    sandbox_mode: SandboxMode,
    events_tx: broadcast::Sender<LifecycleEvent>,
    /// In-flight session IDs reserved atomically across async plugin startup/RPCs.
    reserved_sessions: Mutex<HashSet<String>>,
    /// Per-app sliding-window timestamps for permission-request rate limiting.
    request_rate_limits: Mutex<HashMap<String, VecDeque<Instant>>>,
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
                request_rate_limits: Mutex::new(HashMap::new()),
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

fn generate_broker_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}-{ts}-{seq}")
}

#[allow(clippy::result_large_err)]
fn permission_request_to_proto(
    rec: &PermissionRequestRecord,
) -> Result<PermissionRequestInfo, Status> {
    Ok(PermissionRequestInfo {
        request_id: rec.request_id.clone(),
        app_id: rec.app_id.as_str().to_owned(),
        permission: rec.permission.as_str().to_owned(),
        resource_scope: rec.resource_scope.clone().unwrap_or_default(),
        reason: rec.reason.clone(),
        status: rec.status.as_str().to_owned(),
        created_at: rec.created_at.to_rfc3339(),
        resolved_at: rec.resolved_at.map(|d| d.to_rfc3339()).unwrap_or_default(),
        resolved_by: rec.resolved_by.clone().unwrap_or_default(),
        expires_at: rec.expires_at.map(|d| d.to_rfc3339()).unwrap_or_default(),
        json: to_json(rec)?,
    })
}

fn permission_grant_to_proto(rec: &PermissionGrantRecord) -> PermissionGrantInfo {
    let now = Utc::now();
    PermissionGrantInfo {
        grant_id: rec.grant_id.clone(),
        app_id: rec.app_id.as_str().to_owned(),
        permission: rec.permission.as_str().to_owned(),
        grant_kind: rec.grant_kind.as_str().to_owned(),
        resource_scope: rec.resource_scope.clone().unwrap_or_default(),
        created_at: rec.created_at.to_rfc3339(),
        expires_at: rec.expires_at.map(|d| d.to_rfc3339()).unwrap_or_default(),
        revoked_at: rec.revoked_at.map(|d| d.to_rfc3339()).unwrap_or_default(),
        granted_by: rec.granted_by.clone(),
        active: rec.is_active_at(now),
        expires_future_launches_only: rec.grant_kind == PermissionGrantKind::Temporary,
    }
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
        let _admin = require_broker_admin(&req)?;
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
            for p in &to_grant {
                perms.insert(*p);
            }
            for p in &to_revoke {
                perms.remove(p);
                let _ = svc.revoke_permission_grants(&app_id, *p, None);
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

    async fn request_permission(
        &self,
        req: Request<PermissionRequestInput>,
    ) -> Result<Response<PermissionRequestInfo>, Status> {
        // Callable on bridge.sock: ONLY records a pending request and emits an
        // event for Rill-Shell / Rill-Security. Never grants permission!
        // Unknown/unverifiable callers are rejected outright.
        let ctx = req
            .extensions()
            .get::<PeerContext>()
            .cloned()
            .ok_or_else(|| {
                Status::permission_denied("missing peer authorization context; failing closed")
            })?;
        if ctx.caller_kind == CallerKind::Unknown {
            return Err(Status::permission_denied(
                "permission request refused: caller identity could not be verified",
            ));
        }

        let r = req.into_inner();
        let permission = r
            .permission
            .parse::<PluginPermission>()
            .map_err(Status::invalid_argument)?;
        let resource_scope = if r.resource_scope.is_empty() {
            None
        } else {
            Some(validate_resource_scope(&r.resource_scope).map_err(Status::invalid_argument)?)
        };
        let reason = validate_request_reason(&r.reason).map_err(Status::invalid_argument)?;

        let app_id = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            if ctx.caller_kind == CallerKind::Application {
                // Bind app-originated requests strictly to the authenticated session's app_id.
                let scope = ctx.app_scope.as_deref().ok_or_else(|| {
                    Status::permission_denied("application caller missing verified scope identity")
                })?;
                let sid = session_id_from_app_scope(scope).ok_or_else(|| {
                    Status::permission_denied(format!(
                        "unrecognized managed application scope '{scope}'"
                    ))
                })?;
                let session = svc
                    .all_active_sessions()
                    .map_err(|e| Status::internal(e.to_string()))?
                    .into_iter()
                    .find(|s| s.session_id == sid || s.unit_name == scope)
                    .ok_or_else(|| {
                        Status::permission_denied(format!(
                            "no active host-tracked session matches scope '{scope}'"
                        ))
                    })?;
                if !r.app_id.trim().is_empty() && r.app_id.trim() != session.app_id.as_str() {
                    return Err(Status::permission_denied(format!(
                        "spoofed app_id '{}' does not match authenticated session app '{}'",
                        r.app_id, session.app_id
                    )));
                }
                session.app_id
            } else {
                let parsed =
                    AppId::parse(&r.app_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
                let _ = svc
                    .info(&parsed)
                    .map_err(|e| Status::not_found(e.to_string()))?;
                parsed
            }
        };

        // Deduplicate: reject if an identical pending request already exists.
        {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let existing_pending = svc
                .list_permission_requests(Some(&app_id), true)
                .map_err(|e| Status::internal(e.to_string()))?;
            if let Some(dup) = existing_pending
                .iter()
                .find(|p| p.permission == permission && p.resource_scope == resource_scope)
            {
                return Err(Status::already_exists(format!(
                    "pending permission request '{}' already exists for app '{}' and permission '{}'",
                    dup.request_id, app_id, permission
                )));
            }
        }

        // Per-app sliding-window rate limit to prevent popup spam.
        {
            let now_inst = Instant::now();
            let mut limits = self
                .inner
                .request_rate_limits
                .lock()
                .expect("request_rate_limits mutex poisoned");
            let q = limits.entry(app_id.as_str().to_owned()).or_default();
            while let Some(&front) = q.front() {
                if now_inst.duration_since(front) >= PERMISSION_REQUEST_WINDOW {
                    q.pop_front();
                } else {
                    break;
                }
            }
            if q.len() >= MAX_PERMISSION_REQUESTS_PER_WINDOW {
                return Err(Status::resource_exhausted(format!(
                    "rate limit exceeded: app '{}' submitted more than {} permission requests in {}s",
                    app_id,
                    MAX_PERMISSION_REQUESTS_PER_WINDOW,
                    PERMISSION_REQUEST_WINDOW.as_secs()
                )));
            }
            q.push_back(now_inst);
        }

        let rec = PermissionRequestRecord {
            request_id: generate_broker_id("req"),
            app_id: app_id.clone(),
            permission,
            resource_scope: resource_scope.clone(),
            reason,
            status: PermissionRequestStatus::Pending,
            created_at: Utc::now(),
            resolved_at: None,
            resolved_by: None,
            expires_at: None,
        };
        self.inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .insert_permission_request(&rec)
            .map_err(|e| Status::internal(e.to_string()))?;

        self.inner.emit(
            LifecycleEventKind::PermissionRequested,
            app_id.as_str(),
            "",
            "",
            format!(
                "pending request {} for '{}' (scope={:?})",
                rec.request_id, permission, resource_scope
            ),
        );
        Ok(Response::new(permission_request_to_proto(&rec)?))
    }

    async fn list_permission_requests(
        &self,
        req: Request<ListPermissionRequestsRequest>,
    ) -> Result<Response<ListPermissionRequestsResponse>, Status> {
        let r = req.into_inner();
        let app_id = if r.app_id.trim().is_empty() {
            None
        } else {
            Some(AppId::parse(&r.app_id).map_err(|e| Status::invalid_argument(e.to_string()))?)
        };
        let records = self
            .inner
            .service
            .lock()
            .expect("service mutex poisoned")
            .list_permission_requests(app_id.as_ref(), r.pending_only)
            .map_err(|e| Status::internal(e.to_string()))?;
        let mut requests = Vec::with_capacity(records.len());
        for rec in &records {
            requests.push(permission_request_to_proto(rec)?);
        }
        Ok(Response::new(ListPermissionRequestsResponse {
            requests,
            json: to_json(&records)?,
        }))
    }

    async fn resolve_permission_request(
        &self,
        req: Request<ResolvePermissionRequestInput>,
    ) -> Result<Response<ResolvePermissionRequestResponse>, Status> {
        let _admin = require_broker_admin(&req)?;
        let r = req.into_inner();
        if r.request_id.trim().is_empty() {
            return Err(Status::invalid_argument("request_id cannot be empty"));
        }
        let decision = PermissionDecision::try_from(r.decision)
            .map_err(|_| Status::invalid_argument("invalid permission decision"))?;
        let now = Utc::now();
        let (status, grant_kind, expires_at) = match decision {
            PermissionDecision::Deny => (
                PermissionRequestStatus::Denied,
                PermissionGrantKind::Denied,
                None,
            ),
            PermissionDecision::Temporary => {
                if r.ttl_seconds == 0 || r.ttl_seconds > 365 * 24 * 3600 {
                    return Err(Status::invalid_argument(
                        "temporary grant ttl_seconds must be between 1 and 31536000",
                    ));
                }
                let exp = now + chrono::Duration::seconds(r.ttl_seconds as i64);
                (
                    PermissionRequestStatus::ApprovedTemporary,
                    PermissionGrantKind::Temporary,
                    Some(exp),
                )
            }
            PermissionDecision::Persistent => (
                PermissionRequestStatus::ApprovedPersistent,
                PermissionGrantKind::Persistent,
                None,
            ),
            PermissionDecision::Unspecified => {
                return Err(Status::invalid_argument(
                    "decision must be DENY, TEMPORARY, or PERSISTENT",
                ));
            }
        };
        let resolved_by = if r.resolved_by.trim().is_empty() {
            "cli-admin".to_owned()
        } else {
            validate_request_reason(&r.resolved_by).map_err(Status::invalid_argument)?
        };

        let (updated_req, grant, affected_sessions) = {
            let mut svc = self.inner.service.lock().expect("service mutex poisoned");
            let existing = svc
                .get_permission_request(&r.request_id)
                .map_err(|e| Status::internal(e.to_string()))?
                .ok_or_else(|| {
                    Status::not_found(format!("permission request '{}' not found", r.request_id))
                })?;
            if existing.status != PermissionRequestStatus::Pending {
                return Err(Status::failed_precondition(format!(
                    "permission request '{}' is already resolved ({})",
                    r.request_id, existing.status
                )));
            }
            // Never silently broaden a resource-specific grant into a permission-wide grant.
            // Denying a resource-specific request is safe and allowed.
            if existing.resource_scope.is_some()
                && matches!(
                    grant_kind,
                    PermissionGrantKind::Temporary | PermissionGrantKind::Persistent
                )
            {
                return Err(Status::failed_precondition(format!(
                    "cannot grant resource-specific permission '{}' with scope '{}': current bubblewrap runtime cannot enforce fine-grained resource scopes and refuses to broaden it to permission-wide access",
                    existing.permission,
                    existing.resource_scope.as_deref().unwrap_or_default()
                )));
            }
            let grant = PermissionGrantRecord {
                grant_id: generate_broker_id("grant"),
                app_id: existing.app_id.clone(),
                permission: existing.permission,
                grant_kind,
                resource_scope: existing.resource_scope.clone(),
                created_at: now,
                expires_at,
                revoked_at: None,
                granted_by: resolved_by.clone(),
            };
            svc.resolve_permission_request(&r.request_id, status, &resolved_by, expires_at, &grant)
                .map_err(|e| Status::internal(e.to_string()))?;

            // If explicitly denied, also remove from legacy app_policy.permissions so
            // deny always takes effect cleanly.
            if grant_kind == PermissionGrantKind::Denied
                && let Some(mut policy) = svc
                    .app_policy(&existing.app_id)
                    .map_err(|e| Status::internal(e.to_string()))?
            {
                policy.permissions.remove(&existing.permission);
                policy.updated_at = now;
                let _ = svc.set_app_policy(&policy);
            }

            let active: Vec<String> = svc
                .all_active_sessions()
                .map_err(|e| Status::internal(e.to_string()))?
                .into_iter()
                .filter(|s| s.app_id == existing.app_id)
                .map(|s| s.session_id)
                .collect();

            let updated_req = PermissionRequestRecord {
                status,
                resolved_at: Some(now),
                resolved_by: Some(resolved_by.clone()),
                expires_at,
                ..existing
            };
            (updated_req, grant, active)
        };

        let restart_required =
            !affected_sessions.is_empty() && permission_requires_restart(updated_req.permission);
        self.inner.emit(
            LifecycleEventKind::PermissionResolved,
            updated_req.app_id.as_str(),
            "",
            "",
            format!(
                "request {} resolved as {} by {}",
                updated_req.request_id, updated_req.status, resolved_by
            ),
        );

        let json = to_json(&serde_json::json!({
            "request": updated_req,
            "grant": grant,
            "restart_required": restart_required,
            "affected_sessions": affected_sessions,
        }))?;
        Ok(Response::new(ResolvePermissionRequestResponse {
            request: Some(permission_request_to_proto(&updated_req)?),
            grant: Some(permission_grant_to_proto(&grant)),
            restart_required,
            affected_sessions,
            json,
        }))
    }

    async fn list_permission_grants(
        &self,
        req: Request<ListPermissionGrantsRequest>,
    ) -> Result<Response<ListPermissionGrantsResponse>, Status> {
        let app_id = AppId::parse(req.into_inner().app_id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let records = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let _ = svc
                .info(&app_id)
                .map_err(|e| Status::not_found(e.to_string()))?;
            svc.list_permission_grants(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?
        };
        let grants: Vec<PermissionGrantInfo> =
            records.iter().map(permission_grant_to_proto).collect();
        Ok(Response::new(ListPermissionGrantsResponse {
            grants,
            json: to_json(&records)?,
        }))
    }

    async fn revoke_permission(
        &self,
        req: Request<RevokePermissionRequest>,
    ) -> Result<Response<RevokePermissionResponse>, Status> {
        let _admin = require_broker_admin(&req)?;
        let r = req.into_inner();
        let app_id =
            AppId::parse(&r.app_id).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let permission = r
            .permission
            .parse::<PluginPermission>()
            .map_err(Status::invalid_argument)?;
        let scope = if r.resource_scope.is_empty() {
            None
        } else {
            Some(validate_resource_scope(&r.resource_scope).map_err(Status::invalid_argument)?)
        };

        let (revoked_count, affected_sessions) = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let _ = svc
                .info(&app_id)
                .map_err(|e| Status::not_found(e.to_string()))?;
            let count = svc
                .revoke_permission_grants(&app_id, permission, scope.as_deref())
                .map_err(|e| Status::internal(e.to_string()))?;
            // Also strip from legacy app_policy.permissions when revoking permission-wide.
            if scope.is_none()
                && let Some(mut policy) = svc
                    .app_policy(&app_id)
                    .map_err(|e| Status::internal(e.to_string()))?
                && policy.permissions.remove(&permission)
            {
                policy.updated_at = Utc::now();
                let _ = svc.set_app_policy(&policy);
            }
            let active: Vec<String> = svc
                .all_active_sessions()
                .map_err(|e| Status::internal(e.to_string()))?
                .into_iter()
                .filter(|s| s.app_id == app_id)
                .map(|s| s.session_id)
                .collect();
            (count, active)
        };

        let restart_required =
            !affected_sessions.is_empty() && permission_requires_restart(permission);
        let note = if restart_required {
            format!(
                "revoked '{permission}': future launches are blocked immediately, but {} running session(s) retain existing bind mounts and open file/device handles until stopped or restarted",
                affected_sessions.len()
            )
        } else {
            format!(
                "revoked '{permission}' for '{app_id}': future launches are blocked immediately"
            )
        };
        self.inner.emit(
            LifecycleEventKind::PermissionRevoked,
            app_id.as_str(),
            "",
            "",
            note.clone(),
        );
        let json = to_json(&serde_json::json!({
            "app_id": app_id.as_str(),
            "permission": permission.as_str(),
            "resource_scope": scope,
            "revoked_count": revoked_count,
            "future_launches_blocked": true,
            "running_sessions_affected": restart_required,
            "restart_required": restart_required,
            "affected_sessions": affected_sessions,
            "note": note,
        }))?;
        Ok(Response::new(RevokePermissionResponse {
            revoked_count: revoked_count as u32,
            restart_required,
            affected_sessions,
            note,
            json,
            future_launches_blocked: true,
            running_sessions_affected: restart_required,
        }))
    }

    async fn launch(
        &self,
        req: Request<LaunchAppRequest>,
    ) -> Result<Response<SessionResponse>, Status> {
        let caller_is_admin = req
            .extensions()
            .get::<PeerContext>()
            .is_some_and(|c| c.caller_kind == CallerKind::BrokerAdmin);
        let r = req.into_inner();
        // Prevent untrusted/application callers from disabling mandatory isolation or scope tracking.
        if r.no_scope && !caller_is_admin {
            return Err(Status::permission_denied(
                "disabling systemd scope tracking (no_scope) requires trusted broker/admin socket (admin.sock)",
            ));
        }
        if r.no_sandbox && !caller_is_admin {
            return Err(Status::permission_denied(
                "disabling sandbox isolation (no_sandbox) requires trusted broker/admin socket (admin.sock)",
            ));
        }
        let app_id = AppId::parse(&r.id).map_err(|e| Status::invalid_argument(e.to_string()))?;

        let (app, approval, app_policy, grants, existing_active) = {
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
            let grants = svc
                .list_permission_grants(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            let active = svc
                .all_active_sessions()
                .map_err(|e| Status::internal(e.to_string()))?;
            (app, approval, app_policy, grants, active)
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

        // Compute effective application permissions:
        //   (app_policy.permissions ∪ active persistent/temporary grants)
        //     \ active explicit denials
        //     ∩ plugin's approved permissions (fail closed).
        let now = Utc::now();
        let mut granted_for_app: BTreeSet<PluginPermission> = app_policy
            .as_ref()
            .map(|p| p.permissions.clone())
            .unwrap_or_default();
        let mut denied_for_app: BTreeSet<PluginPermission> = BTreeSet::new();
        for g in &grants {
            if !g.is_active_at(now) {
                continue;
            }
            match g.grant_kind {
                PermissionGrantKind::Persistent | PermissionGrantKind::Temporary => {
                    // Never silently broaden a resource-specific grant to permission-wide access.
                    if g.resource_scope.is_none() {
                        granted_for_app.insert(g.permission);
                    }
                }
                PermissionGrantKind::Denied => {
                    // Explicit deny (permission-wide or resource-specific) always blocks.
                    denied_for_app.insert(g.permission);
                }
            }
        }
        for denied in &denied_for_app {
            granted_for_app.remove(denied);
        }
        let effective_app_permissions: BTreeSet<PluginPermission> = approval
            .approved_permissions
            .intersection(&granted_for_app)
            .copied()
            .collect();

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
        // Mount approved external runtime install roots (e.g. custom Rill-Wine prefixes) read-only.
        let runtime_roots: BTreeSet<PathBuf> = policy
            .approved_runners
            .iter()
            .filter_map(|r| rill_bridge_plugin_host::runtime_install_root(r))
            .collect();
        for root in runtime_roots {
            let root_str = root.to_string_lossy().into_owned();
            host_mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                host_path: root_str.clone(),
                target_path: root_str,
                read_only: true,
            });
        }

        // Attach Unified Application Filesystem v1 mounts (Local/Roaming AppData, cache, and persisted granted user://).
        let (appfs_paths, grants) = {
            let svc = self.inner.service.lock().expect("service mutex poisoned");
            let g = svc
                .appfs_grant_set_for_app(&app_id)
                .map_err(|e| Status::internal(e.to_string()))?;
            (svc.paths().clone(), g)
        };
        if let Ok(appfs_mounts) = rill_bridge_core::prepare_appfs_host_mounts(
            &app_id,
            &app.runtime_id,
            &appfs_paths,
            &grants,
        ) {
            host_mounts.extend(appfs_mounts);
        }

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
        let overlays = rill_bridge_core::resolve_prefix_overlays(&host_prefix_dir, &appfs_paths);
        let mut session = tokio::task::spawn_blocking(move || {
            rill_bridge_plugin_host::spawn_launch_plan_with_overlays(
                &plan,
                &policy,
                &host_mounts,
                &overlays,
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
        let _admin = require_broker_admin(&req)?;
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
        let _admin = require_broker_admin(&req)?;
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

/// Binds both `$XDG_RUNTIME_DIR/rill-bridge/bridge.sock` (unprivileged/app-facing,
/// mode `0600`) and `$XDG_RUNTIME_DIR/rill-bridge/admin.sock` (trusted broker/admin,
/// mode `0600`) inside a `0700` directory with an exclusive `flock` single-instance lock.
///
/// Both sockets enforce `SO_PEERCRED` UID verification and `/proc/<pid>/cgroup`
/// app-scope classification. Same-UID verification on `bridge.sock` alone is never
/// treated as authorization for policy mutations or plugin approvals.
///
/// Graceful shutdown stops supervised plugins without terminating running app scopes.
pub async fn serve_daemon<F>(
    config: DaemonConfig,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>>
where
    F: std::future::Future<Output = ()> + Send,
{
    let (daemon, summary) = BridgeDaemon::open(&config)?;
    let admin_socket = admin_socket_for(&config.socket_path);
    info!(
        active_kept = summary.active_kept,
        stale_marked_stopped = summary.stale_marked_stopped,
        socket = %config.socket_path.display(),
        admin_socket = %admin_socket.display(),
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
    if admin_socket.exists() {
        fs::remove_file(&admin_socket)?;
    }

    let expected_uid = current_uid();

    let app_listener = UnixListener::bind(&config.socket_path)?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    let app_incoming =
        AuthorizedIncoming::new(app_listener, expected_uid, SocketRole::Unprivileged);

    let admin_listener = UnixListener::bind(&admin_socket)?;
    fs::set_permissions(&admin_socket, fs::Permissions::from_mode(0o600))?;
    let admin_incoming =
        AuthorizedIncoming::new(admin_listener, expected_uid, SocketRole::BrokerAdmin);

    let supervisor = daemon.supervisor();
    let (stop_tx, stop_rx_app) = tokio::sync::watch::channel(false);
    let mut stop_rx_admin = stop_tx.subscribe();

    let app_daemon = daemon.clone();
    let app_task = tokio::spawn(async move {
        let mut rx = stop_rx_app;
        Server::builder()
            .add_service(BridgeHostServer::new(app_daemon))
            .serve_with_incoming_shutdown(app_incoming, async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    });

    let admin_daemon = daemon;
    let admin_task = tokio::spawn(async move {
        Server::builder()
            .add_service(BridgeHostServer::new(admin_daemon))
            .serve_with_incoming_shutdown(admin_incoming, async move {
                while !*stop_rx_admin.borrow() {
                    if stop_rx_admin.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    });

    shutdown.await;
    let _ = stop_tx.send(true);

    let app_res = app_task.await?;
    let admin_res = admin_task.await?;

    // Stop supervised plugins cleanly on exit, NEVER stopping app systemd scopes.
    supervisor.shutdown_all().await;
    let _ = fs::remove_file(&config.socket_path);
    let _ = fs::remove_file(&admin_socket);
    app_res?;
    admin_res?;
    Ok(())
}

/// Helper to check whether a daemon socket file path looks usable.
pub fn socket_exists(path: &Path) -> bool {
    path.exists()
}
