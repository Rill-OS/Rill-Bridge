//! Runtime orchestration and application lifecycle management for Rill Bridge.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use tracing::{info, warn};

use rill_bridge_api::{
    AppId, AppState, ApplicationRecord, BridgeError, BridgePaths, BridgeResult, CheckStatus,
    DoctorReport, ImportRequest, InspectionReport, LaunchOptions, LaunchResult, PluginManifest,
    RemovalResult, RemoveOptions, RuntimeAdapter, RuntimeAvailability, RuntimeCapabilities,
    RuntimeId, SessionRecord, derive_app_id_from_filename, ensure_within_managed_root,
    validate_non_empty_path,
};
use rill_bridge_plugin_host::{
    BackoffPolicy, LaunchPolicy, PluginSupervisor, SandboxMode, connect_unix_socket,
    reattach_active_sessions, sha256_file, stop_session as stop_host_session,
};
use rill_bridge_proto::v1::LaunchRequest as ProtoLaunchRequest;
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_registry::{AppPolicy, PluginApproval, SqliteRegistry};
use rill_bridge_wine::{WineConfig, WineRuntime};

/// Resolves persistent kernel OverlayFS mounts for `prefix_dir` strictly from a
/// validated host-controlled `base_key` inside `paths.data_dir/runtime-store/bases/`.
///
/// Arbitrary `lower_path` metadata is never trusted: `base_key` must be a safe
/// single path segment and the resolved `lower_dir` must stay strictly inside
/// the host-managed bases root.
pub fn resolve_prefix_overlays(
    prefix_dir: &Path,
    paths: &BridgePaths,
) -> Vec<rill_bridge_plugin_host::OverlayMount> {
    let ov_root = prefix_dir.join(".rill-overlay");
    let upper = ov_root.join("upper");
    let work = ov_root.join("work");
    let key_meta = ov_root.join("base_key");
    let merged = prefix_dir.join("drive_c").join("windows");
    let Ok(raw_key) = fs::read_to_string(&key_meta) else {
        return Vec::new();
    };
    let key = raw_key.trim();
    if key.is_empty()
        || key == "."
        || key == ".."
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        warn!(
            prefix = %prefix_dir.display(),
            "ignoring invalid overlay base_key metadata"
        );
        return Vec::new();
    }
    let bases_root = paths.data_dir.join("runtime-store").join("bases");
    let candidate_base = bases_root.join(key);
    let Ok(verified_base) = ensure_within_managed_root(&candidate_base, &bases_root) else {
        warn!(
            prefix = %prefix_dir.display(),
            base_key = %key,
            "ignoring overlay base_key outside managed runtime-store root"
        );
        return Vec::new();
    };
    let lower = verified_base.join("drive_c").join("windows");
    if lower.is_dir() && upper.is_dir() && work.is_dir() && merged.is_dir() {
        return vec![rill_bridge_plugin_host::OverlayMount {
            lower_dir: lower,
            upper_dir: upper,
            work_dir: work,
            merged_target: merged,
        }];
    }
    Vec::new()
}

/// Prepares Unified Application Filesystem v1 (`rill-appfs`) directories and
/// host-controlled bind mounts for an application launch.
///
/// Security invariants:
/// - Standard `AppData/Roaming` -> `$XDG_DATA_HOME/rill-apps/<id>/Roaming`
/// - Standard `AppData/Local` -> `$XDG_DATA_HOME/rill-apps/<id>/Local`
/// - `AppData/Local/Temp` -> `$XDG_CACHE_HOME/rill-apps/<id>`
/// - Only explicitly granted `user://` folders are mounted or symlinked;
///   ungranted folders and unrestricted `$HOME` are never exposed.
/// - Existing non-empty directories in legacy prefixes are preserved (logged, never deleted).
pub fn prepare_appfs_host_mounts(
    app_id: &AppId,
    runtime_id: &RuntimeId,
    paths: &BridgePaths,
    grants: &rill_appfs::GrantSet,
) -> BridgeResult<Vec<rill_bridge_proto::v1::LaunchPlanMount>> {
    let Ok(appfs_id) = rill_appfs::AppId::parse(app_id.as_str()) else {
        return Ok(Vec::new());
    };
    let Some(home) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        return Ok(Vec::new());
    };
    let data_home = paths.data_dir.parent().unwrap_or(&paths.data_dir);
    let config_home = paths.config_dir.parent().unwrap_or(&paths.config_dir);
    let cache_home = paths.cache_dir.parent().unwrap_or(&paths.cache_dir);
    let user_dirs = rill_appfs::resolve_user_dirs(&home, Some(config_home));
    let layout = rill_appfs::resolve_app_layout(
        &appfs_id,
        runtime_id.as_str(),
        data_home,
        config_home,
        cache_home,
    )
    .map_err(|e| BridgeError::Internal {
        message: format!("rill-appfs layout resolution failed: {e}"),
    })?;

    if runtime_id.as_str() == "wine" {
        let wine_user = std::env::var("USER")
            .ok()
            .filter(|u| !u.is_empty() && u != "Public" && u != "Default")
            .unwrap_or_else(|| "user".to_owned());
        if let Err(e) = rill_appfs::apply_wine_user_layout(&layout, &user_dirs, grants, &wine_user)
        {
            warn!(
                app_id = %app_id,
                error = %e,
                "preserving existing prefix layout without overwriting user data"
            );
        }
    }

    let specs = rill_appfs::build_app_mounts(&layout, &user_dirs, grants).map_err(|e| {
        BridgeError::Internal {
            message: format!("rill-appfs mount validation failed: {e}"),
        }
    })?;

    // AppInstall is already mounted read-only by the caller; emit data/config/cache + granted user://.
    let mut out = Vec::new();
    for spec in specs {
        if spec.logical_root == rill_appfs::LogicalRoot::AppInstall {
            continue;
        }
        if !spec.host_path.exists() {
            continue;
        }
        let path_str = spec.host_path.to_string_lossy().into_owned();
        out.push(rill_bridge_proto::v1::LaunchPlanMount {
            host_path: path_str.clone(),
            target_path: path_str,
            read_only: spec.read_only,
        });
    }
    Ok(out)
}

/// Configuration for initializing [`BridgeService`].
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub paths: BridgePaths,
    pub wine_runner: Option<PathBuf>,
}

impl BridgeConfig {
    pub fn from_xdg() -> BridgeResult<Self> {
        Ok(Self {
            paths: BridgePaths::from_xdg()?,
            wine_runner: None,
        })
    }

    pub fn from_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            paths: BridgePaths::from_data_dir(data_dir),
            wine_runner: None,
        }
    }

    pub fn with_wine_runner(mut self, runner: impl Into<PathBuf>) -> Self {
        self.wine_runner = Some(runner.into());
        self
    }
}

/// Core orchestration service for Rill Bridge.
///
/// Designed so both the developer CLI and a future per-user daemon/IPC service
/// can share the exact same lifecycle API.
pub struct BridgeService {
    paths: BridgePaths,
    registry: SqliteRegistry,
    runtimes: BTreeMap<RuntimeId, Arc<dyn RuntimeAdapter>>,
}

impl BridgeService {
    /// Opens the persistent SQLite registry and registers default runtime adapters (Wine).
    pub fn open(config: BridgeConfig) -> BridgeResult<Self> {
        config.paths.ensure_dirs()?;
        let registry = SqliteRegistry::open(&config.paths.registry_db)?;

        let wine_root = config.paths.runtime_root(&RuntimeId::wine());
        let mut wine_cfg = WineConfig::new(wine_root);
        if let Some(runner) = config.wine_runner {
            wine_cfg = wine_cfg.with_runner_path(runner);
        }

        let wine: Arc<dyn RuntimeAdapter> = Arc::new(WineRuntime::new(wine_cfg));
        let mut runtimes = BTreeMap::new();
        runtimes.insert(wine.id().clone(), wine);

        Ok(Self {
            paths: config.paths,
            registry,
            runtimes,
        })
    }

    /// Creates a service with custom registry and runtime adapters (useful for tests
    /// and future extension).
    pub fn new(
        paths: BridgePaths,
        registry: SqliteRegistry,
        adapters: Vec<Arc<dyn RuntimeAdapter>>,
    ) -> Self {
        let mut runtimes = BTreeMap::new();
        for adapter in adapters {
            runtimes.insert(adapter.id().clone(), adapter);
        }
        Self {
            paths,
            registry,
            runtimes,
        }
    }

    /// Returns the resolved XDG/managed paths for this service.
    pub fn paths(&self) -> &BridgePaths {
        &self.paths
    }

    /// Runs diagnostics across directories, SQLite registry, and all registered runtimes.
    pub fn doctor(&self) -> DoctorReport {
        let registry_check = self.registry.health_check();
        let runtimes: Vec<_> = self.runtimes.values().map(|r| r.diagnostics()).collect();
        let healthy =
            registry_check.status != CheckStatus::Fail && runtimes.iter().all(|rt| rt.healthy);

        DoctorReport {
            healthy,
            directories: self.paths.to_info(),
            registry_check,
            runtimes,
        }
    }

    /// Lists availability information for all registered runtime adapters.
    pub fn runtimes(&self) -> Vec<RuntimeAvailability> {
        self.runtimes.values().map(|r| r.availability()).collect()
    }

    /// Returns capability metadata for a specific runtime adapter.
    pub fn runtime_capabilities(&self, id: &RuntimeId) -> BridgeResult<RuntimeCapabilities> {
        Ok(self.runtime(id)?.capabilities())
    }

    /// Inspects an executable or package artifact using the matching runtime adapter.
    pub fn inspect(&self, path: &Path) -> BridgeResult<InspectionReport> {
        validate_non_empty_path(path)?;
        if !path.exists() {
            return Err(BridgeError::InvalidPath {
                path: path.to_path_buf(),
                reason: "file does not exist".to_owned(),
            });
        }

        let adapter = self
            .runtimes
            .values()
            .find(|r| r.can_inspect(path))
            .ok_or_else(|| BridgeError::UnsupportedExecutable {
                path: path.to_path_buf(),
                reason: "no registered runtime recognizes this executable format".to_owned(),
            })?;

        adapter.inspect(path)
    }

    /// Imports, validates, registers, and optionally prepares the runtime environment
    /// for a portable application (single executable **or** complete application directory).
    pub fn import(&self, request: ImportRequest) -> BridgeResult<ApplicationRecord> {
        validate_non_empty_path(&request.source_path)?;
        let source =
            fs::canonicalize(&request.source_path).map_err(|e| BridgeError::InvalidPath {
                path: request.source_path.clone(),
                reason: format!("cannot resolve source path: {e}"),
            })?;

        let is_dir = source.is_dir();
        if !is_dir && !source.is_file() {
            return Err(BridgeError::InvalidPath {
                path: source,
                reason: "source path must be a regular file or directory".to_owned(),
            });
        }

        let (inspect_target, exe_rel): (PathBuf, PathBuf) = if is_dir {
            let rel = match &request.executable_rel {
                Some(rel) => {
                    if rel.is_absolute()
                        || rel
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(BridgeError::InvalidPath {
                            path: rel.clone(),
                            reason: "executable relative path must stay inside source directory"
                                .to_owned(),
                        });
                    }
                    rel.clone()
                }
                None => find_single_exe_in_dir(&source)?,
            };
            let target = source.join(&rel);
            if !target.is_file() {
                return Err(BridgeError::InvalidPath {
                    path: target,
                    reason: "specified executable does not exist inside source directory"
                        .to_owned(),
                });
            }
            (target, rel)
        } else {
            let filename = source.file_name().ok_or_else(|| BridgeError::InvalidPath {
                path: source.clone(),
                reason: "source path has no filename".to_owned(),
            })?;
            (source.clone(), PathBuf::from(filename))
        };

        let app_id = match request.id {
            Some(id) => id,
            None => AppId::parse(derive_app_id_from_filename(&inspect_target))?,
        };

        if self.registry.exists(&app_id)? {
            return Err(BridgeError::AppAlreadyExists { id: app_id });
        }

        let (adapter, inspection) = match &request.runtime_id {
            Some(rt_id) => {
                let adapter = self.runtime(rt_id)?;
                let report = adapter.inspect(&inspect_target)?;
                (adapter, report)
            }
            None => {
                let adapter = self
                    .runtimes
                    .values()
                    .find(|r| r.can_inspect(&inspect_target))
                    .ok_or_else(|| BridgeError::UnsupportedExecutable {
                        path: inspect_target.clone(),
                        reason: "no registered runtime recognizes this executable format"
                            .to_owned(),
                    })?;
                let report = adapter.inspect(&inspect_target)?;
                (adapter.clone(), report)
            }
        };

        let availability = adapter.availability();
        if request.prepare_env && !availability.available {
            return Err(BridgeError::RuntimeUnavailable {
                id: adapter.id().clone(),
                reason: availability
                    .reason
                    .unwrap_or_else(|| "runtime is not available on this host".to_owned()),
            });
        }

        self.paths.ensure_dirs()?;
        let managed_dir = self.paths.apps_dir.join(app_id.as_str());
        let checked_managed_dir = ensure_within_managed_root(&managed_dir, &self.paths.apps_dir)?;

        let exe_path = if request.copy_to_managed {
            fs::create_dir_all(&checked_managed_dir).map_err(|e| {
                BridgeError::io(
                    format!("creating managed app dir {}", checked_managed_dir.display()),
                    e,
                )
            })?;
            if is_dir {
                copy_dir_recursive_safe(&source, &source, &checked_managed_dir)?;
            } else {
                let dest = checked_managed_dir.join(&exe_rel);
                fs::copy(&source, &dest).map_err(|e| {
                    BridgeError::io(
                        format!("copying {} to {}", source.display(), dest.display()),
                        e,
                    )
                })?;
            }
            checked_managed_dir.join(&exe_rel)
        } else {
            inspect_target
        };

        let now = Utc::now();
        let name = request
            .name
            .or(inspection.suggested_name)
            .unwrap_or_else(|| app_id.as_str().to_owned());

        let mut metadata = BTreeMap::new();
        metadata.insert("kind".to_owned(), inspection.kind.to_string());
        if let Some(subsystem) = inspection.subsystem {
            metadata.insert("subsystem".to_owned(), subsystem);
        }
        metadata.insert(
            "managed_copy".to_owned(),
            request.copy_to_managed.to_string(),
        );

        let mut record = ApplicationRecord {
            id: app_id.clone(),
            name,
            version: request.version,
            executable_path: exe_path,
            original_path: Some(source),
            managed_dir: checked_managed_dir.clone(),
            runtime_env_path: None,
            architecture: inspection.architecture,
            runtime_id: adapter.id().clone(),
            runtime_version: availability.version,
            state: AppState::Registered,
            created_at: now,
            updated_at: now,
            last_launched_at: None,
            metadata,
        };

        if let Err(err) = adapter.prepare_registration(&record) {
            if request.copy_to_managed && checked_managed_dir.exists() {
                let _ = fs::remove_dir_all(&checked_managed_dir);
            }
            return Err(err);
        }

        self.registry.insert(&record)?;
        info!(app_id = %record.id, runtime = %record.runtime_id, "registered application");

        if request.prepare_env {
            let _ = self
                .registry
                .update_state(&record.id, AppState::Preparing, None);
            match adapter.prepare_environment(&record) {
                Ok(env_path) => {
                    record.runtime_env_path = Some(env_path.clone());
                    record.state = AppState::Ready;
                    record.updated_at = Utc::now();
                    self.registry
                        .update_state(&record.id, AppState::Ready, Some(&env_path))?;
                }
                Err(err) => {
                    warn!(app_id = %record.id, error = %err, "failed to prepare runtime environment");
                    let _ = self
                        .registry
                        .update_state(&record.id, AppState::Broken, None);
                    return Err(err);
                }
            }
        }

        Ok(record)
    }

    /// Lists all registered applications ordered by ID.
    pub fn list(&self) -> BridgeResult<Vec<ApplicationRecord>> {
        self.registry.list()
    }

    /// Fetches a single application record by ID.
    pub fn info(&self, id: &AppId) -> BridgeResult<ApplicationRecord> {
        self.registry
            .get(id)?
            .ok_or_else(|| BridgeError::AppNotFound { id: id.clone() })
    }

    /// Launches a registered application through its runtime adapter.
    pub fn launch(&self, id: &AppId, options: &LaunchOptions) -> BridgeResult<LaunchResult> {
        let mut app = self.info(id)?;
        let adapter = self.runtime(&app.runtime_id)?;

        if !app.executable_path.exists() {
            let _ = self.registry.update_state(id, AppState::Broken, None);
            return Err(BridgeError::InvalidPath {
                path: app.executable_path,
                reason: "registered executable is missing on disk".to_owned(),
            });
        }

        let availability = adapter.availability();
        if !availability.available {
            return Err(BridgeError::RuntimeUnavailable {
                id: app.runtime_id,
                reason: availability
                    .reason
                    .unwrap_or_else(|| "runtime is not available on this host".to_owned()),
            });
        }

        if app.runtime_env_path.as_ref().is_none_or(|p| !p.exists()) {
            let env_path = adapter.prepare_environment(&app)?;
            app.runtime_env_path = Some(env_path.clone());
            self.registry
                .update_state(id, AppState::Ready, Some(&env_path))?;
        }

        let result = adapter.launch(&app, options)?;
        self.registry.update_last_launched(id, Utc::now())?;
        Ok(result)
    }

    /// Unregisters an application and optionally deletes Rill-managed files and runtime data.
    ///
    /// Never removes files outside Rill-managed directories (`apps_dir` and runtime root).
    /// Persists `env_path` as the application's managed runtime environment and marks it Ready.
    pub fn mark_runtime_env_ready(&self, id: &AppId, env_path: &Path) -> BridgeResult<()> {
        self.registry
            .update_state(id, AppState::Ready, Some(env_path))?;
        Ok(())
    }

    pub fn remove(&self, id: &AppId, options: &RemoveOptions) -> BridgeResult<RemovalResult> {
        let app = self.info(id)?;
        let mut removed_paths = Vec::new();
        let mut warnings = Vec::new();

        if options.purge_data {
            if let Ok(adapter) = self.runtime(&app.runtime_id) {
                removed_paths.extend(adapter.remove(&app, options)?);
            } else {
                warnings.push(format!(
                    "runtime '{}' is not registered; skipped runtime-specific data cleanup",
                    app.runtime_id
                ));
            }

            if app.managed_dir.exists() {
                let checked = ensure_within_managed_root(&app.managed_dir, &self.paths.apps_dir)?;
                fs::remove_dir_all(&checked).map_err(|e| {
                    BridgeError::io(format!("removing managed app dir {}", checked.display()), e)
                })?;
                removed_paths.push(checked);
            }

            // Safely purge native XDG AppData/config/cache dirs (never touches personal user:// dirs).
            if let Ok(appfs_id) = rill_appfs::AppId::parse(id.as_str()) {
                let data_home = self.paths.data_dir.parent().unwrap_or(&self.paths.data_dir);
                let config_home = self
                    .paths
                    .config_dir
                    .parent()
                    .unwrap_or(&self.paths.config_dir);
                let cache_home = self
                    .paths
                    .cache_dir
                    .parent()
                    .unwrap_or(&self.paths.cache_dir);
                if let Ok(layout) = rill_appfs::resolve_app_layout(
                    &appfs_id,
                    app.runtime_id.as_str(),
                    data_home,
                    config_home,
                    cache_home,
                ) {
                    let plan = layout.uninstall_plan(true, true);
                    for p in plan.remove_paths {
                        // Only purge managed rill-apps dirs here (install/compat handled above).
                        if (p.starts_with(data_home.join("rill-apps"))
                            || p.starts_with(config_home.join("rill-apps"))
                            || p.starts_with(cache_home.join("rill-apps")))
                            && p.exists()
                        {
                            fs::remove_dir_all(&p).map_err(|e| {
                                BridgeError::io(format!("removing appfs dir {}", p.display()), e)
                            })?;
                            removed_paths.push(p);
                        }
                    }
                }
            }
        }

        // Clean up generated XDG desktop entry and icon files (never touches personal files).
        let data_home = self.paths.data_dir.parent().unwrap_or(&self.paths.data_dir);
        let desktop_file = data_home
            .join("applications")
            .join(format!("rill-app-{}.desktop", id.as_str()));
        if desktop_file.is_file() {
            if let Err(e) = fs::remove_file(&desktop_file) {
                warnings.push(format!(
                    "failed to remove desktop entry {}: {e}",
                    desktop_file.display()
                ));
            } else {
                removed_paths.push(desktop_file);
            }
        }
        for size in ["256x256", "128x128", "64x64", "48x48", "scalable"] {
            for ext in ["png", "ico", "svg"] {
                let icon_file = data_home
                    .join("icons")
                    .join("hicolor")
                    .join(size)
                    .join("apps")
                    .join(format!("rill-app-{}.{ext}", id.as_str()));
                if icon_file.is_file() {
                    if let Err(e) = fs::remove_file(&icon_file) {
                        warnings.push(format!(
                            "failed to remove icon {}: {e}",
                            icon_file.display()
                        ));
                    } else {
                        removed_paths.push(icon_file);
                    }
                }
            }
        }

        let removed_record = self.registry.delete(id)?;
        info!(app_id = %id, purged = options.purge_data, "unregistered application");

        Ok(RemovalResult {
            app_id: id.clone(),
            removed_record,
            removed_paths,
            warnings,
        })
    }

    /// Lists active AppFS folder grants for `app_id`.
    pub fn list_appfs_folder_grants(
        &self,
        app_id: &AppId,
    ) -> BridgeResult<Vec<(String, bool, String, String)>> {
        self.registry.list_appfs_folder_grants(app_id)
    }

    /// Persists a folder-specific AppFS read-only or read-write grant for `app_id`.
    pub fn set_appfs_folder_grant(
        &self,
        app_id: &AppId,
        logical_root: rill_appfs::LogicalRoot,
        read_only: bool,
        granted_by: &str,
    ) -> BridgeResult<()> {
        self.registry
            .set_appfs_folder_grant(app_id, logical_root, read_only, granted_by)
    }

    /// Revokes a folder-specific AppFS grant for `app_id`.
    pub fn revoke_appfs_folder_grant(
        &self,
        app_id: &AppId,
        logical_root: rill_appfs::LogicalRoot,
    ) -> BridgeResult<usize> {
        self.registry
            .revoke_appfs_folder_grant(app_id, logical_root)
    }

    /// Resolves persisted active AppFS folder grants for `app_id` into a [`rill_appfs::GrantSet`].
    pub fn appfs_grant_set_for_app(&self, app_id: &AppId) -> BridgeResult<rill_appfs::GrantSet> {
        self.registry.appfs_grant_set_for_app(app_id)
    }

    fn runtime(&self, id: &RuntimeId) -> BridgeResult<Arc<dyn RuntimeAdapter>> {
        self.runtimes
            .get(id)
            .cloned()
            .ok_or_else(|| BridgeError::RuntimeNotFound { id: id.clone() })
    }

    // -----------------------------------------------------------------------
    // Plugin host integration (trust, supervised startup, LaunchPlan, reattach)
    // -----------------------------------------------------------------------

    /// Computes the SHA-256 digest of a plugin's entrypoint binary and persists explicit
    /// permission and runner approval in the SQLite registry.
    pub fn approve_plugin(
        &self,
        manifest_path: &Path,
        plugin_dir: &Path,
    ) -> BridgeResult<PluginApproval> {
        self.approve_plugin_with_runners(
            manifest_path,
            plugin_dir,
            std::collections::BTreeSet::new(),
        )
    }

    /// Computes SHA-256 and persists explicit permission and approved-runner allowlist.
    pub fn approve_plugin_with_runners(
        &self,
        manifest_path: &Path,
        plugin_dir: &Path,
        approved_runners: std::collections::BTreeSet<PathBuf>,
    ) -> BridgeResult<PluginApproval> {
        let manifest = PluginManifest::from_file(manifest_path)?;
        let entrypoint = plugin_dir.join(&manifest.entrypoint);
        let digest = sha256_file(&entrypoint)?;
        let approval = PluginApproval {
            plugin_id: manifest.id,
            plugin_version: manifest.version,
            approved_sha256: Some(digest),
            approved_permissions: manifest.permissions,
            approved_runners,
            approved_at: Utc::now(),
        };
        self.registry.set_plugin_approval(&approval)?;
        Ok(approval)
    }

    /// Loads stored approval metadata for a plugin.
    pub fn plugin_approval(&self, id: &RuntimeId) -> BridgeResult<Option<PluginApproval>> {
        self.registry.get_plugin_approval(id)
    }

    /// Lists active host-tracked sessions across all runtimes.
    pub fn all_active_sessions(&self) -> BridgeResult<Vec<SessionRecord>> {
        self.registry.list_all_active_sessions()
    }

    /// Lists active host-tracked sessions for a plugin runtime.
    pub fn active_sessions(&self, runtime_id: &RuntimeId) -> BridgeResult<Vec<SessionRecord>> {
        self.registry.list_active_sessions_for_runtime(runtime_id)
    }

    /// Stops a host-tracked session after verifying its boot_id, process_start_time, and
    /// scope InvocationID, and updates its persisted state in SQLite.
    pub fn stop_session(&self, session_id: &str, force: bool) -> BridgeResult<bool> {
        let session =
            self.registry
                .get_session(session_id)?
                .ok_or_else(|| BridgeError::Internal {
                    message: format!("session '{session_id}' was not found"),
                })?;
        let stopped = stop_host_session(&session, force)?;
        self.registry.update_session_state(
            session_id,
            rill_bridge_api::SessionState::Stopped,
            Some(Utc::now()),
            None,
        )?;
        Ok(stopped)
    }

    /// Persists a host-owned session record into SQLite.
    pub fn record_session(&self, session: &SessionRecord) -> BridgeResult<()> {
        self.registry.upsert_session(session)
    }

    /// Marks an application `Ready` with its managed runtime environment path and updates
    /// `last_launched_at`.
    pub fn mark_app_ready(&self, app_id: &AppId, env_path: &Path) -> BridgeResult<()> {
        self.registry
            .update_state(app_id, AppState::Ready, Some(env_path))?;
        self.registry.update_last_launched(app_id, Utc::now())
    }

    /// Updates a session's lifecycle state (used by async child exit reapers).
    pub fn update_session_state(
        &self,
        session_id: &str,
        state: rill_bridge_api::SessionState,
        ended_at: Option<chrono::DateTime<Utc>>,
        exit_code: Option<i32>,
    ) -> BridgeResult<bool> {
        self.registry
            .update_session_state(session_id, state, ended_at, exit_code)
    }

    /// Saves or updates persisted per-application permissions and sandbox opt-out policy.
    pub fn set_app_policy(&self, policy: &AppPolicy) -> BridgeResult<()> {
        self.registry.set_app_policy(policy)
    }

    /// Loads the persisted per-application policy, if configured.
    pub fn app_policy(&self, app_id: &AppId) -> BridgeResult<Option<AppPolicy>> {
        self.registry.get_app_policy(app_id)
    }

    /// Persists an unprivileged permission request (never grants permission).
    pub fn insert_permission_request(
        &self,
        req: &rill_bridge_api::PermissionRequestRecord,
    ) -> BridgeResult<()> {
        self.registry.insert_permission_request(req)
    }

    /// Loads a permission request by ID.
    pub fn get_permission_request(
        &self,
        request_id: &str,
    ) -> BridgeResult<Option<rill_bridge_api::PermissionRequestRecord>> {
        self.registry.get_permission_request(request_id)
    }

    /// Lists permission requests, optionally filtered by application ID and pending status.
    pub fn list_permission_requests(
        &self,
        app_id: Option<&AppId>,
        pending_only: bool,
    ) -> BridgeResult<Vec<rill_bridge_api::PermissionRequestRecord>> {
        self.registry.list_permission_requests(app_id, pending_only)
    }

    /// Atomically resolves a pending permission request and persists its grant/denial record.
    pub fn resolve_permission_request(
        &mut self,
        request_id: &str,
        status: rill_bridge_api::PermissionRequestStatus,
        resolved_by: &str,
        expires_at: Option<chrono::DateTime<Utc>>,
        grant: &rill_bridge_api::PermissionGrantRecord,
    ) -> BridgeResult<()> {
        self.registry
            .resolve_permission_request(request_id, status, resolved_by, expires_at, grant)
    }

    /// Inserts a permission grant or explicit denial directly (broker/admin callers only).
    pub fn insert_permission_grant(
        &self,
        grant: &rill_bridge_api::PermissionGrantRecord,
    ) -> BridgeResult<()> {
        self.registry.insert_permission_grant(grant)
    }

    /// Lists all permission grant records for an application (including revoked/expired).
    pub fn list_permission_grants(
        &self,
        app_id: &AppId,
    ) -> BridgeResult<Vec<rill_bridge_api::PermissionGrantRecord>> {
        self.registry.list_permission_grants(app_id)
    }

    /// Revokes matching active permission grants for an application.
    pub fn revoke_permission_grants(
        &self,
        app_id: &AppId,
        permission: rill_bridge_api::PluginPermission,
        resource_scope: Option<&str>,
    ) -> BridgeResult<usize> {
        self.registry
            .revoke_permission_grants(app_id, permission, resource_scope)
    }

    /// Creates a [`PluginSupervisor`] rooted under this service's managed `state_dir`.
    pub fn plugin_supervisor(&self, policy: BackoffPolicy) -> BridgeResult<PluginSupervisor> {
        PluginSupervisor::new(self.paths.state_dir.join("plugins"), policy)
    }

    /// Launches an app through a supervised plugin using the declarative `LaunchPlan`
    /// contract:
    /// 1. Validates manifest without executing the plugin
    /// 2. Checks stored trust approval & SHA-256 inside `PluginSupervisor::ensure_started`
    /// 3. Asks the plugin for a `LaunchPlan` over gRPC-over-UDS
    /// 4. Spawns the app **on the host** (detached process group / systemd scope)
    /// 5. Persists the real host PID in SQLite so `kill -9 <plugin>` cannot kill the app
    #[allow(clippy::too_many_arguments)]
    pub async fn launch_via_plugin(
        &self,
        supervisor: &PluginSupervisor,
        manifest_path: &Path,
        plugin_dir: &Path,
        session_id: &str,
        app_id: &AppId,
        executable_path: &Path,
        managed_app_dir: Option<&Path>,
        args: &[String],
        extra_env: BTreeMap<String, String>,
        approved_runners: std::collections::BTreeSet<PathBuf>,
        use_systemd_scope: bool,
        sandbox_mode: SandboxMode,
    ) -> BridgeResult<SessionRecord> {
        let manifest = PluginManifest::from_file(manifest_path)?;
        let runtime_id = manifest.id.clone();
        supervisor.register_manifest(manifest, plugin_dir)?;

        let approval = self.registry.get_plugin_approval(&runtime_id)?;
        let approved_permissions = approval
            .as_ref()
            .map(|a| a.approved_permissions.clone())
            .unwrap_or_default();
        let socket = supervisor
            .ensure_started(&runtime_id, approval.as_ref())
            .await?;

        let channel =
            connect_unix_socket(&socket)
                .await
                .map_err(|e| BridgeError::RuntimeUnavailable {
                    id: runtime_id.clone(),
                    reason: e,
                })?;
        // Ensure per-app writable user data / prefix exists BEFORE calling the plugin or spawning bwrap.
        let host_prefix_dir = self.paths.runtime_root(&runtime_id).join(app_id.as_str());
        fs::create_dir_all(&host_prefix_dir).map_err(|e| {
            BridgeError::io(
                format!(
                    "creating runtime environment dir {}",
                    host_prefix_dir.display()
                ),
                e,
            )
        })?;

        let working_dir = executable_path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        let mut client = RuntimeCoreClient::new(channel);
        let resp = client
            .launch(ProtoLaunchRequest {
                session_id: session_id.to_owned(),
                app_id: app_id.as_str().to_owned(),
                executable_path: executable_path.to_string_lossy().into_owned(),
                runtime_env_path: host_prefix_dir.to_string_lossy().into_owned(),
                args: args.to_vec(),
                env: extra_env.into_iter().collect(),
                working_dir,
                deadline_unix_ms: 0,
            })
            .await
            .map_err(|status| BridgeError::LaunchFailed {
                app_id: app_id.clone(),
                message: format!("plugin Launch RPC failed: {status}"),
                stderr: None,
            })?
            .into_inner();

        let plan = resp.plan.ok_or_else(|| BridgeError::Internal {
            message: format!("plugin '{runtime_id}' LaunchResponse did not include a LaunchPlan"),
        })?;

        // Validate plugin-supplied mounts strictly against Rill-managed roots ONLY.
        let policy = LaunchPolicy::new(
            approved_runners,
            approved_permissions,
            vec![self.paths.apps_dir.clone(), self.paths.runtimes_dir.clone()],
        );

        // Append host-controlled mounts AFTER plugin validation:
        // - Installed app directory (read-only) so DLLs, resources, and configs are visible
        //   while remaining strictly separated from writable user data.
        // - Single executable (read-only) when launching outside a managed directory.
        // - Per-app writable user data / prefix directory (read-write).
        let mut host_mounts = Vec::new();
        if let Some(app_dir) = managed_app_dir
            && app_dir.is_dir()
        {
            let dir_str = app_dir.to_string_lossy().into_owned();
            host_mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                host_path: dir_str.clone(),
                target_path: dir_str,
                read_only: true,
            });
        } else if executable_path.is_absolute() && !executable_path.starts_with(&host_prefix_dir) {
            let exe_str = executable_path.to_string_lossy().into_owned();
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
        let runtime_roots: std::collections::BTreeSet<PathBuf> = policy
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
        let grants = self.registry.appfs_grant_set_for_app(app_id)?;
        if let Ok(appfs_mounts) =
            prepare_appfs_host_mounts(app_id, &runtime_id, &self.paths, &grants)
        {
            host_mounts.extend(appfs_mounts);
        }

        let log_path = self
            .paths
            .state_dir
            .join("logs")
            .join(format!("{session_id}.log"));
        let overlays = resolve_prefix_overlays(&host_prefix_dir, &self.paths);
        let session = rill_bridge_plugin_host::spawn_launch_plan_with_overlays(
            &plan,
            &policy,
            &host_mounts,
            &overlays,
            Some(&log_path),
            session_id,
            app_id,
            &runtime_id,
            use_systemd_scope,
            sandbox_mode,
            None,
        )?;
        self.registry.upsert_session(&session)?;
        let _ = self
            .registry
            .update_state(app_id, AppState::Ready, Some(&host_prefix_dir));
        let _ = self.registry.update_last_launched(app_id, Utc::now());
        Ok(session)
    }

    /// Replays all active host-tracked sessions from SQLite to a restarted plugin.
    pub async fn reattach_plugin_sessions(
        &self,
        socket_path: &Path,
        runtime_id: &RuntimeId,
    ) -> BridgeResult<Vec<rill_bridge_plugin_host::ReattachOutcome>> {
        let active = self.registry.list_active_sessions_for_runtime(runtime_id)?;
        reattach_active_sessions(socket_path, &active)
            .await
            .map_err(|e| BridgeError::RuntimeUnavailable {
                id: runtime_id.clone(),
                reason: e,
            })
    }
}

/// Finds a single `.exe` file in the top level of `dir` when `--exe` is omitted.
fn find_single_exe_in_dir(dir: &Path) -> BridgeResult<PathBuf> {
    let mut candidates = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|e| BridgeError::io(format!("reading source directory {}", dir.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            BridgeError::io(format!("iterating source directory {}", dir.display()), e)
        })?;
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            && let Some(name) = path.file_name()
        {
            candidates.push(PathBuf::from(name));
        }
    }
    match candidates.len() {
        1 => Ok(candidates.remove(0)),
        0 => Err(BridgeError::InvalidPath {
            path: dir.to_path_buf(),
            reason: "no top-level .exe found in directory; specify --exe <relative-path>"
                .to_owned(),
        }),
        _ => Err(BridgeError::InvalidPath {
            path: dir.to_path_buf(),
            reason: "multiple top-level .exe files found; specify --exe <relative-path>".to_owned(),
        }),
    }
}

/// Recursively copies a directory tree preserving relative structure and refusing symlinks
/// that escape `root`.
fn copy_dir_recursive_safe(root: &Path, current: &Path, dest: &Path) -> BridgeResult<()> {
    fs::create_dir_all(dest)
        .map_err(|e| BridgeError::io(format!("creating directory {}", dest.display()), e))?;
    let entries = fs::read_dir(current)
        .map_err(|e| BridgeError::io(format!("reading directory {}", current.display()), e))?;
    for entry in entries {
        let entry = entry.map_err(|e| {
            BridgeError::io(format!("iterating directory {}", current.display()), e)
        })?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path).map_err(|e| {
            BridgeError::io(format!("reading metadata for {}", src_path.display()), e)
        })?;
        if meta.file_type().is_symlink() {
            return Err(BridgeError::InvalidPath {
                path: src_path,
                reason: "refusing to copy symlink during directory import".to_owned(),
            });
        }
        let target_path = dest.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive_safe(root, &src_path, &target_path)?;
        } else if meta.is_file() {
            fs::copy(&src_path, &target_path).map_err(|e| {
                BridgeError::io(
                    format!(
                        "copying {} to {}",
                        src_path.display(),
                        target_path.display()
                    ),
                    e,
                )
            })?;
        }
    }
    let _ = root;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill_bridge_api::{Architecture, DiagnosticCheck, ExecutableKind, RuntimeDiagnostics};
    use rill_bridge_wine::pe::build_minimal_pe_bytes;

    struct MockRuntime {
        id: RuntimeId,
        available: bool,
        env_root: PathBuf,
    }

    impl RuntimeAdapter for MockRuntime {
        fn id(&self) -> &RuntimeId {
            &self.id
        }

        fn display_name(&self) -> &str {
            "Mock Wine Runtime"
        }

        fn availability(&self) -> RuntimeAvailability {
            RuntimeAvailability {
                runtime_id: self.id.clone(),
                display_name: self.display_name().to_owned(),
                available: self.available,
                version: self.available.then(|| "mock-1.0".to_owned()),
                runner_path: None,
                reason: (!self.available).then(|| "mock unavailable".to_owned()),
            }
        }

        fn capabilities(&self) -> RuntimeCapabilities {
            RuntimeCapabilities {
                runtime_id: self.id.clone(),
                supported_architectures: vec![Architecture::X86_64],
                supported_kinds: vec![ExecutableKind::WindowsPe32Plus],
                supports_per_app_env: true,
                supports_portable_import: true,
                supports_diagnostics: true,
                notes: Vec::new(),
            }
        }

        fn can_inspect(&self, path: &Path) -> bool {
            path.extension().and_then(|s| s.to_str()) == Some("exe")
        }

        fn inspect(&self, path: &Path) -> BridgeResult<InspectionReport> {
            Ok(InspectionReport {
                path: path.to_path_buf(),
                kind: ExecutableKind::WindowsPe32Plus,
                architecture: Architecture::X86_64,
                suggested_runtime: Some(self.id.clone()),
                suggested_id: Some(derive_app_id_from_filename(path)),
                suggested_name: Some("Mock App".to_owned()),
                file_size: 128,
                subsystem: Some("windows_cui".to_owned()),
                is_dll: false,
                is_64bit: true,
                details: BTreeMap::new(),
                warnings: Vec::new(),
            })
        }

        fn prepare_registration(&self, _app: &ApplicationRecord) -> BridgeResult<()> {
            Ok(())
        }

        fn prepare_environment(&self, app: &ApplicationRecord) -> BridgeResult<PathBuf> {
            let env = self.env_root.join(app.id.as_str());
            fs::create_dir_all(&env).unwrap();
            Ok(env)
        }

        fn launch(
            &self,
            app: &ApplicationRecord,
            _options: &LaunchOptions,
        ) -> BridgeResult<LaunchResult> {
            Ok(LaunchResult {
                app_id: app.id.clone(),
                runtime_id: self.id.clone(),
                exit_code: Some(0),
                stdout: Some("ok".to_owned()),
                stderr: Some(String::new()),
            })
        }

        fn remove(
            &self,
            app: &ApplicationRecord,
            options: &RemoveOptions,
        ) -> BridgeResult<Vec<PathBuf>> {
            if !options.purge_data {
                return Ok(Vec::new());
            }
            if let Some(env) = &app.runtime_env_path
                && env.exists()
            {
                let checked = ensure_within_managed_root(env, &self.env_root)?;
                fs::remove_dir_all(&checked).unwrap();
                return Ok(vec![checked]);
            }
            Ok(Vec::new())
        }

        fn diagnostics(&self) -> RuntimeDiagnostics {
            RuntimeDiagnostics {
                runtime_id: self.id.clone(),
                healthy: self.available,
                checks: vec![DiagnosticCheck::pass("mock", "ready")],
            }
        }
    }

    #[test]
    fn full_lifecycle_with_mock_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = BridgePaths::from_data_dir(tmp.path().join("bridge"));
        paths.ensure_dirs().unwrap();
        let registry = SqliteRegistry::open_in_memory().unwrap();
        let env_root = paths.runtime_root(&RuntimeId::wine());
        let adapter: Arc<dyn RuntimeAdapter> = Arc::new(MockRuntime {
            id: RuntimeId::wine(),
            available: true,
            env_root: env_root.clone(),
        });
        let service = BridgeService::new(paths.clone(), registry, vec![adapter]);

        let source = tmp.path().join("portable.exe");
        fs::write(&source, build_minimal_pe_bytes(0x8664, true, 3, false)).unwrap();

        let id = AppId::parse("portable-app").unwrap();
        let rec = service
            .import(ImportRequest::new(&source, id.clone()))
            .unwrap();
        assert_eq!(rec.state, AppState::Ready);
        assert!(rec.executable_path.starts_with(&paths.apps_dir));
        assert!(rec.runtime_env_path.as_ref().unwrap().exists());

        // Duplicate import fails
        let dup = service.import(ImportRequest::new(&source, id.clone()));
        assert!(matches!(dup, Err(BridgeError::AppAlreadyExists { .. })));

        // List & info
        assert_eq!(service.list().unwrap().len(), 1);
        assert_eq!(service.info(&id).unwrap().name, "Mock App");

        // Launch updates last_launched_at
        let launched = service.launch(&id, &LaunchOptions::default()).unwrap();
        assert_eq!(launched.exit_code, Some(0));
        assert!(service.info(&id).unwrap().last_launched_at.is_some());

        // Remove with purge cleans managed files, never original source
        let removed = service
            .remove(&id, &RemoveOptions { purge_data: true })
            .unwrap();
        assert!(removed.removed_record);
        assert_eq!(removed.removed_paths.len(), 2);
        assert!(
            source.exists(),
            "original source file must never be deleted"
        );
        assert!(service.list().unwrap().is_empty());
    }

    #[test]
    fn import_fails_cleanly_when_runtime_unavailable() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = BridgePaths::from_data_dir(tmp.path().join("bridge"));
        paths.ensure_dirs().unwrap();
        let registry = SqliteRegistry::open_in_memory().unwrap();
        let adapter: Arc<dyn RuntimeAdapter> = Arc::new(MockRuntime {
            id: RuntimeId::wine(),
            available: false,
            env_root: paths.runtime_root(&RuntimeId::wine()),
        });
        let service = BridgeService::new(paths, registry, vec![adapter]);

        let source = tmp.path().join("app.exe");
        fs::write(&source, build_minimal_pe_bytes(0x8664, true, 2, false)).unwrap();

        let err = service
            .import(ImportRequest::new(&source, "my-app".parse().unwrap()))
            .unwrap_err();
        assert!(matches!(err, BridgeError::RuntimeUnavailable { .. }));
        assert!(service.list().unwrap().is_empty());
    }

    #[test]
    fn directory_import_preserves_structure_and_safe_purge() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = BridgePaths::from_data_dir(tmp.path().join("bridge"));
        paths.ensure_dirs().unwrap();
        let registry = SqliteRegistry::open_in_memory().unwrap();
        let adapter: Arc<dyn RuntimeAdapter> = Arc::new(MockRuntime {
            id: RuntimeId::wine(),
            available: true,
            env_root: paths.runtime_root(&RuntimeId::wine()),
        });
        let service = BridgeService::new(paths.clone(), registry, vec![adapter]);

        let src_dir = tmp.path().join("src-app");
        fs::create_dir_all(src_dir.join("config")).unwrap();
        fs::write(
            src_dir.join("app.exe"),
            build_minimal_pe_bytes(0x8664, true, 2, false),
        )
        .unwrap();
        fs::write(src_dir.join("helper.dll"), b"dll-bytes").unwrap();
        fs::write(src_dir.join("config/settings.ini"), b"k=v\n").unwrap();

        let id = AppId::parse("multi-file-app").unwrap();
        let mut req = ImportRequest::new(&src_dir, id.clone());
        req.executable_rel = Some(PathBuf::from("app.exe"));
        let rec = service.import(req).unwrap();

        assert!(rec.managed_dir.join("app.exe").is_file());
        assert!(rec.managed_dir.join("helper.dll").is_file());
        assert!(rec.managed_dir.join("config/settings.ini").is_file());

        // Purge deletes managed copy & prefix, NEVER the original source directory.
        let removed = service
            .remove(&id, &RemoveOptions { purge_data: true })
            .unwrap();
        assert!(removed.removed_record);
        assert!(!rec.managed_dir.exists());
        assert!(src_dir.join("app.exe").is_file());
        assert!(src_dir.join("helper.dll").is_file());
        assert!(src_dir.join("config/settings.ini").is_file());
    }
}
