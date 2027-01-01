//! Persistent SQLite application registry for Rill Bridge.

pub mod migrations;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use tracing::debug;

use rill_bridge_api::{
    AppId, AppState, ApplicationRecord, Architecture, BridgeError, BridgeResult, DiagnosticCheck,
    PermissionGrantKind, PermissionGrantRecord, PermissionRequestRecord, PermissionRequestStatus,
    PluginPermission, RuntimeId, SessionRecord, SessionState,
};

/// Persisted trust approval record for an out-of-process runtime plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginApproval {
    pub plugin_id: RuntimeId,
    pub plugin_version: String,
    pub approved_sha256: Option<String>,
    pub approved_permissions: BTreeSet<PluginPermission>,
    pub approved_runners: BTreeSet<PathBuf>,
    pub approved_at: DateTime<Utc>,
}

/// Persisted per-application permission and sandbox-opt-out policy, strictly
/// separate from plugin-level approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPolicy {
    pub app_id: AppId,
    pub permissions: BTreeSet<PluginPermission>,
    pub allow_unsandboxed: bool,
    pub updated_at: DateTime<Utc>,
}

/// SQLite-backed persistent registry of Rill Bridge applications.
pub struct SqliteRegistry {
    conn: Connection,
    db_path: Option<PathBuf>,
}

impl SqliteRegistry {
    /// Opens (or creates) a SQLite registry at `path` and runs pending migrations.
    pub fn open(path: &Path) -> BridgeResult<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                BridgeError::io(
                    format!("creating registry directory {}", parent.display()),
                    e,
                )
            })?;
        }

        let mut conn = Connection::open(path).map_err(|e| BridgeError::RegistryError {
            message: format!("failed to open registry database {}: {e}", path.display()),
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to enable WAL mode: {e}"),
            })?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to enable foreign keys: {e}"),
            })?;

        migrations::run_migrations(&mut conn)?;

        Ok(Self {
            conn,
            db_path: Some(path.to_path_buf()),
        })
    }

    /// Opens an in-memory SQLite registry (primarily for unit/integration tests).
    pub fn open_in_memory() -> BridgeResult<Self> {
        let mut conn = Connection::open_in_memory().map_err(|e| BridgeError::RegistryError {
            message: format!("failed to open in-memory registry database: {e}"),
        })?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to enable foreign keys: {e}"),
            })?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self {
            conn,
            db_path: None,
        })
    }

    /// Returns the filesystem path of the SQLite database, if file-backed.
    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Inserts a new application record. Fails with `AppAlreadyExists` on duplicate IDs.
    pub fn insert(&self, record: &ApplicationRecord) -> BridgeResult<()> {
        let metadata_json =
            serde_json::to_string(&record.metadata).map_err(|e| BridgeError::RegistryError {
                message: format!("failed to serialize application metadata: {e}"),
            })?;

        let result = self.conn.execute(
            r#"
INSERT INTO applications (
    id, name, version, executable_path, original_path, managed_dir,
    runtime_env_path, architecture, runtime_id, runtime_version,
    state, created_at, updated_at, last_launched_at, metadata_json
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
"#,
            params![
                record.id.as_str(),
                record.name,
                record.version,
                path_to_string(&record.executable_path)?,
                record
                    .original_path
                    .as_deref()
                    .map(path_to_string)
                    .transpose()?,
                path_to_string(&record.managed_dir)?,
                record
                    .runtime_env_path
                    .as_deref()
                    .map(path_to_string)
                    .transpose()?,
                record.architecture.as_str(),
                record.runtime_id.as_str(),
                record.runtime_version,
                record.state.as_str(),
                record.created_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
                record.last_launched_at.map(|dt| dt.to_rfc3339()),
                metadata_json,
            ],
        );

        match result {
            Ok(_) => {
                debug!(app_id = %record.id, runtime = %record.runtime_id, "inserted application record");
                Ok(())
            }
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.code == ErrorCode::ConstraintViolation =>
            {
                Err(BridgeError::AppAlreadyExists {
                    id: record.id.clone(),
                })
            }
            Err(e) => Err(BridgeError::RegistryError {
                message: format!("failed to insert application '{}': {e}", record.id),
            }),
        }
    }

    /// Retrieves an application record by ID.
    pub fn get(&self, id: &AppId) -> BridgeResult<Option<ApplicationRecord>> {
        let row = self
            .conn
            .query_row(
                r#"
SELECT id, name, version, executable_path, original_path, managed_dir,
       runtime_env_path, architecture, runtime_id, runtime_version,
       state, created_at, updated_at, last_launched_at, metadata_json
FROM applications
WHERE id = ?1
"#,
                [id.as_str()],
                row_to_record,
            )
            .optional()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query application '{id}': {e}"),
            })?;

        match row {
            Some(Ok(record)) => Ok(Some(record)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Returns whether an application with `id` is already registered.
    pub fn exists(&self, id: &AppId) -> BridgeResult<bool> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM applications WHERE id = ?1)",
                [id.as_str()],
                |row| row.get(0),
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to check existence of application '{id}': {e}"),
            })
    }

    /// Lists all registered applications ordered by ID.
    pub fn list(&self) -> BridgeResult<Vec<ApplicationRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
SELECT id, name, version, executable_path, original_path, managed_dir,
       runtime_env_path, architecture, runtime_id, runtime_version,
       state, created_at, updated_at, last_launched_at, metadata_json
FROM applications
ORDER BY id ASC
"#,
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare list query: {e}"),
            })?;

        let rows = stmt
            .query_map([], row_to_record)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to list applications: {e}"),
            })?;

        let mut records = Vec::new();
        for row in rows {
            let parsed = row.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to read application row: {e}"),
            })?;
            records.push(parsed?);
        }
        Ok(records)
    }

    /// Updates the lifecycle state and optionally the runtime environment path.
    pub fn update_state(
        &self,
        id: &AppId,
        state: AppState,
        runtime_env_path: Option<&Path>,
    ) -> BridgeResult<()> {
        let now = Utc::now().to_rfc3339();
        let updated = if let Some(env_path) = runtime_env_path {
            let env_str = path_to_string(env_path)?;
            self.conn.execute(
                "UPDATE applications SET state = ?1, runtime_env_path = ?2, updated_at = ?3 WHERE id = ?4",
                params![state.as_str(), env_str, now, id.as_str()],
            )
        } else {
            self.conn.execute(
                "UPDATE applications SET state = ?1, updated_at = ?2 WHERE id = ?3",
                params![state.as_str(), now, id.as_str()],
            )
        }
        .map_err(|e| BridgeError::RegistryError {
            message: format!("failed to update state for application '{id}': {e}"),
        })?;

        if updated == 0 {
            return Err(BridgeError::AppNotFound { id: id.clone() });
        }
        Ok(())
    }

    /// Records a launch timestamp for `id`.
    pub fn update_last_launched(&self, id: &AppId, timestamp: DateTime<Utc>) -> BridgeResult<()> {
        let ts = timestamp.to_rfc3339();
        let updated = self
            .conn
            .execute(
                "UPDATE applications SET last_launched_at = ?1, updated_at = ?1 WHERE id = ?2",
                params![ts, id.as_str()],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to update launch timestamp for '{id}': {e}"),
            })?;

        if updated == 0 {
            return Err(BridgeError::AppNotFound { id: id.clone() });
        }
        Ok(())
    }

    /// Deletes an application record by ID. Returns `true` if a row was removed.
    pub fn delete(&self, id: &AppId) -> BridgeResult<bool> {
        let deleted = self
            .conn
            .execute("DELETE FROM applications WHERE id = ?1", [id.as_str()])
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to delete application '{id}': {e}"),
            })?;
        Ok(deleted > 0)
    }

    /// Performs a lightweight integrity and migration status check for `doctor`.
    pub fn health_check(&self) -> DiagnosticCheck {
        let version = match migrations::current_schema_version(&self.conn) {
            Ok(v) => v,
            Err(e) => {
                return DiagnosticCheck::fail(
                    "registry",
                    format!("failed to read registry schema version: {e}"),
                    Some("Verify permissions on the Rill Bridge data directory.".to_owned()),
                );
            }
        };

        let count: i64 = match self
            .conn
            .query_row("SELECT COUNT(*) FROM applications", [], |row| row.get(0))
        {
            Ok(c) => c,
            Err(e) => {
                return DiagnosticCheck::fail(
                    "registry",
                    format!("failed to query applications table: {e}"),
                    None,
                );
            }
        };

        DiagnosticCheck::pass(
            "registry",
            format!("SQLite registry healthy (schema v{version}, {count} registered app(s))"),
        )
    }

    // -----------------------------------------------------------------------
    // Host-owned session registry (decoupled from plugin lifetime)
    // -----------------------------------------------------------------------

    /// Inserts or updates a session record tracked independently of plugin crashes.
    pub fn upsert_session(&self, session: &SessionRecord) -> BridgeResult<()> {
        let state_str = session_state_to_str(session.state);
        let start_time = session
            .process_start_time
            .and_then(|v| i64::try_from(v).ok());
        self.conn
            .execute(
                r#"
INSERT INTO sessions (
    session_id, app_id, runtime_id, unit_name, pid, process_start_time, boot_id,
    scope_invocation_id, state, started_at, ended_at, exit_code
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
ON CONFLICT(session_id) DO UPDATE SET
    unit_name = excluded.unit_name,
    pid = excluded.pid,
    process_start_time = excluded.process_start_time,
    boot_id = excluded.boot_id,
    scope_invocation_id = excluded.scope_invocation_id,
    state = excluded.state,
    ended_at = excluded.ended_at,
    exit_code = excluded.exit_code
"#,
                params![
                    session.session_id,
                    session.app_id.as_str(),
                    session.runtime_id.as_str(),
                    session.unit_name,
                    session.pid.map(i64::from),
                    start_time,
                    session.boot_id,
                    session.scope_invocation_id,
                    state_str,
                    session.started_at.to_rfc3339(),
                    session.ended_at.map(|dt| dt.to_rfc3339()),
                    session.exit_code,
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to upsert session '{}': {e}", session.session_id),
            })?;
        Ok(())
    }

    /// Retrieves a single session record by ID.
    pub fn get_session(&self, session_id: &str) -> BridgeResult<Option<SessionRecord>> {
        let row = self
            .conn
            .query_row(
                r#"
SELECT session_id, app_id, runtime_id, unit_name, pid, process_start_time, boot_id,
       scope_invocation_id, state, started_at, ended_at, exit_code
FROM sessions
WHERE session_id = ?1
"#,
                [session_id],
                row_to_session,
            )
            .optional()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query session '{session_id}': {e}"),
            })?;

        match row {
            Some(Ok(s)) => Ok(Some(s)),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        }
    }

    /// Lists active sessions (`starting`, `running`, `detached`) across all runtimes.
    pub fn list_all_active_sessions(&self) -> BridgeResult<Vec<SessionRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
SELECT session_id, app_id, runtime_id, unit_name, pid, process_start_time, boot_id,
       scope_invocation_id, state, started_at, ended_at, exit_code
FROM sessions
WHERE state IN ('starting', 'running', 'detached')
ORDER BY started_at ASC
"#,
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare all active sessions query: {e}"),
            })?;

        let rows = stmt
            .query_map([], row_to_session)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to list all active sessions: {e}"),
            })?;

        let mut out = Vec::new();
        for row in rows {
            let parsed = row.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to read session row: {e}"),
            })?;
            out.push(parsed?);
        }
        Ok(out)
    }

    /// Lists active sessions (`starting`, `running`, `detached`) for a runtime so a
    /// restarted plugin can reattach to them.
    pub fn list_active_sessions_for_runtime(
        &self,
        runtime_id: &RuntimeId,
    ) -> BridgeResult<Vec<SessionRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                r#"
SELECT session_id, app_id, runtime_id, unit_name, pid, process_start_time, boot_id,
       scope_invocation_id, state, started_at, ended_at, exit_code
FROM sessions
WHERE runtime_id = ?1 AND state IN ('starting', 'running', 'detached')
ORDER BY started_at ASC
"#,
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare active sessions query: {e}"),
            })?;

        let rows = stmt
            .query_map([runtime_id.as_str()], row_to_session)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to list active sessions for '{runtime_id}': {e}"),
            })?;

        let mut out = Vec::new();
        for row in rows {
            let parsed = row.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to read session row: {e}"),
            })?;
            out.push(parsed?);
        }
        Ok(out)
    }

    /// Updates the state (and optional end timestamp / exit code) of a session.
    pub fn update_session_state(
        &self,
        session_id: &str,
        state: SessionState,
        ended_at: Option<DateTime<Utc>>,
        exit_code: Option<i32>,
    ) -> BridgeResult<bool> {
        let updated = self
            .conn
            .execute(
                "UPDATE sessions SET state = ?1, ended_at = ?2, exit_code = ?3 WHERE session_id = ?4",
                params![
                    session_state_to_str(state),
                    ended_at.map(|dt| dt.to_rfc3339()),
                    exit_code,
                    session_id,
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to update session '{session_id}': {e}"),
            })?;
        Ok(updated > 0)
    }

    // -----------------------------------------------------------------------
    // Plugin trust / permission approvals
    // -----------------------------------------------------------------------

    /// Saves or updates explicit user permission/hash/runner approval for a plugin.
    pub fn set_plugin_approval(&self, approval: &PluginApproval) -> BridgeResult<()> {
        let perms_json = serde_json::to_string(&approval.approved_permissions).map_err(|e| {
            BridgeError::RegistryError {
                message: format!("failed to serialize approved permissions: {e}"),
            }
        })?;
        let runner_strs: Vec<String> = approval
            .approved_runners
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let runners_json =
            serde_json::to_string(&runner_strs).map_err(|e| BridgeError::RegistryError {
                message: format!("failed to serialize approved runners: {e}"),
            })?;
        self.conn
            .execute(
                r#"
INSERT INTO plugin_approvals (
    plugin_id, plugin_version, approved_sha256, approved_permissions_json,
    approved_runners_json, approved_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
ON CONFLICT(plugin_id) DO UPDATE SET
    plugin_version = excluded.plugin_version,
    approved_sha256 = excluded.approved_sha256,
    approved_permissions_json = excluded.approved_permissions_json,
    approved_runners_json = excluded.approved_runners_json,
    approved_at = excluded.approved_at
"#,
                params![
                    approval.plugin_id.as_str(),
                    approval.plugin_version,
                    approval.approved_sha256,
                    perms_json,
                    runners_json,
                    approval.approved_at.to_rfc3339(),
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!(
                    "failed to store approval for plugin '{}': {e}",
                    approval.plugin_id
                ),
            })?;
        Ok(())
    }

    /// Loads stored approval metadata for a plugin, if it has ever been approved.
    pub fn get_plugin_approval(
        &self,
        plugin_id: &RuntimeId,
    ) -> BridgeResult<Option<PluginApproval>> {
        let row = self
            .conn
            .query_row(
                r#"
SELECT plugin_id, plugin_version, approved_sha256, approved_permissions_json,
       approved_runners_json, approved_at
FROM plugin_approvals
WHERE plugin_id = ?1
"#,
                [plugin_id.as_str()],
                |row| {
                    let id_str: String = row.get(0)?;
                    let plugin_version: String = row.get(1)?;
                    let approved_sha256: Option<String> = row.get(2)?;
                    let perms_json: String = row.get(3)?;
                    let runners_json: String = row.get(4)?;
                    let approved_at_str: String = row.get(5)?;
                    Ok((
                        id_str,
                        plugin_version,
                        approved_sha256,
                        perms_json,
                        runners_json,
                        approved_at_str,
                    ))
                },
            )
            .optional()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query approval for plugin '{plugin_id}': {e}"),
            })?;

        let Some((
            id_str,
            plugin_version,
            approved_sha256,
            perms_json,
            runners_json,
            approved_at_str,
        )) = row
        else {
            return Ok(None);
        };

        let approved_permissions: BTreeSet<PluginPermission> = serde_json::from_str(&perms_json)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("invalid approved_permissions_json for '{plugin_id}': {e}"),
            })?;
        let runner_strs: Vec<String> =
            serde_json::from_str(&runners_json).map_err(|e| BridgeError::RegistryError {
                message: format!("invalid approved_runners_json for '{plugin_id}': {e}"),
            })?;
        let approved_runners = runner_strs.into_iter().map(PathBuf::from).collect();

        Ok(Some(PluginApproval {
            plugin_id: RuntimeId::parse(id_str)?,
            plugin_version,
            approved_sha256,
            approved_permissions,
            approved_runners,
            approved_at: parse_dt(&approved_at_str, "approved_at")?,
        }))
    }

    // -----------------------------------------------------------------------
    // Persisted per-application permission & sandbox opt-out policies
    // -----------------------------------------------------------------------

    /// Saves or updates explicit per-application permissions and unsandboxed opt-in.
    pub fn set_app_policy(&self, policy: &AppPolicy) -> BridgeResult<()> {
        let perms_json =
            serde_json::to_string(&policy.permissions).map_err(|e| BridgeError::RegistryError {
                message: format!("failed to serialize app permissions: {e}"),
            })?;
        self.conn
            .execute(
                r#"
INSERT INTO app_policies (app_id, permissions_json, allow_unsandboxed, updated_at)
VALUES (?1, ?2, ?3, ?4)
ON CONFLICT(app_id) DO UPDATE SET
    permissions_json = excluded.permissions_json,
    allow_unsandboxed = excluded.allow_unsandboxed,
    updated_at = excluded.updated_at
"#,
                params![
                    policy.app_id.as_str(),
                    perms_json,
                    if policy.allow_unsandboxed { 1i64 } else { 0i64 },
                    policy.updated_at.to_rfc3339(),
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to store app policy for '{}': {e}", policy.app_id),
            })?;
        Ok(())
    }

    /// Loads the persisted per-application policy, if one has been configured.
    pub fn get_app_policy(&self, app_id: &AppId) -> BridgeResult<Option<AppPolicy>> {
        let row = self
            .conn
            .query_row(
                "SELECT app_id, permissions_json, allow_unsandboxed, updated_at FROM app_policies WHERE app_id = ?1",
                [app_id.as_str()],
                |row| {
                    let id_str: String = row.get(0)?;
                    let perms_json: String = row.get(1)?;
                    let allow_unsandboxed: i64 = row.get(2)?;
                    let updated_at_str: String = row.get(3)?;
                    Ok((id_str, perms_json, allow_unsandboxed != 0, updated_at_str))
                },
            )
            .optional()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query app policy for '{app_id}': {e}"),
            })?;

        let Some((id_str, perms_json, allow_unsandboxed, updated_at_str)) = row else {
            return Ok(None);
        };
        let permissions: BTreeSet<PluginPermission> =
            serde_json::from_str(&perms_json).map_err(|e| BridgeError::RegistryError {
                message: format!("invalid permissions_json for app '{app_id}': {e}"),
            })?;

        Ok(Some(AppPolicy {
            app_id: AppId::parse(id_str)?,
            permissions,
            allow_unsandboxed,
            updated_at: parse_dt(&updated_at_str, "updated_at")?,
        }))
    }

    // -----------------------------------------------------------------------
    // Permission broker requests & grants (migration v6)
    // -----------------------------------------------------------------------

    /// Inserts a new pending permission request. Never grants permission.
    pub fn insert_permission_request(&self, req: &PermissionRequestRecord) -> BridgeResult<()> {
        self.conn
            .execute(
                "INSERT INTO permission_requests \
                 (request_id, app_id, permission, resource_scope, reason, status, created_at, resolved_at, resolved_by, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    req.request_id,
                    req.app_id.as_str(),
                    req.permission.as_str(),
                    req.resource_scope,
                    req.reason,
                    req.status.as_str(),
                    req.created_at.to_rfc3339(),
                    req.resolved_at.map(|dt| dt.to_rfc3339()),
                    req.resolved_by,
                    req.expires_at.map(|dt| dt.to_rfc3339()),
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to insert permission request '{}': {e}", req.request_id),
            })?;
        Ok(())
    }

    /// Loads a permission request by ID.
    pub fn get_permission_request(
        &self,
        request_id: &str,
    ) -> BridgeResult<Option<PermissionRequestRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT request_id, app_id, permission, resource_scope, reason, status, created_at, resolved_at, resolved_by, expires_at \
                 FROM permission_requests WHERE request_id = ?1",
                [request_id],
                row_to_permission_request,
            )
            .optional()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query permission request '{request_id}': {e}"),
            })?;
        row.transpose()
    }

    /// Lists permission requests, optionally filtered by `app_id` and `pending_only`.
    pub fn list_permission_requests(
        &self,
        app_id: Option<&AppId>,
        pending_only: bool,
    ) -> BridgeResult<Vec<PermissionRequestRecord>> {
        let mut sql = String::from(
            "SELECT request_id, app_id, permission, resource_scope, reason, status, created_at, resolved_at, resolved_by, expires_at \
             FROM permission_requests WHERE 1=1",
        );
        let mut params_vec: Vec<Box<dyn rusqlite::ToSql>> = Vec::new();
        if let Some(id) = app_id {
            sql.push_str(" AND app_id = ?");
            params_vec.push(Box::new(id.as_str().to_owned()));
        }
        if pending_only {
            sql.push_str(" AND status = 'pending'");
        }
        sql.push_str(" ORDER BY created_at DESC");

        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare permission_requests query: {e}"),
            })?;
        let refs: Vec<&dyn rusqlite::ToSql> = params_vec.iter().map(|p| p.as_ref()).collect();
        let rows = stmt
            .query_map(refs.as_slice(), row_to_permission_request)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query permission_requests: {e}"),
            })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to read permission request row: {e}"),
            })??);
        }
        Ok(out)
    }

    /// Atomically updates a permission request status and records the corresponding grant/denial.
    pub fn resolve_permission_request(
        &mut self,
        request_id: &str,
        status: PermissionRequestStatus,
        resolved_by: &str,
        expires_at: Option<DateTime<Utc>>,
        grant: &PermissionGrantRecord,
    ) -> BridgeResult<()> {
        let tx = self
            .conn
            .transaction()
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to start resolve_permission_request tx: {e}"),
            })?;
        let now = Utc::now().to_rfc3339();
        let updated = tx
            .execute(
                "UPDATE permission_requests \
                 SET status = ?1, resolved_at = ?2, resolved_by = ?3, expires_at = ?4 \
                 WHERE request_id = ?5 AND status = 'pending'",
                params![
                    status.as_str(),
                    now,
                    resolved_by,
                    expires_at.map(|dt| dt.to_rfc3339()),
                    request_id,
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to update permission request '{request_id}': {e}"),
            })?;
        if updated == 0 {
            return Err(BridgeError::RegistryError {
                message: format!("permission request '{request_id}' not found or already resolved"),
            });
        }
        tx.execute(
            "INSERT INTO permission_grants \
             (grant_id, app_id, permission, grant_kind, resource_scope, created_at, expires_at, revoked_at, granted_by) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                grant.grant_id,
                grant.app_id.as_str(),
                grant.permission.as_str(),
                grant.grant_kind.as_str(),
                grant.resource_scope,
                grant.created_at.to_rfc3339(),
                grant.expires_at.map(|dt| dt.to_rfc3339()),
                grant.revoked_at.map(|dt| dt.to_rfc3339()),
                grant.granted_by,
            ],
        )
        .map_err(|e| BridgeError::RegistryError {
            message: format!("failed to insert permission grant '{}': {e}", grant.grant_id),
        })?;
        tx.commit().map_err(|e| BridgeError::RegistryError {
            message: format!("failed to commit resolve_permission_request tx: {e}"),
        })?;
        Ok(())
    }

    /// Inserts a permission grant or explicit denial record directly (broker/admin only).
    pub fn insert_permission_grant(&self, grant: &PermissionGrantRecord) -> BridgeResult<()> {
        self.conn
            .execute(
                "INSERT INTO permission_grants \
                 (grant_id, app_id, permission, grant_kind, resource_scope, created_at, expires_at, revoked_at, granted_by) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    grant.grant_id,
                    grant.app_id.as_str(),
                    grant.permission.as_str(),
                    grant.grant_kind.as_str(),
                    grant.resource_scope,
                    grant.created_at.to_rfc3339(),
                    grant.expires_at.map(|dt| dt.to_rfc3339()),
                    grant.revoked_at.map(|dt| dt.to_rfc3339()),
                    grant.granted_by,
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to insert permission grant '{}': {e}", grant.grant_id),
            })?;
        Ok(())
    }

    /// Lists all permission grant records (including revoked/expired) for an application.
    pub fn list_permission_grants(
        &self,
        app_id: &AppId,
    ) -> BridgeResult<Vec<PermissionGrantRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT grant_id, app_id, permission, grant_kind, resource_scope, created_at, expires_at, revoked_at, granted_by \
                 FROM permission_grants WHERE app_id = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare permission_grants query: {e}"),
            })?;
        let rows = stmt
            .query_map([app_id.as_str()], row_to_permission_grant)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query permission_grants for '{app_id}': {e}"),
            })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to read permission grant row: {e}"),
            })??);
        }
        Ok(out)
    }

    /// Revokes all active matching permission grants for `(app_id, permission, resource_scope)`.
    /// When `resource_scope` is `None`, revokes all active grants for that permission regardless of scope.
    pub fn revoke_permission_grants(
        &self,
        app_id: &AppId,
        permission: PluginPermission,
        resource_scope: Option<&str>,
    ) -> BridgeResult<usize> {
        let now = Utc::now().to_rfc3339();
        let count = match resource_scope {
            Some(scope) => self.conn.execute(
                "UPDATE permission_grants SET revoked_at = ?1 \
                 WHERE app_id = ?2 AND permission = ?3 AND resource_scope = ?4 AND revoked_at IS NULL",
                params![now, app_id.as_str(), permission.as_str(), scope],
            ),
            None => self.conn.execute(
                "UPDATE permission_grants SET revoked_at = ?1 \
                 WHERE app_id = ?2 AND permission = ?3 AND revoked_at IS NULL",
                params![now, app_id.as_str(), permission.as_str()],
            ),
        }
        .map_err(|e| BridgeError::RegistryError {
            message: format!("failed to revoke permission '{permission}' for '{app_id}': {e}"),
        })?;
        Ok(count)
    }

    /// Persists a folder-specific AppFS read-only or read-write grant for `app_id`.
    /// Only valid `user://` logical roots are accepted (never unrestricted `$HOME`).
    pub fn set_appfs_folder_grant(
        &self,
        app_id: &AppId,
        logical_root: rill_appfs::LogicalRoot,
        read_only: bool,
        granted_by: &str,
    ) -> BridgeResult<()> {
        if !logical_root.is_user_root() {
            return Err(BridgeError::RegistryError {
                message: format!(
                    "only user:// logical roots may be granted per-app, got '{}'",
                    logical_root.uri()
                ),
            });
        }
        let now = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "INSERT INTO appfs_folder_grants \
                 (app_id, logical_root, read_only, granted_by, granted_at, revoked_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL) \
                 ON CONFLICT(app_id, logical_root) DO UPDATE SET \
                 read_only = excluded.read_only, \
                 granted_by = excluded.granted_by, \
                 granted_at = excluded.granted_at, \
                 revoked_at = NULL",
                params![
                    app_id.as_str(),
                    logical_root.uri(),
                    i64::from(read_only),
                    granted_by,
                    now
                ],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!(
                    "failed to persist appfs grant '{}' for '{app_id}': {e}",
                    logical_root.uri()
                ),
            })?;
        Ok(())
    }

    /// Revokes a folder-specific AppFS grant for `app_id`. Takes effect on next launch.
    pub fn revoke_appfs_folder_grant(
        &self,
        app_id: &AppId,
        logical_root: rill_appfs::LogicalRoot,
    ) -> BridgeResult<usize> {
        let now = Utc::now().to_rfc3339();
        let count = self
            .conn
            .execute(
                "UPDATE appfs_folder_grants SET revoked_at = ?1 \
                 WHERE app_id = ?2 AND logical_root = ?3 AND revoked_at IS NULL",
                params![now, app_id.as_str(), logical_root.uri()],
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!(
                    "failed to revoke appfs grant '{}' for '{app_id}': {e}",
                    logical_root.uri()
                ),
            })?;
        Ok(count)
    }

    /// Lists active (non-revoked) AppFS folder grants for `app_id`.
    pub fn list_appfs_folder_grants(
        &self,
        app_id: &AppId,
    ) -> BridgeResult<Vec<(String, bool, String, String)>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT logical_root, read_only, granted_by, granted_at \
                 FROM appfs_folder_grants \
                 WHERE app_id = ?1 AND revoked_at IS NULL \
                 ORDER BY logical_root ASC",
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to prepare appfs_folder_grants query: {e}"),
            })?;
        let rows = stmt
            .query_map(params![app_id.as_str()], |row| {
                let root: String = row.get(0)?;
                let ro: i64 = row.get(1)?;
                let by: String = row.get(2)?;
                let at: String = row.get(3)?;
                Ok((root, ro != 0, by, at))
            })
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query appfs_folder_grants for '{app_id}': {e}"),
            })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| BridgeError::RegistryError {
                message: format!("failed to decode appfs_folder_grants row: {e}"),
            })?);
        }
        Ok(out)
    }

    /// Resolves persisted active AppFS folder grants for `app_id` into a [`rill_appfs::GrantSet`].
    pub fn appfs_grant_set_for_app(&self, app_id: &AppId) -> BridgeResult<rill_appfs::GrantSet> {
        let mut set = rill_appfs::GrantSet::default();
        for (raw_root, read_only, _, _) in self.list_appfs_folder_grants(app_id)? {
            if let Some(root) = rill_appfs::LogicalRoot::parse_user_root(&raw_root) {
                if read_only {
                    set.grant_ro(root);
                } else {
                    set.grant_rw(root);
                }
            }
        }
        Ok(set)
    }
}

fn row_to_permission_request(
    row: &Row<'_>,
) -> rusqlite::Result<BridgeResult<PermissionRequestRecord>> {
    let request_id: String = row.get(0)?;
    let app_id: String = row.get(1)?;
    let perm: String = row.get(2)?;
    let resource_scope: Option<String> = row.get(3)?;
    let reason: String = row.get(4)?;
    let status: String = row.get(5)?;
    let created_at: String = row.get(6)?;
    let resolved_at: Option<String> = row.get(7)?;
    let resolved_by: Option<String> = row.get(8)?;
    let expires_at: Option<String> = row.get(9)?;
    Ok((|| {
        Ok(PermissionRequestRecord {
            request_id,
            app_id: AppId::parse(app_id)?,
            permission: perm
                .parse::<PluginPermission>()
                .map_err(|m| BridgeError::RegistryError { message: m })?,
            resource_scope,
            reason,
            status: status
                .parse::<PermissionRequestStatus>()
                .map_err(|m| BridgeError::RegistryError { message: m })?,
            created_at: parse_dt(&created_at, "created_at")?,
            resolved_at: resolved_at
                .as_deref()
                .map(|s| parse_dt(s, "resolved_at"))
                .transpose()?,
            resolved_by,
            expires_at: expires_at
                .as_deref()
                .map(|s| parse_dt(s, "expires_at"))
                .transpose()?,
        })
    })())
}

fn row_to_permission_grant(row: &Row<'_>) -> rusqlite::Result<BridgeResult<PermissionGrantRecord>> {
    let grant_id: String = row.get(0)?;
    let app_id: String = row.get(1)?;
    let perm: String = row.get(2)?;
    let grant_kind: String = row.get(3)?;
    let resource_scope: Option<String> = row.get(4)?;
    let created_at: String = row.get(5)?;
    let expires_at: Option<String> = row.get(6)?;
    let revoked_at: Option<String> = row.get(7)?;
    let granted_by: String = row.get(8)?;
    Ok((|| {
        Ok(PermissionGrantRecord {
            grant_id,
            app_id: AppId::parse(app_id)?,
            permission: perm
                .parse::<PluginPermission>()
                .map_err(|m| BridgeError::RegistryError { message: m })?,
            grant_kind: grant_kind
                .parse::<PermissionGrantKind>()
                .map_err(|m| BridgeError::RegistryError { message: m })?,
            resource_scope,
            created_at: parse_dt(&created_at, "created_at")?,
            expires_at: expires_at
                .as_deref()
                .map(|s| parse_dt(s, "expires_at"))
                .transpose()?,
            revoked_at: revoked_at
                .as_deref()
                .map(|s| parse_dt(s, "revoked_at"))
                .transpose()?,
            granted_by,
        })
    })())
}

fn path_to_string(path: &Path) -> BridgeResult<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| BridgeError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must be valid UTF-8 for registry storage".to_owned(),
        })
}

fn parse_dt(raw: &str, field: &str) -> BridgeResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| BridgeError::RegistryError {
            message: format!("invalid timestamp in column '{field}': {e}"),
        })
}

fn row_to_record(row: &Row<'_>) -> rusqlite::Result<BridgeResult<ApplicationRecord>> {
    let id_str: String = row.get(0)?;
    let name: String = row.get(1)?;
    let version: Option<String> = row.get(2)?;
    let executable_path: String = row.get(3)?;
    let original_path: Option<String> = row.get(4)?;
    let managed_dir: String = row.get(5)?;
    let runtime_env_path: Option<String> = row.get(6)?;
    let architecture_str: String = row.get(7)?;
    let runtime_id_str: String = row.get(8)?;
    let runtime_version: Option<String> = row.get(9)?;
    let state_str: String = row.get(10)?;
    let created_at_str: String = row.get(11)?;
    let updated_at_str: String = row.get(12)?;
    let last_launched_str: Option<String> = row.get(13)?;
    let metadata_json: String = row.get(14)?;

    let parsed = (|| -> BridgeResult<ApplicationRecord> {
        let id = AppId::parse(id_str)?;
        let architecture = Architecture::from_str(&architecture_str)?;
        let runtime_id = RuntimeId::parse(runtime_id_str)?;
        let state = AppState::from_str(&state_str)?;
        let created_at = parse_dt(&created_at_str, "created_at")?;
        let updated_at = parse_dt(&updated_at_str, "updated_at")?;
        let last_launched_at = last_launched_str
            .as_deref()
            .map(|s| parse_dt(s, "last_launched_at"))
            .transpose()?;
        let metadata: BTreeMap<String, String> =
            serde_json::from_str(&metadata_json).map_err(|e| BridgeError::RegistryError {
                message: format!("invalid metadata_json for '{id}': {e}"),
            })?;

        Ok(ApplicationRecord {
            id,
            name,
            version,
            executable_path: PathBuf::from(executable_path),
            original_path: original_path.map(PathBuf::from),
            managed_dir: PathBuf::from(managed_dir),
            runtime_env_path: runtime_env_path.map(PathBuf::from),
            architecture,
            runtime_id,
            runtime_version,
            state,
            created_at,
            updated_at,
            last_launched_at,
            metadata,
        })
    })();

    Ok(parsed)
}

fn session_state_to_str(state: SessionState) -> &'static str {
    match state {
        SessionState::Starting => "starting",
        SessionState::Running => "running",
        SessionState::Stopping => "stopping",
        SessionState::Stopped => "stopped",
        SessionState::Failed => "failed",
        SessionState::Detached => "detached",
    }
}

fn parse_session_state(raw: &str) -> BridgeResult<SessionState> {
    match raw {
        "starting" => Ok(SessionState::Starting),
        "running" => Ok(SessionState::Running),
        "stopping" => Ok(SessionState::Stopping),
        "stopped" => Ok(SessionState::Stopped),
        "failed" => Ok(SessionState::Failed),
        "detached" => Ok(SessionState::Detached),
        other => Err(BridgeError::RegistryError {
            message: format!("unknown session state '{other}'"),
        }),
    }
}

fn row_to_session(row: &Row<'_>) -> rusqlite::Result<BridgeResult<SessionRecord>> {
    let session_id: String = row.get(0)?;
    let app_id_str: String = row.get(1)?;
    let runtime_id_str: String = row.get(2)?;
    let unit_name: String = row.get(3)?;
    let pid: Option<i64> = row.get(4)?;
    let process_start_time: Option<i64> = row.get(5)?;
    let boot_id: Option<String> = row.get(6)?;
    let scope_invocation_id: Option<String> = row.get(7)?;
    let state_str: String = row.get(8)?;
    let started_at_str: String = row.get(9)?;
    let ended_at_str: Option<String> = row.get(10)?;
    let exit_code: Option<i32> = row.get(11)?;

    let parsed = (|| -> BridgeResult<SessionRecord> {
        Ok(SessionRecord {
            session_id,
            app_id: AppId::parse(app_id_str)?,
            runtime_id: RuntimeId::parse(runtime_id_str)?,
            unit_name,
            pid: pid.and_then(|p| u32::try_from(p).ok()),
            process_start_time: process_start_time.and_then(|t| u64::try_from(t).ok()),
            boot_id,
            scope_invocation_id,
            state: parse_session_state(&state_str)?,
            started_at: parse_dt(&started_at_str, "started_at")?,
            ended_at: ended_at_str
                .as_deref()
                .map(|s| parse_dt(s, "ended_at"))
                .transpose()?,
            exit_code,
        })
    })();

    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(id: &str) -> ApplicationRecord {
        let now = Utc::now();
        ApplicationRecord {
            id: AppId::parse(id).unwrap(),
            name: "Sample App".to_owned(),
            version: Some("1.0.0".to_owned()),
            executable_path: PathBuf::from(
                "/home/user/.local/share/rill-bridge/apps/sample/app.exe",
            ),
            original_path: Some(PathBuf::from("/tmp/app.exe")),
            managed_dir: PathBuf::from("/home/user/.local/share/rill-bridge/apps/sample"),
            runtime_env_path: Some(PathBuf::from(
                "/home/user/.local/share/rill-bridge/runtimes/wine/sample",
            )),
            architecture: Architecture::X86_64,
            runtime_id: RuntimeId::wine(),
            runtime_version: Some("wine-9.0".to_owned()),
            state: AppState::Ready,
            created_at: now,
            updated_at: now,
            last_launched_at: None,
            metadata: BTreeMap::from([("subsystem".to_owned(), "windows_gui".to_owned())]),
        }
    }

    #[test]
    fn crud_and_duplicate_rejection() {
        let registry = SqliteRegistry::open_in_memory().unwrap();
        let rec = sample_record("sample-app");

        registry.insert(&rec).unwrap();
        assert!(registry.exists(&rec.id).unwrap());

        let err = registry.insert(&rec).unwrap_err();
        assert!(matches!(err, BridgeError::AppAlreadyExists { .. }));

        let fetched = registry.get(&rec.id).unwrap().expect("record missing");
        assert_eq!(fetched.id, rec.id);
        assert_eq!(fetched.name, "Sample App");
        assert_eq!(fetched.architecture, Architecture::X86_64);
        assert_eq!(
            fetched.metadata.get("subsystem").map(String::as_str),
            Some("windows_gui")
        );

        registry
            .update_state(&rec.id, AppState::Broken, None)
            .unwrap();
        assert_eq!(
            registry.get(&rec.id).unwrap().unwrap().state,
            AppState::Broken
        );

        let launched_at = Utc::now();
        registry.update_last_launched(&rec.id, launched_at).unwrap();
        assert!(
            registry
                .get(&rec.id)
                .unwrap()
                .unwrap()
                .last_launched_at
                .is_some()
        );

        assert_eq!(registry.list().unwrap().len(), 1);
        assert!(registry.delete(&rec.id).unwrap());
        assert!(!registry.delete(&rec.id).unwrap());
        assert!(registry.list().unwrap().is_empty());
    }

    #[test]
    fn file_backed_migrations_are_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let db = tmp.path().join("nested/registry.db");

        {
            let reg = SqliteRegistry::open(&db).unwrap();
            reg.insert(&sample_record("persisted-app")).unwrap();
        }

        let reg = SqliteRegistry::open(&db).unwrap();
        assert_eq!(reg.list().unwrap().len(), 1);
        let check = reg.health_check();
        assert_eq!(check.status, rill_bridge_api::CheckStatus::Pass);
        assert!(check.message.contains("schema v7"));

        let app_id = AppId::parse("docs-test").unwrap();
        reg.set_appfs_folder_grant(
            &app_id,
            rill_appfs::LogicalRoot::UserDocuments,
            false,
            "test",
        )
        .unwrap();
        reg.set_appfs_folder_grant(
            &app_id,
            rill_appfs::LogicalRoot::UserDownloads,
            true,
            "test",
        )
        .unwrap();
        let set = reg.appfs_grant_set_for_app(&app_id).unwrap();
        assert_eq!(
            set.access_for(rill_appfs::LogicalRoot::UserDocuments),
            Some(false)
        );
        assert_eq!(
            set.access_for(rill_appfs::LogicalRoot::UserDownloads),
            Some(true)
        );
        assert_eq!(set.access_for(rill_appfs::LogicalRoot::UserPictures), None);
        assert_eq!(
            reg.revoke_appfs_folder_grant(&app_id, rill_appfs::LogicalRoot::UserDocuments)
                .unwrap(),
            1
        );
        let set2 = reg.appfs_grant_set_for_app(&app_id).unwrap();
        assert_eq!(
            set2.access_for(rill_appfs::LogicalRoot::UserDocuments),
            None
        );
        assert_eq!(
            set2.access_for(rill_appfs::LogicalRoot::UserDownloads),
            Some(true)
        );
    }

    #[test]
    fn sessions_and_plugin_approvals_roundtrip() {
        let reg = SqliteRegistry::open_in_memory().unwrap();
        let now = Utc::now();
        let rt = RuntimeId::parse("reference").unwrap();

        let s1 = SessionRecord {
            session_id: "sess-1".to_owned(),
            app_id: AppId::parse("my-app").unwrap(),
            runtime_id: rt.clone(),
            unit_name: "rill-app-sess-1.scope".to_owned(),
            pid: Some(4242),
            process_start_time: Some(123456),
            boot_id: Some("boot-uuid-test".to_owned()),
            scope_invocation_id: Some("inv-uuid-test".to_owned()),
            state: SessionState::Running,
            started_at: now,
            ended_at: None,
            exit_code: None,
        };
        reg.upsert_session(&s1).unwrap();
        assert_eq!(reg.list_active_sessions_for_runtime(&rt).unwrap().len(), 1);
        let loaded_s = reg.get_session("sess-1").unwrap().unwrap();
        assert_eq!(loaded_s.process_start_time, Some(123456));
        assert_eq!(loaded_s.boot_id.as_deref(), Some("boot-uuid-test"));
        assert_eq!(
            loaded_s.scope_invocation_id.as_deref(),
            Some("inv-uuid-test")
        );

        reg.update_session_state("sess-1", SessionState::Stopped, Some(now), Some(0))
            .unwrap();
        assert!(
            reg.list_active_sessions_for_runtime(&rt)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            reg.get_session("sess-1").unwrap().unwrap().exit_code,
            Some(0)
        );

        let approval = PluginApproval {
            plugin_id: rt.clone(),
            plugin_version: "0.1.0".to_owned(),
            approved_sha256: Some("a".repeat(64)),
            approved_permissions: BTreeSet::from([PluginPermission::SystemdScope]),
            approved_runners: BTreeSet::from([PathBuf::from("/usr/bin/wine")]),
            approved_at: now,
        };
        reg.set_plugin_approval(&approval).unwrap();
        let loaded = reg.get_plugin_approval(&rt).unwrap().unwrap();
        assert_eq!(loaded.plugin_version, "0.1.0");
        assert!(
            loaded
                .approved_permissions
                .contains(&PluginPermission::SystemdScope)
        );
    }
}
