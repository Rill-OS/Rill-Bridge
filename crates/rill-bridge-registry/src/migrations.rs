use rusqlite::{Connection, Transaction};
use tracing::{debug, info};

use rill_bridge_api::{BridgeError, BridgeResult};

struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_applications_schema",
        sql: r#"
CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    version TEXT,
    executable_path TEXT NOT NULL,
    original_path TEXT,
    managed_dir TEXT NOT NULL,
    runtime_env_path TEXT,
    architecture TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    runtime_version TEXT,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_launched_at TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_applications_runtime_id ON applications (runtime_id);
CREATE INDEX IF NOT EXISTS idx_applications_state ON applications (state);
"#,
    },
    Migration {
        version: 2,
        name: "plugin_host_sessions_jobs_approvals",
        sql: r#"
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY NOT NULL,
    app_id TEXT NOT NULL,
    runtime_id TEXT NOT NULL,
    unit_name TEXT NOT NULL,
    pid INTEGER,
    state TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    exit_code INTEGER
);

CREATE INDEX IF NOT EXISTS idx_sessions_runtime_id ON sessions (runtime_id);
CREATE INDEX IF NOT EXISTS idx_sessions_state ON sessions (state);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY NOT NULL,
    operation TEXT NOT NULL,
    state TEXT NOT NULL,
    progress_percent INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deadline TEXT
);

CREATE INDEX IF NOT EXISTS idx_jobs_state ON jobs (state);

CREATE TABLE IF NOT EXISTS plugin_approvals (
    plugin_id TEXT PRIMARY KEY NOT NULL,
    plugin_version TEXT NOT NULL,
    approved_sha256 TEXT,
    approved_permissions_json TEXT NOT NULL DEFAULT '[]',
    approved_at TEXT NOT NULL
);
"#,
    },
    Migration {
        version: 3,
        name: "session_identity_verification_fields",
        sql: r#"
ALTER TABLE sessions ADD COLUMN process_start_time INTEGER;
ALTER TABLE sessions ADD COLUMN boot_id TEXT;
ALTER TABLE sessions ADD COLUMN scope_invocation_id TEXT;
"#,
    },
    Migration {
        version: 4,
        name: "plugin_approval_approved_runners",
        sql: r#"
ALTER TABLE plugin_approvals ADD COLUMN approved_runners_json TEXT NOT NULL DEFAULT '[]';
"#,
    },
    Migration {
        version: 5,
        name: "per_application_policies",
        sql: r#"
CREATE TABLE IF NOT EXISTS app_policies (
    app_id TEXT PRIMARY KEY NOT NULL,
    permissions_json TEXT NOT NULL DEFAULT '[]',
    allow_unsandboxed INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"#,
    },
    Migration {
        version: 6,
        name: "permission_broker_tables",
        sql: r#"
CREATE TABLE IF NOT EXISTS permission_requests (
    request_id TEXT PRIMARY KEY NOT NULL,
    app_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    resource_scope TEXT,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    resolved_by TEXT,
    expires_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_permission_requests_app ON permission_requests(app_id, status);

CREATE TABLE IF NOT EXISTS permission_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    app_id TEXT NOT NULL,
    permission TEXT NOT NULL,
    grant_kind TEXT NOT NULL,
    resource_scope TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT,
    granted_by TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_permission_grants_app ON permission_grants(app_id, permission, revoked_at);
"#,
    },
    Migration {
        version: 7,
        name: "appfs_folder_grants",
        sql: r#"
CREATE TABLE IF NOT EXISTS appfs_folder_grants (
    app_id TEXT NOT NULL,
    logical_root TEXT NOT NULL,
    read_only INTEGER NOT NULL,
    granted_by TEXT NOT NULL,
    granted_at TEXT NOT NULL,
    revoked_at TEXT,
    PRIMARY KEY (app_id, logical_root)
);
CREATE INDEX IF NOT EXISTS idx_appfs_folder_grants_active ON appfs_folder_grants(app_id, revoked_at);
"#,
    },
];

/// Applies all pending schema migrations in version order inside transactions.
pub fn run_migrations(conn: &mut Connection) -> BridgeResult<()> {
    conn.execute_batch(
        r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY NOT NULL,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
"#,
    )
    .map_err(|e| BridgeError::RegistryError {
        message: format!("failed to initialize schema_migrations table: {e}"),
    })?;

    for migration in MIGRATIONS {
        let already_applied: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
                [migration.version],
                |row| row.get(0),
            )
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to query migration v{}: {e}", migration.version),
            })?;

        if already_applied {
            debug!(
                version = migration.version,
                name = migration.name,
                "registry migration already applied"
            );
            continue;
        }

        let tx: Transaction<'_> = conn.transaction().map_err(|e| BridgeError::RegistryError {
            message: format!("failed to start migration v{} tx: {e}", migration.version),
        })?;
        tx.execute_batch(migration.sql)
            .map_err(|e| BridgeError::RegistryError {
                message: format!("failed to apply migration v{}: {e}", migration.version),
            })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name) VALUES (?1, ?2)",
            rusqlite::params![migration.version, migration.name],
        )
        .map_err(|e| BridgeError::RegistryError {
            message: format!("failed to record migration v{}: {e}", migration.version),
        })?;
        tx.commit().map_err(|e| BridgeError::RegistryError {
            message: format!("failed to commit migration v{}: {e}", migration.version),
        })?;

        info!(
            version = migration.version,
            name = migration.name,
            "applied registry migration"
        );
    }

    Ok(())
}

/// Returns the latest applied migration version, or `0` if none have been applied.
pub fn current_schema_version(conn: &Connection) -> BridgeResult<i64> {
    conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )
    .map_err(|e| BridgeError::RegistryError {
        message: format!("failed to read schema version: {e}"),
    })
}
