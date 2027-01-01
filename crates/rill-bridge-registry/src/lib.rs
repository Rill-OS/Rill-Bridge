//! Persistent SQLite application registry for Rill Bridge.

pub mod migrations;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, ErrorCode, OptionalExtension, Row, params};
use tracing::debug;

use rill_bridge_api::{
    AppId, AppState, ApplicationRecord, Architecture, BridgeError, BridgeResult, DiagnosticCheck,
    RuntimeId,
};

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
    }
}
