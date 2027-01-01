use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::{BridgeError, BridgeResult};
use crate::models::{DirectoryInfo, RuntimeId};

const APP_DIR_NAME: &str = "rill-bridge";

/// XDG-compliant directory layout used by Rill Bridge.
///
/// All paths are per-user and never require root privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgePaths {
    pub data_dir: PathBuf,
    pub apps_dir: PathBuf,
    pub runtimes_dir: PathBuf,
    pub registry_db: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
}

impl BridgePaths {
    /// Resolves paths following the XDG Base Directory Specification.
    pub fn from_xdg() -> BridgeResult<Self> {
        let home = env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| BridgeError::Internal {
                message: "HOME environment variable is not set".to_owned(),
            })?;

        let data_home = xdg_dir("XDG_DATA_HOME", home.join(".local/share"));
        let config_home = xdg_dir("XDG_CONFIG_HOME", home.join(".config"));
        let state_home = xdg_dir("XDG_STATE_HOME", home.join(".local/state"));
        let cache_home = xdg_dir("XDG_CACHE_HOME", home.join(".cache"));

        let data_dir = data_home.join(APP_DIR_NAME);
        Ok(Self::from_roots(
            data_dir,
            config_home.join(APP_DIR_NAME),
            state_home.join(APP_DIR_NAME),
            cache_home.join(APP_DIR_NAME),
        ))
    }

    /// Constructs isolated paths rooted under a single data directory.
    /// Useful for developer overrides (`--data-dir`) and automated tests.
    pub fn from_data_dir(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let config_dir = data_dir.join("config");
        let state_dir = data_dir.join("state");
        let cache_dir = data_dir.join("cache");
        Self::from_roots(data_dir, config_dir, state_dir, cache_dir)
    }

    fn from_roots(
        data_dir: PathBuf,
        config_dir: PathBuf,
        state_dir: PathBuf,
        cache_dir: PathBuf,
    ) -> Self {
        let apps_dir = data_dir.join("apps");
        let runtimes_dir = data_dir.join("runtimes");
        let registry_db = data_dir.join("registry.db");
        Self {
            data_dir,
            apps_dir,
            runtimes_dir,
            registry_db,
            config_dir,
            state_dir,
            cache_dir,
        }
    }

    /// Returns the managed environment root for a specific runtime adapter.
    pub fn runtime_root(&self, runtime_id: &RuntimeId) -> PathBuf {
        self.runtimes_dir.join(runtime_id.as_str())
    }

    /// Ensures all base directories exist on disk.
    pub fn ensure_dirs(&self) -> BridgeResult<()> {
        for dir in [
            &self.data_dir,
            &self.apps_dir,
            &self.runtimes_dir,
            &self.config_dir,
            &self.state_dir,
            &self.cache_dir,
        ] {
            fs::create_dir_all(dir)
                .map_err(|e| BridgeError::io(format!("creating directory {}", dir.display()), e))?;
        }
        Ok(())
    }

    pub fn to_info(&self) -> DirectoryInfo {
        DirectoryInfo {
            data_dir: self.data_dir.clone(),
            apps_dir: self.apps_dir.clone(),
            runtimes_dir: self.runtimes_dir.clone(),
            registry_db: self.registry_db.clone(),
            config_dir: self.config_dir.clone(),
            state_dir: self.state_dir.clone(),
            cache_dir: self.cache_dir.clone(),
        }
    }
}

fn xdg_dir(env_key: &str, fallback: PathBuf) -> PathBuf {
    match env::var_os(env_key) {
        Some(value) if !value.is_empty() => {
            let path = PathBuf::from(value);
            if path.is_absolute() { path } else { fallback }
        }
        _ => fallback,
    }
}

/// Validates that a path contains no NUL bytes and is not empty.
pub fn validate_non_empty_path(path: &Path) -> BridgeResult<()> {
    if path.as_os_str().is_empty() {
        return Err(BridgeError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path must not be empty".to_owned(),
        });
    }
    if path.as_os_str().to_string_lossy().contains('\0') {
        return Err(BridgeError::InvalidPath {
            path: path.to_path_buf(),
            reason: "path contains NUL byte".to_owned(),
        });
    }
    Ok(())
}

/// Validates that `candidate` is strictly located inside `managed_root` (not equal to it,
/// and not escaping via `..` or symlinks).
///
/// Returns the canonicalized path of `candidate` when both paths exist, or a normalized
/// lexical path check when `candidate` does not exist yet.
pub fn ensure_within_managed_root(candidate: &Path, managed_root: &Path) -> BridgeResult<PathBuf> {
    validate_non_empty_path(candidate)?;
    validate_non_empty_path(managed_root)?;

    if managed_root.exists() && candidate.exists() {
        let canon_root = fs::canonicalize(managed_root).map_err(|e| {
            BridgeError::io(
                format!("canonicalizing managed root {}", managed_root.display()),
                e,
            )
        })?;
        // Use symlink_metadata to refuse deleting a symlink pointing elsewhere.
        let meta = fs::symlink_metadata(candidate).map_err(|e| {
            BridgeError::io(format!("reading metadata for {}", candidate.display()), e)
        })?;
        if meta.file_type().is_symlink() {
            return Err(BridgeError::PathOutsideManagedRoot {
                path: candidate.to_path_buf(),
                managed_root: canon_root,
            });
        }
        let canon_candidate = fs::canonicalize(candidate).map_err(|e| {
            BridgeError::io(
                format!("canonicalizing candidate path {}", candidate.display()),
                e,
            )
        })?;
        if canon_candidate == canon_root || !canon_candidate.starts_with(&canon_root) {
            return Err(BridgeError::PathOutsideManagedRoot {
                path: canon_candidate,
                managed_root: canon_root,
            });
        }
        return Ok(canon_candidate);
    }

    let norm_root = normalize_lexical(managed_root);
    let norm_candidate = normalize_lexical(candidate);
    if norm_candidate == norm_root || !norm_candidate.starts_with(&norm_root) {
        return Err(BridgeError::PathOutsideManagedRoot {
            path: candidate.to_path_buf(),
            managed_root: managed_root.to_path_buf(),
        });
    }
    Ok(norm_candidate)
}

/// Lexically normalizes a path by resolving `.` and `..` components without touching disk.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn managed_root_allows_direct_child() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        let child = root.join("my-app");
        fs::create_dir_all(&child).unwrap();

        let checked = ensure_within_managed_root(&child, &root).unwrap();
        assert!(checked.starts_with(fs::canonicalize(&root).unwrap()));
    }

    #[test]
    fn managed_root_rejects_root_itself_and_parent_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        fs::create_dir_all(&root).unwrap();

        assert!(ensure_within_managed_root(&root, &root).is_err());
        let escaped = root.join("../outside");
        assert!(ensure_within_managed_root(&escaped, &root).is_err());
    }

    #[test]
    fn managed_root_rejects_symlink_target() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("apps");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let link = root.join("evil-link");
        symlink(&outside, &link).unwrap();

        assert!(ensure_within_managed_root(&link, &root).is_err());
    }
}
