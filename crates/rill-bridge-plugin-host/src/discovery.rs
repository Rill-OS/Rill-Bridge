//! Manifest-first runtime plugin discovery from user and system directories.
//!
//! Discovery **only** reads and validates `plugin.toml` manifests; it never executes
//! plugin binaries and never implies trust or approval.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rill_bridge_api::{PluginManifest, RuntimeId};
use tracing::warn;

/// Metadata for a discovered plugin manifest on disk.
#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    pub manifest: PluginManifest,
    pub manifest_path: PathBuf,
    pub plugin_dir: PathBuf,
}

/// Returns the default plugin search directories in precedence order (user overrides system):
/// 1. `<XDG_DATA_HOME>/rill-bridge/plugins` (or `~/.local/share/rill-bridge/plugins`)
/// 2. `/usr/local/share/rill-bridge/plugins`
/// 3. `/usr/share/rill-bridge/plugins`
pub fn default_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(xdg).join("rill-bridge/plugins"));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(home).join(".local/share/rill-bridge/plugins"));
    }
    dirs.push(PathBuf::from("/usr/local/share/rill-bridge/plugins"));
    dirs.push(PathBuf::from("/usr/share/rill-bridge/plugins"));
    dirs
}

/// Discovers and validates `*/plugin.toml` manifests across `search_dirs`.
///
/// Earlier directories win on duplicate plugin IDs (allowing user plugins to override
/// system-wide ones). Invalid manifests are logged and skipped without executing anything.
pub fn discover_plugins(search_dirs: &[PathBuf]) -> BTreeMap<RuntimeId, DiscoveredPlugin> {
    let mut found = BTreeMap::new();

    for dir in search_dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let plugin_dir = entry.path();
            if !plugin_dir.is_dir() {
                continue;
            }
            let manifest_path = plugin_dir.join("plugin.toml");
            if !manifest_path.is_file() {
                continue;
            }
            match PluginManifest::from_file(&manifest_path) {
                Ok(manifest) => {
                    let id = manifest.id.clone();
                    found.entry(id).or_insert(DiscoveredPlugin {
                        manifest,
                        manifest_path,
                        plugin_dir,
                    });
                }
                Err(err) => {
                    warn!(
                        manifest = %manifest_path.display(),
                        error = %err,
                        "skipping invalid plugin manifest during discovery"
                    );
                }
            }
        }
    }

    found
}

/// Discovers plugins using [`default_plugin_dirs`] plus an optional extra directory.
pub fn discover_plugins_with_extra(
    extra_dir: Option<&Path>,
) -> BTreeMap<RuntimeId, DiscoveredPlugin> {
    let mut dirs = Vec::new();
    if let Some(extra) = extra_dir {
        dirs.push(extra.to_path_buf());
    }
    dirs.extend(default_plugin_dirs());
    discover_plugins(&dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_manifests_with_user_precedence_and_skips_invalid() {
        let tmp = tempfile::tempdir().unwrap();
        let user_dir = tmp.path().join("user");
        let sys_dir = tmp.path().join("sys");

        let user_wine = user_dir.join("wine");
        let sys_wine = sys_dir.join("wine");
        let broken = user_dir.join("broken");
        fs::create_dir_all(&user_wine).unwrap();
        fs::create_dir_all(&sys_wine).unwrap();
        fs::create_dir_all(&broken).unwrap();

        fs::write(
            user_wine.join("plugin.toml"),
            r#"
id = "wine"
version = "2.0.0"
entrypoint = "bin/rill-plugin-wine"
capabilities = ["core"]
[protocol]
min = 1
max = 1
"#,
        )
        .unwrap();
        fs::write(
            sys_wine.join("plugin.toml"),
            r#"
id = "wine"
version = "1.0.0"
entrypoint = "bin/rill-plugin-wine"
capabilities = ["core"]
[protocol]
min = 1
max = 1
"#,
        )
        .unwrap();
        fs::write(broken.join("plugin.toml"), "not valid toml [[[").unwrap();

        let found = discover_plugins(&[user_dir, sys_dir]);
        assert_eq!(found.len(), 1);
        let wine = found.get(&RuntimeId::wine()).unwrap();
        assert_eq!(wine.manifest.version, "2.0.0");
    }
}
