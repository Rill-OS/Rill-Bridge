use std::env;
use std::path::{Path, PathBuf};

/// Environment variable allowing users and developers to select a custom Wine runner
/// (for example, a future Rill Wine binary) without modifying orchestration code.
pub const WINE_RUNNER_ENV: &str = "RILL_BRIDGE_WINE_RUNNER";

/// Configuration for the Wine runtime adapter.
#[derive(Debug, Clone)]
pub struct WineConfig {
    /// Executable name or path for the Wine runner (e.g. `wine` or `/opt/rill-wine/bin/wine`).
    pub runner_path: PathBuf,
    /// Optional explicit path to `wineboot`. When `None`, resolved beside `runner_path` or in `PATH`.
    pub wineboot_path: Option<PathBuf>,
    /// Optional explicit path to `wineserver`. When `None`, resolved beside `runner_path` or in `PATH`.
    pub wineserver_path: Option<PathBuf>,
    /// Managed root directory where per-application Wine prefixes are stored.
    pub prefixes_root: PathBuf,
    /// Default value for `WINEDEBUG` when launching applications.
    pub wine_debug: String,
}

impl WineConfig {
    /// Builds a default configuration storing prefixes under `prefixes_root`.
    /// Honors the `RILL_BRIDGE_WINE_RUNNER` environment variable if set.
    pub fn new(prefixes_root: impl Into<PathBuf>) -> Self {
        let runner_path = env::var_os(WINE_RUNNER_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("wine"));

        Self {
            runner_path,
            wineboot_path: None,
            wineserver_path: None,
            prefixes_root: prefixes_root.into(),
            wine_debug: "-all".to_owned(),
        }
    }

    /// Overrides the runner executable path (e.g. for Rill Wine).
    pub fn with_runner_path(mut self, runner: impl Into<PathBuf>) -> Self {
        self.runner_path = runner.into();
        self
    }

    /// Returns the prefix directory path for an application ID inside `prefixes_root`.
    pub fn prefix_dir(&self, app_id: &str) -> PathBuf {
        self.prefixes_root.join(app_id)
    }

    /// Resolves a companion Wine tool (such as `wineboot` or `wineserver`) next to the
    /// configured runner executable when possible.
    pub fn companion_candidate(&self, explicit: Option<&Path>, tool_name: &str) -> PathBuf {
        if let Some(path) = explicit {
            return path.to_path_buf();
        }
        if self.runner_path.components().count() > 1
            && let Some(parent) = self.runner_path.parent()
        {
            let sibling = parent.join(tool_name);
            if sibling.is_file() {
                return sibling;
            }
        }
        PathBuf::from(tool_name)
    }
}
