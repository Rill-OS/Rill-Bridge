use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use tracing::debug;

/// Result of probing a Wine runner executable on the host system.
#[derive(Debug, Clone)]
pub struct DetectedWine {
    pub runner_path: PathBuf,
    pub version: String,
}

/// Resolves an executable path without invoking a shell.
///
/// If `program` contains a path separator, checks it directly. Otherwise searches `PATH`.
pub fn resolve_executable(program: &Path) -> Option<PathBuf> {
    if program.components().count() > 1 {
        return is_executable_file(program).then(|| program.to_path_buf());
    }

    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    meta.permissions().mode() & 0o111 != 0
}

/// Detects the configured Wine runner and reads its version string via `--version`.
pub fn detect_wine(runner: &Path) -> Result<DetectedWine, String> {
    let resolved = resolve_executable(runner).ok_or_else(|| {
        format!(
            "Wine executable '{}' was not found. Install Wine on your system (e.g. `sudo pacman -S wine` on Arch Linux) or set RILL_BRIDGE_WINE_RUNNER to a valid runner path.",
            runner.display()
        )
    })?;

    debug!(runner = %resolved.display(), "probing Wine version");
    let output = Command::new(&resolved)
        .arg("--version")
        .output()
        .map_err(|e| {
            format!(
                "Failed to execute '{} --version': {e}. Verify executable permissions and shared libraries.",
                resolved.display()
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!(
            "'{} --version' exited with status {}: {stderr}",
            resolved.display(),
            output.status
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let version = parse_wine_version(&stdout).unwrap_or_else(|| stdout.trim().to_owned());

    Ok(DetectedWine {
        runner_path: resolved,
        version,
    })
}

/// Extracts a clean Wine version line from `wine --version` output.
pub fn parse_wine_version(raw: &str) -> Option<String> {
    let first_line = raw.lines().map(str::trim).find(|l| !l.is_empty())?;
    Some(first_line.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wine_version_lines() {
        assert_eq!(
            parse_wine_version("wine-9.0\n").as_deref(),
            Some("wine-9.0")
        );
        assert_eq!(
            parse_wine_version("\n  wine-10.2 (Staging)\n").as_deref(),
            Some("wine-10.2 (Staging)")
        );
        assert_eq!(parse_wine_version("   \n  "), None);
    }

    #[test]
    fn missing_runner_returns_actionable_error() {
        let err = detect_wine(Path::new("rill-nonexistent-wine-binary-12345")).unwrap_err();
        assert!(err.contains("Install Wine"));
        assert!(err.contains("RILL_BRIDGE_WINE_RUNNER"));
    }
}
