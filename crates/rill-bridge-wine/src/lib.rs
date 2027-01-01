//! Windows runtime adapter backed by a configurable Wine runner.
//!
//! Note: Wine prefixes provide per-application **configuration separation**,
//! not security isolation or sandboxing.

pub mod config;
pub mod detect;
pub mod pe;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use tracing::{debug, info, warn};

use rill_bridge_api::{
    ApplicationRecord, Architecture, BridgeError, BridgeResult, DiagnosticCheck, ExecutableKind,
    InspectionReport, LaunchOptions, LaunchResult, RemoveOptions, RuntimeAdapter,
    RuntimeAvailability, RuntimeCapabilities, RuntimeDiagnostics, RuntimeId,
    derive_app_id_from_filename, ensure_within_managed_root,
};

pub use config::{WINE_RUNNER_ENV, WineConfig};
pub use detect::{DetectedWine, detect_wine, resolve_executable};
pub use pe::{PeInfo, has_mz_magic, parse_pe_file};

/// Wine-based runtime adapter for Windows PE executables.
pub struct WineRuntime {
    id: RuntimeId,
    config: WineConfig,
}

impl WineRuntime {
    pub fn new(config: WineConfig) -> Self {
        Self {
            id: RuntimeId::wine(),
            config,
        }
    }

    pub fn config(&self) -> &WineConfig {
        &self.config
    }

    fn require_wine(&self) -> BridgeResult<DetectedWine> {
        detect_wine(&self.config.runner_path).map_err(|reason| BridgeError::RuntimeUnavailable {
            id: self.id.clone(),
            reason,
        })
    }

    fn determine_winearch(arch: Architecture) -> &'static str {
        match arch {
            Architecture::X86 => "win32",
            _ => "win64",
        }
    }
}

impl RuntimeAdapter for WineRuntime {
    fn id(&self) -> &RuntimeId {
        &self.id
    }

    fn display_name(&self) -> &str {
        "Wine (Windows Compatibility)"
    }

    fn availability(&self) -> RuntimeAvailability {
        match detect_wine(&self.config.runner_path) {
            Ok(detected) => RuntimeAvailability {
                runtime_id: self.id.clone(),
                display_name: self.display_name().to_owned(),
                available: true,
                version: Some(detected.version),
                runner_path: Some(detected.runner_path),
                reason: None,
            },
            Err(reason) => RuntimeAvailability {
                runtime_id: self.id.clone(),
                display_name: self.display_name().to_owned(),
                available: false,
                version: None,
                runner_path: Some(self.config.runner_path.clone()),
                reason: Some(reason),
            },
        }
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: self.id.clone(),
            supported_architectures: vec![Architecture::X86, Architecture::X86_64],
            supported_kinds: vec![ExecutableKind::WindowsPe32, ExecutableKind::WindowsPe32Plus],
            supports_per_app_env: true,
            supports_portable_import: true,
            supports_diagnostics: true,
            notes: vec![
                "Uses per-application Wine prefixes for configuration separation, not security isolation or sandboxing."
                    .to_owned(),
                "Runner executable is configurable via RILL_BRIDGE_WINE_RUNNER or WineConfig."
                    .to_owned(),
            ],
        }
    }

    fn can_inspect(&self, path: &Path) -> bool {
        has_mz_magic(path)
    }

    fn inspect(&self, path: &Path) -> BridgeResult<InspectionReport> {
        let info = parse_pe_file(path)?;
        let mut details = BTreeMap::new();
        details.insert("machine".to_owned(), format!("0x{:04x}", info.machine));
        details.insert("sections".to_owned(), info.number_of_sections.to_string());
        details.insert(
            "characteristics".to_owned(),
            format!("0x{:04x}", info.characteristics),
        );
        if let Some(entry) = info.entry_point_rva {
            details.insert("entry_point_rva".to_owned(), format!("0x{entry:08x}"));
        }
        if let Some(linker) = &info.linker_version {
            details.insert("linker_version".to_owned(), linker.clone());
        }

        let mut warnings = Vec::new();
        if info.is_dll {
            warnings.push(
                "This PE file is marked as a DLL library rather than a standalone executable."
                    .to_owned(),
            );
        }
        if !info.is_executable {
            warnings.push(
                "This PE file does not have the IMAGE_FILE_EXECUTABLE_IMAGE characteristic flag."
                    .to_owned(),
            );
        }
        if matches!(info.architecture, Architecture::Arm | Architecture::Arm64) {
            warnings.push(format!(
                "Architecture '{}' may not be supported by standard x86/x86_64 Wine builds.",
                info.architecture
            ));
        }

        let suggested_name = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned);
        let suggested_id = Some(derive_app_id_from_filename(path));

        Ok(InspectionReport {
            path: path.to_path_buf(),
            kind: info.kind,
            architecture: info.architecture,
            suggested_runtime: Some(self.id.clone()),
            suggested_id,
            suggested_name,
            file_size: info.file_size,
            subsystem: info.subsystem.map(str::to_owned),
            is_dll: info.is_dll,
            is_64bit: info.is_64bit,
            details,
            warnings,
        })
    }

    fn prepare_registration(&self, app: &ApplicationRecord) -> BridgeResult<()> {
        let info = parse_pe_file(&app.executable_path)?;
        if info.is_dll {
            return Err(BridgeError::UnsupportedExecutable {
                path: app.executable_path.clone(),
                reason: "DLL libraries cannot be registered as standalone applications".to_owned(),
            });
        }
        if !info.is_executable {
            return Err(BridgeError::UnsupportedExecutable {
                path: app.executable_path.clone(),
                reason: "PE file is missing executable image flag".to_owned(),
            });
        }
        Ok(())
    }

    fn prepare_environment(&self, app: &ApplicationRecord) -> BridgeResult<PathBuf> {
        let _detected = self.require_wine()?;

        fs::create_dir_all(&self.config.prefixes_root).map_err(|e| {
            BridgeError::io(
                format!(
                    "creating Wine prefixes root {}",
                    self.config.prefixes_root.display()
                ),
                e,
            )
        })?;

        let prefix_dir = self.config.prefix_dir(app.id.as_str());
        let checked_prefix = ensure_within_managed_root(&prefix_dir, &self.config.prefixes_root)?;
        fs::create_dir_all(&checked_prefix).map_err(|e| {
            BridgeError::io(
                format!("creating Wine prefix {}", checked_prefix.display()),
                e,
            )
        })?;

        let wineboot_candidate = self
            .config
            .companion_candidate(self.config.wineboot_path.as_deref(), "wineboot");
        let wineboot = resolve_executable(&wineboot_candidate).ok_or_else(|| {
            BridgeError::EnvironmentError {
                runtime: self.id.clone(),
                message: format!(
                    "Could not locate '{}' to initialize prefix. Ensure Wine is completely installed.",
                    wineboot_candidate.display()
                ),
            }
        })?;

        let winearch = Self::determine_winearch(app.architecture);
        info!(
            app_id = %app.id,
            prefix = %checked_prefix.display(),
            winearch,
            "initializing per-application Wine prefix"
        );

        let output = Command::new(&wineboot)
            .arg("--init")
            .env("WINEPREFIX", &checked_prefix)
            .env("WINEARCH", winearch)
            .env("WINEDEBUG", &self.config.wine_debug)
            .output()
            .map_err(|e| BridgeError::EnvironmentError {
                runtime: self.id.clone(),
                message: format!("failed to execute '{} --init': {e}", wineboot.display()),
            })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(BridgeError::EnvironmentError {
                runtime: self.id.clone(),
                message: format!(
                    "wineboot --init failed with status {}: {stderr}",
                    output.status
                ),
            });
        }

        Ok(checked_prefix)
    }

    fn launch(
        &self,
        app: &ApplicationRecord,
        options: &LaunchOptions,
    ) -> BridgeResult<LaunchResult> {
        let detected = self.require_wine()?;

        if !app.executable_path.is_file() {
            return Err(BridgeError::InvalidPath {
                path: app.executable_path.clone(),
                reason: "registered executable does not exist on disk".to_owned(),
            });
        }

        let prefix_dir = match &app.runtime_env_path {
            Some(path) => path.clone(),
            None => self.config.prefix_dir(app.id.as_str()),
        };
        if !prefix_dir.is_dir() {
            return Err(BridgeError::EnvironmentError {
                runtime: self.id.clone(),
                message: format!("Wine prefix '{}' does not exist", prefix_dir.display()),
            });
        }

        let mut cmd = Command::new(&detected.runner_path);
        cmd.arg(&app.executable_path)
            .args(&options.args)
            .env("WINEPREFIX", &prefix_dir)
            .env("WINEDEBUG", &self.config.wine_debug)
            .envs(&options.env);

        if let Some(cwd) = &options.working_dir {
            cmd.current_dir(cwd);
        } else if let Some(parent) = app.executable_path.parent() {
            cmd.current_dir(parent);
        }

        debug!(
            app_id = %app.id,
            runner = %detected.runner_path.display(),
            exe = %app.executable_path.display(),
            prefix = %prefix_dir.display(),
            "launching Windows application via Wine"
        );

        if options.capture_output {
            let output = cmd.output().map_err(|e| BridgeError::LaunchFailed {
                app_id: app.id.clone(),
                message: format!("failed to spawn Wine runner: {e}"),
                stderr: None,
            })?;
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if !output.status.success() {
                warn!(app_id = %app.id, status = %output.status, "Wine process exited with non-zero status");
                return Err(BridgeError::LaunchFailed {
                    app_id: app.id.clone(),
                    message: format!("process exited with status {}", output.status),
                    stderr: (!stderr.is_empty()).then_some(stderr),
                });
            }
            Ok(LaunchResult {
                app_id: app.id.clone(),
                runtime_id: self.id.clone(),
                exit_code: output.status.code(),
                stdout: Some(stdout),
                stderr: Some(stderr),
            })
        } else {
            let status = cmd
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status()
                .map_err(|e| BridgeError::LaunchFailed {
                    app_id: app.id.clone(),
                    message: format!("failed to spawn Wine runner: {e}"),
                    stderr: None,
                })?;

            if !status.success() {
                return Err(BridgeError::LaunchFailed {
                    app_id: app.id.clone(),
                    message: format!("process exited with status {status}"),
                    stderr: None,
                });
            }

            Ok(LaunchResult {
                app_id: app.id.clone(),
                runtime_id: self.id.clone(),
                exit_code: status.code(),
                stdout: None,
                stderr: None,
            })
        }
    }

    fn remove(
        &self,
        app: &ApplicationRecord,
        options: &RemoveOptions,
    ) -> BridgeResult<Vec<PathBuf>> {
        if !options.purge_data {
            return Ok(Vec::new());
        }

        let Some(env_path) = &app.runtime_env_path else {
            return Ok(Vec::new());
        };
        if !env_path.exists() {
            return Ok(Vec::new());
        }

        let checked = ensure_within_managed_root(env_path, &self.config.prefixes_root)?;
        info!(app_id = %app.id, prefix = %checked.display(), "removing managed Wine prefix");
        fs::remove_dir_all(&checked).map_err(|e| {
            BridgeError::io(format!("removing Wine prefix {}", checked.display()), e)
        })?;
        Ok(vec![checked])
    }

    fn diagnostics(&self) -> RuntimeDiagnostics {
        let mut checks = Vec::new();
        let mut healthy = true;

        match detect_wine(&self.config.runner_path) {
            Ok(detected) => {
                checks.push(DiagnosticCheck::pass(
                    "wine_runner",
                    format!(
                        "Found '{}' ({})",
                        detected.runner_path.display(),
                        detected.version
                    ),
                ));
            }
            Err(reason) => {
                healthy = false;
                checks.push(DiagnosticCheck::fail(
                    "wine_runner",
                    reason,
                    Some("Install Wine or configure RILL_BRIDGE_WINE_RUNNER.".to_owned()),
                ));
            }
        }

        let wineboot_candidate = self
            .config
            .companion_candidate(self.config.wineboot_path.as_deref(), "wineboot");
        if let Some(path) = resolve_executable(&wineboot_candidate) {
            checks.push(DiagnosticCheck::pass(
                "wineboot",
                format!("Found '{}'", path.display()),
            ));
        } else {
            healthy = false;
            checks.push(DiagnosticCheck::fail(
                "wineboot",
                format!(
                    "'{}' not found in PATH or beside runner",
                    wineboot_candidate.display()
                ),
                Some("Install the full Wine package so prefixes can be initialized.".to_owned()),
            ));
        }

        if self.config.prefixes_root.exists() {
            let writable = fs::metadata(&self.config.prefixes_root)
                .map(|m| m.is_dir() && !m.permissions().readonly())
                .unwrap_or(false);
            if writable {
                checks.push(DiagnosticCheck::pass(
                    "prefixes_root",
                    format!(
                        "Prefixes directory '{}' exists and is writable",
                        self.config.prefixes_root.display()
                    ),
                ));
            } else {
                healthy = false;
                checks.push(DiagnosticCheck::fail(
                    "prefixes_root",
                    format!(
                        "Prefixes directory '{}' is not writable",
                        self.config.prefixes_root.display()
                    ),
                    None,
                ));
            }
        } else {
            checks.push(DiagnosticCheck::pass(
                "prefixes_root",
                format!(
                    "Prefixes directory '{}' will be created on first import",
                    self.config.prefixes_root.display()
                ),
            ));
        }

        checks.push(DiagnosticCheck::warn(
            "isolation_note",
            "Wine prefixes provide per-application configuration separation, not security isolation or sandboxing."
                .to_owned(),
            None,
        ));

        RuntimeDiagnostics {
            runtime_id: self.id.clone(),
            healthy,
            checks,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::build_minimal_pe_bytes;

    #[test]
    fn inspects_minimal_pe_file_fixture() {
        let tmp = tempfile::tempdir().unwrap();
        let exe_path = tmp.path().join("hello-world.exe");
        let pe = build_minimal_pe_bytes(0x8664, true, 3, false);
        fs::write(&exe_path, pe).unwrap();

        let runtime = WineRuntime::new(WineConfig::new(tmp.path().join("prefixes")));
        assert!(runtime.can_inspect(&exe_path));

        let report = runtime.inspect(&exe_path).unwrap();
        assert_eq!(report.kind, ExecutableKind::WindowsPe32Plus);
        assert_eq!(report.architecture, Architecture::X86_64);
        assert_eq!(report.suggested_runtime, Some(RuntimeId::wine()));
        assert_eq!(report.suggested_id.as_deref(), Some("hello-world"));
        assert_eq!(report.subsystem.as_deref(), Some("windows_cui"));
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn remove_refuses_path_outside_prefixes_root() {
        let tmp = tempfile::tempdir().unwrap();
        let prefixes_root = tmp.path().join("prefixes");
        let outside = tmp.path().join("outside-dir");
        fs::create_dir_all(&prefixes_root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let runtime = WineRuntime::new(WineConfig::new(&prefixes_root));
        let now = chrono::Utc::now();
        let app = ApplicationRecord {
            id: "test-app".parse().unwrap(),
            name: "Test".to_owned(),
            version: None,
            executable_path: outside.join("app.exe"),
            original_path: None,
            managed_dir: outside.clone(),
            runtime_env_path: Some(outside.clone()),
            architecture: Architecture::X86_64,
            runtime_id: RuntimeId::wine(),
            runtime_version: None,
            state: rill_bridge_api::AppState::Ready,
            created_at: now,
            updated_at: now,
            last_launched_at: None,
            metadata: BTreeMap::new(),
        };

        let err = runtime
            .remove(&app, &RemoveOptions { purge_data: true })
            .unwrap_err();
        assert!(matches!(err, BridgeError::PathOutsideManagedRoot { .. }));
        assert!(outside.exists());
    }

    #[test]
    #[ignore = "requires Wine installed on host"]
    fn wine_availability_when_installed() {
        let tmp = tempfile::tempdir().unwrap();
        let runtime = WineRuntime::new(WineConfig::new(tmp.path().join("prefixes")));
        let avail = runtime.availability();
        assert!(
            avail.available,
            "expected Wine to be available: {:?}",
            avail.reason
        );
    }
}
