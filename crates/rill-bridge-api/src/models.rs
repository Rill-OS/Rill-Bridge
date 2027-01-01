use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::BridgeError;

const MAX_APP_ID_LEN: usize = 64;
const MAX_RUNTIME_ID_LEN: usize = 32;

/// Validated application identifier.
///
/// Rules:
/// - 1 to 64 ASCII characters
/// - Lowercase alphanumeric (`a-z`, `0-9`), hyphen (`-`), underscore (`_`), or dot (`.`)
/// - Must start and end with an ASCII alphanumeric character
/// - Must not contain consecutive dots (`..`)
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppId(String);

impl AppId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse(raw: impl AsRef<str>) -> Result<Self, BridgeError> {
        let value = raw.as_ref().trim();
        if value.is_empty() {
            return Err(BridgeError::InvalidAppId {
                value: raw.as_ref().to_owned(),
                reason: "must not be empty".to_owned(),
            });
        }
        if value.len() > MAX_APP_ID_LEN {
            return Err(BridgeError::InvalidAppId {
                value: value.to_owned(),
                reason: format!("exceeds maximum length of {MAX_APP_ID_LEN} characters"),
            });
        }
        if value.contains("..") {
            return Err(BridgeError::InvalidAppId {
                value: value.to_owned(),
                reason: "must not contain '..'".to_owned(),
            });
        }
        let bytes = value.as_bytes();
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return Err(BridgeError::InvalidAppId {
                value: value.to_owned(),
                reason: "must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        let last = bytes[bytes.len() - 1];
        if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
            return Err(BridgeError::InvalidAppId {
                value: value.to_owned(),
                reason: "must end with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        }) {
            return Err(BridgeError::InvalidAppId {
                value: value.to_owned(),
                reason: "may only contain lowercase ASCII letters, digits, '-', '_', and '.'"
                    .to_owned(),
            });
        }
        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for AppId {
    type Err = BridgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for AppId {
    type Error = BridgeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for AppId {
    type Error = BridgeError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<AppId> for String {
    fn from(id: AppId) -> Self {
        id.0
    }
}

/// Extensible runtime identifier (e.g. `wine`, `linux`, `flatpak`, `android`, `darling`, `windows-vm`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuntimeId(String);

impl RuntimeId {
    pub const WINE: &'static str = "wine";
    pub const LINUX: &'static str = "linux";
    pub const FLATPAK: &'static str = "flatpak";
    pub const ANDROID: &'static str = "android";
    pub const DARLING: &'static str = "darling";
    pub const WINDOWS_VM: &'static str = "windows-vm";

    pub fn wine() -> Self {
        Self(Self::WINE.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse(raw: impl AsRef<str>) -> Result<Self, BridgeError> {
        let value = raw.as_ref().trim();
        if value.is_empty() || value.len() > MAX_RUNTIME_ID_LEN {
            return Err(BridgeError::InvalidRuntimeId {
                value: raw.as_ref().to_owned(),
                reason: format!("length must be between 1 and {MAX_RUNTIME_ID_LEN} characters"),
            });
        }
        let bytes = value.as_bytes();
        if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
            return Err(BridgeError::InvalidRuntimeId {
                value: value.to_owned(),
                reason: "must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(BridgeError::InvalidRuntimeId {
                value: value.to_owned(),
                reason: "may only contain lowercase ASCII letters, digits, and '-'".to_owned(),
            });
        }
        Ok(Self(value.to_owned()))
    }
}

impl fmt::Display for RuntimeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RuntimeId {
    type Err = BridgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for RuntimeId {
    type Error = BridgeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl TryFrom<&str> for RuntimeId {
    type Error = BridgeError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl From<RuntimeId> for String {
    fn from(id: RuntimeId) -> Self {
        id.0
    }
}

/// CPU architecture of an inspected or registered executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86,
    X86_64,
    Arm,
    Arm64,
    Universal,
    Unknown,
}

impl Architecture {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
            Self::Arm => "arm",
            Self::Arm64 => "arm64",
            Self::Universal => "universal",
            Self::Unknown => "unknown",
        }
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Architecture {
    type Err = BridgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "x86" => Ok(Self::X86),
            "x86_64" => Ok(Self::X86_64),
            "arm" => Ok(Self::Arm),
            "arm64" => Ok(Self::Arm64),
            "universal" => Ok(Self::Universal),
            "unknown" => Ok(Self::Unknown),
            other => Err(BridgeError::RegistryError {
                message: format!("unknown architecture '{other}'"),
            }),
        }
    }
}

/// Classification of an executable or package artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutableKind {
    WindowsPe32,
    WindowsPe32Plus,
    LinuxElf,
    AndroidApk,
    MacOsMachO,
    Unknown,
}

impl fmt::Display for ExecutableKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::WindowsPe32 => "windows_pe32",
            Self::WindowsPe32Plus => "windows_pe32_plus",
            Self::LinuxElf => "linux_elf",
            Self::AndroidApk => "android_apk",
            Self::MacOsMachO => "macos_mach_o",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

/// Installation/lifecycle state stored in the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppState {
    Registered,
    Preparing,
    Ready,
    Broken,
    Removing,
}

impl AppState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Preparing => "preparing",
            Self::Ready => "ready",
            Self::Broken => "broken",
            Self::Removing => "removing",
        }
    }
}

impl fmt::Display for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AppState {
    type Err = BridgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "registered" => Ok(Self::Registered),
            "preparing" => Ok(Self::Preparing),
            "ready" => Ok(Self::Ready),
            "broken" => Ok(Self::Broken),
            "removing" => Ok(Self::Removing),
            other => Err(BridgeError::RegistryError {
                message: format!("unknown application state '{other}'"),
            }),
        }
    }
}

/// Persistent record representing a registered application in Rill Bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationRecord {
    pub id: AppId,
    pub name: String,
    pub version: Option<String>,
    pub executable_path: PathBuf,
    pub original_path: Option<PathBuf>,
    pub managed_dir: PathBuf,
    pub runtime_env_path: Option<PathBuf>,
    pub architecture: Architecture,
    pub runtime_id: RuntimeId,
    pub runtime_version: Option<String>,
    pub state: AppState,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_launched_at: Option<DateTime<Utc>>,
    pub metadata: BTreeMap<String, String>,
}

/// Request to inspect and register a portable application (single executable or directory).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportRequest {
    pub source_path: PathBuf,
    /// Relative path to the entry executable when `source_path` is a directory.
    #[serde(default)]
    pub executable_rel: Option<PathBuf>,
    pub id: Option<AppId>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub runtime_id: Option<RuntimeId>,
    pub copy_to_managed: bool,
    pub prepare_env: bool,
}

impl ImportRequest {
    pub fn new(source_path: impl Into<PathBuf>, id: AppId) -> Self {
        Self {
            source_path: source_path.into(),
            executable_rel: None,
            id: Some(id),
            name: None,
            version: None,
            runtime_id: None,
            copy_to_managed: true,
            prepare_env: true,
        }
    }
}

/// Output of inspecting an executable file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InspectionReport {
    pub path: PathBuf,
    pub kind: ExecutableKind,
    pub architecture: Architecture,
    pub suggested_runtime: Option<RuntimeId>,
    pub suggested_id: Option<String>,
    pub suggested_name: Option<String>,
    pub file_size: u64,
    pub subsystem: Option<String>,
    pub is_dll: bool,
    pub is_64bit: bool,
    pub details: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

/// Availability status for a registered runtime adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeAvailability {
    pub runtime_id: RuntimeId,
    pub display_name: String,
    pub available: bool,
    pub version: Option<String>,
    pub runner_path: Option<PathBuf>,
    pub reason: Option<String>,
}

/// Capability matrix reported by a runtime adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeCapabilities {
    pub runtime_id: RuntimeId,
    pub supported_architectures: Vec<Architecture>,
    pub supported_kinds: Vec<ExecutableKind>,
    pub supports_per_app_env: bool,
    pub supports_portable_import: bool,
    pub supports_diagnostics: bool,
    pub notes: Vec<String>,
}

/// Severity/outcome of an individual diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        };
        f.write_str(s)
    }
}

/// Individual health check item produced by diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub status: CheckStatus,
    pub message: String,
    pub remediation: Option<String>,
}

impl DiagnosticCheck {
    pub fn pass(name: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Pass,
            message: message.into(),
            remediation: None,
        }
    }

    pub fn warn(
        name: impl Into<String>,
        message: impl Into<String>,
        remediation: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Warn,
            message: message.into(),
            remediation,
        }
    }

    pub fn fail(
        name: impl Into<String>,
        message: impl Into<String>,
        remediation: Option<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status: CheckStatus::Fail,
            message: message.into(),
            remediation,
        }
    }
}

/// Diagnostics report for a single runtime adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDiagnostics {
    pub runtime_id: RuntimeId,
    pub healthy: bool,
    pub checks: Vec<DiagnosticCheck>,
}

/// Parameters controlling application launch.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LaunchOptions {
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
    pub capture_output: bool,
}

/// Result of launching a registered application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchResult {
    pub app_id: AppId,
    pub runtime_id: RuntimeId,
    pub exit_code: Option<i32>,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

/// Options controlling application removal.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoveOptions {
    pub purge_data: bool,
}

/// Summary of an application removal operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemovalResult {
    pub app_id: AppId,
    pub removed_record: bool,
    pub removed_paths: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

/// Directory paths reported by `rill-bridge doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryInfo {
    pub data_dir: PathBuf,
    pub apps_dir: PathBuf,
    pub runtimes_dir: PathBuf,
    pub registry_db: PathBuf,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
}

/// Aggregated system health report returned by `rill-bridge doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub directories: DirectoryInfo,
    pub registry_check: DiagnosticCheck,
    pub runtimes: Vec<RuntimeDiagnostics>,
}

/// Derives a sanitized candidate `AppId` string from an executable file path.
pub fn derive_app_id_from_filename(path: &Path) -> String {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("app");

    let mut out = String::with_capacity(stem.len());
    let mut prev_dash = false;
    for ch in stem.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }

    let trimmed = out.trim_matches(['-', '_', '.']);
    let mut candidate = if trimmed.is_empty() {
        "app".to_owned()
    } else {
        trimmed.to_owned()
    };

    if candidate.len() > MAX_APP_ID_LEN {
        candidate.truncate(MAX_APP_ID_LEN);
        candidate = candidate.trim_end_matches(['-', '_', '.']).to_owned();
    }
    if candidate.is_empty() {
        "app".to_owned()
    } else {
        candidate
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_app_ids() {
        for raw in ["my-app", "app1", "a", "foo_bar.v2", "0ad"] {
            let id = AppId::parse(raw).expect("expected valid app id");
            assert_eq!(id.as_str(), raw);
        }
    }

    #[test]
    fn invalid_app_ids() {
        for raw in [
            "",
            "   ",
            "MyApp",
            "../evil",
            "a..b",
            "-leading",
            "trailing-",
            ".dot",
            "slash/name",
            "has space",
        ] {
            assert!(AppId::parse(raw).is_err(), "expected error for {raw:?}");
        }
        let too_long = "a".repeat(65);
        assert!(AppId::parse(too_long).is_err());
    }

    #[test]
    fn derive_id_sanitizes_filenames() {
        assert_eq!(
            derive_app_id_from_filename(Path::new("/tmp/My Cool App (v1.0).exe")),
            "my-cool-app-v1-0"
        );
        assert_eq!(derive_app_id_from_filename(Path::new("---.exe")), "app");
    }

    #[test]
    fn valid_and_invalid_runtime_ids() {
        assert!(RuntimeId::parse("wine").is_ok());
        assert!(RuntimeId::parse("windows-vm").is_ok());
        assert!(RuntimeId::parse("Wine").is_err());
        assert!(RuntimeId::parse("foo_bar").is_err());
        assert!(RuntimeId::parse("").is_err());
    }
}
