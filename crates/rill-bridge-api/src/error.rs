use std::path::PathBuf;

use thiserror::Error;

use crate::models::{AppId, RuntimeId};

/// Result alias for Rill Bridge operations.
pub type BridgeResult<T> = Result<T, BridgeError>;

/// Structured error contract shared across all Rill Bridge crates.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("invalid application ID '{value}': {reason}")]
    InvalidAppId { value: String, reason: String },

    #[error("invalid runtime ID '{value}': {reason}")]
    InvalidRuntimeId { value: String, reason: String },

    #[error("invalid path '{}': {reason}", path.display())]
    InvalidPath { path: PathBuf, reason: String },

    #[error(
        "refusing operation on path '{}' because it is outside managed root '{}'",
        path.display(),
        managed_root.display()
    )]
    PathOutsideManagedRoot {
        path: PathBuf,
        managed_root: PathBuf,
    },

    #[error("application '{id}' is already registered")]
    AppAlreadyExists { id: AppId },

    #[error("application '{id}' was not found")]
    AppNotFound { id: AppId },

    #[error("runtime '{id}' is not registered")]
    RuntimeNotFound { id: RuntimeId },

    #[error("runtime '{id}' is unavailable: {reason}")]
    RuntimeUnavailable { id: RuntimeId, reason: String },

    #[error("unsupported executable '{}': {reason}", path.display())]
    UnsupportedExecutable { path: PathBuf, reason: String },

    #[error("invalid executable '{}': {reason}", path.display())]
    InvalidExecutable { path: PathBuf, reason: String },

    #[error("failed to prepare environment for runtime '{runtime}': {message}")]
    EnvironmentError { runtime: RuntimeId, message: String },

    #[error("failed to launch application '{app_id}': {message}")]
    LaunchFailed {
        app_id: AppId,
        message: String,
        stderr: Option<String>,
    },

    #[error("registry error: {message}")]
    RegistryError { message: String },

    #[error("I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("internal error: {message}")]
    Internal { message: String },
}

impl BridgeError {
    /// Returns a machine-readable error code suitable for structured CLI/IPC output.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidAppId { .. } => "invalid_app_id",
            Self::InvalidRuntimeId { .. } => "invalid_runtime_id",
            Self::InvalidPath { .. } => "invalid_path",
            Self::PathOutsideManagedRoot { .. } => "path_outside_managed_root",
            Self::AppAlreadyExists { .. } => "app_already_exists",
            Self::AppNotFound { .. } => "app_not_found",
            Self::RuntimeNotFound { .. } => "runtime_not_found",
            Self::RuntimeUnavailable { .. } => "runtime_unavailable",
            Self::UnsupportedExecutable { .. } => "unsupported_executable",
            Self::InvalidExecutable { .. } => "invalid_executable",
            Self::EnvironmentError { .. } => "environment_error",
            Self::LaunchFailed { .. } => "launch_failed",
            Self::RegistryError { .. } => "registry_error",
            Self::Io { .. } => "io_error",
            Self::Internal { .. } => "internal_error",
        }
    }

    /// Returns an actionable remediation hint when one is applicable.
    pub fn hint(&self) -> Option<&'static str> {
        match self {
            Self::InvalidAppId { .. } => Some(
                "Use 1-64 lowercase ASCII letters, digits, hyphens, underscores, or dots (e.g. 'my-app').",
            ),
            Self::AppAlreadyExists { .. } => {
                Some("Choose a different --id or remove the existing registration first.")
            }
            Self::AppNotFound { .. } => {
                Some("Run `rill-bridge list` to see registered applications.")
            }
            Self::RuntimeUnavailable { .. } => {
                Some("Run `rill-bridge doctor` for dependency status and installation guidance.")
            }
            Self::PathOutsideManagedRoot { .. } => Some(
                "Rill Bridge refuses to delete files outside its managed XDG directories for safety.",
            ),
            _ => None,
        }
    }

    /// Wraps an `std::io::Error` with operation context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}
