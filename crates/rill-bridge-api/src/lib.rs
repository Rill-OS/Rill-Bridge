//! Shared models, runtime trait contracts, path validation utilities, and
//! error types for Rill Bridge.

pub mod capabilities;
pub mod error;
pub mod manifest;
pub mod models;
pub mod paths;
pub mod permission_broker;
pub mod runtime;

pub use capabilities::{
    CoreCapability, CoreLaunchRequest, FileSharingCapability, InspectorCapability,
    InstallerCapability, JobHandle, JobState, PluginHealth, SessionRecord, SessionState,
    ShareRecord, SnapshotCapability, SnapshotRecord, WindowIntegrationCapability,
};
pub use error::{BridgeError, BridgeResult};
pub use manifest::{
    PluginCapability, PluginIntegrity, PluginManifest, PluginPermission, ProtocolRange,
};
pub use models::{
    AppId, AppState, ApplicationRecord, Architecture, CheckStatus, DiagnosticCheck, DirectoryInfo,
    DoctorReport, ExecutableKind, ImportRequest, InspectionReport, LaunchOptions, LaunchResult,
    RemovalResult, RemoveOptions, RuntimeAvailability, RuntimeCapabilities, RuntimeDiagnostics,
    RuntimeId, derive_app_id_from_filename,
};
pub use paths::{BridgePaths, ensure_within_managed_root, validate_non_empty_path};
pub use permission_broker::{
    MAX_REQUEST_REASON_BYTES, MAX_RESOURCE_SCOPE_BYTES, PermissionGrantKind, PermissionGrantRecord,
    PermissionRequestRecord, PermissionRequestStatus, permission_requires_restart,
    validate_request_reason, validate_resource_scope,
};
pub use runtime::RuntimeAdapter;
