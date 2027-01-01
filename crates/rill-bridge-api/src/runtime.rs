use std::path::{Path, PathBuf};

use crate::error::BridgeResult;
use crate::models::{
    ApplicationRecord, InspectionReport, LaunchOptions, LaunchResult, RemoveOptions,
    RuntimeAvailability, RuntimeCapabilities, RuntimeDiagnostics, RuntimeId,
};

/// Extensible contract implemented by every application runtime backend.
///
/// Future adapters (native Linux, Flatpak, Android, Darling, Windows VM) implement
/// this trait without requiring changes to core models or orchestration logic.
pub trait RuntimeAdapter: Send + Sync {
    /// Unique identifier for this runtime backend (e.g. `wine`).
    fn id(&self) -> &RuntimeId;

    /// Human-readable display name.
    fn display_name(&self) -> &str;

    /// Checks whether the runtime is currently available on the host system.
    fn availability(&self) -> RuntimeAvailability;

    /// Reports the static capabilities and caveats of this runtime backend.
    fn capabilities(&self) -> RuntimeCapabilities;

    /// Fast probe returning whether this runtime recognizes the file format at `path`.
    fn can_inspect(&self, path: &Path) -> bool;

    /// Inspects an executable or package artifact using actual file headers/metadata.
    fn inspect(&self, path: &Path) -> BridgeResult<InspectionReport>;

    /// Validates an application record before registration is persisted.
    fn prepare_registration(&self, app: &ApplicationRecord) -> BridgeResult<()>;

    /// Creates or prepares the runtime environment for the application (e.g. a Wine prefix).
    /// Returns the managed environment path.
    fn prepare_environment(&self, app: &ApplicationRecord) -> BridgeResult<PathBuf>;

    /// Launches a registered application inside its runtime environment.
    fn launch(
        &self,
        app: &ApplicationRecord,
        options: &LaunchOptions,
    ) -> BridgeResult<LaunchResult>;

    /// Cleans up runtime-owned managed data for an application.
    ///
    /// Implementations must verify that any deleted path resides strictly within
    /// the runtime's Rill-managed directory. Returns the paths that were removed.
    fn remove(
        &self,
        app: &ApplicationRecord,
        options: &RemoveOptions,
    ) -> BridgeResult<Vec<PathBuf>>;

    /// Runs health and configuration diagnostics for this runtime backend.
    fn diagnostics(&self) -> RuntimeDiagnostics;
}
