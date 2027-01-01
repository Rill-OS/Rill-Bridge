//! Split capability traits for Rill Bridge plugins.
//!
//! Instead of forcing every backend (Wine, native Linux, Flatpak, Android, Darling, Windows VM)
//! into one monolithic interface, only [`CoreCapability`] is required. Additional features are
//! opted into individually and declared in the plugin manifest.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::BridgeResult;
use crate::models::{AppId, InspectionReport, RuntimeId};

/// Lifecycle state of a running or historical application session tracked by the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    Detached,
}

/// Host-tracked session record representing a live application decoupled from plugin lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub session_id: String,
    pub app_id: AppId,
    pub runtime_id: RuntimeId,
    pub unit_name: String,
    pub pid: Option<u32>,
    /// Linux kernel process start time (`/proc/<pid>/stat` field 22) for PID reuse detection.
    #[serde(default)]
    pub process_start_time: Option<u64>,
    /// Kernel boot identity (`/proc/sys/kernel/random/boot_id`) when the session was started.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// systemd transient scope `InvocationID` when launched via `systemd-run --user --scope`.
    #[serde(default)]
    pub scope_invocation_id: Option<String>,
    pub state: SessionState,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub exit_code: Option<i32>,
}

/// Handle returned immediately when starting an asynchronous, long-running operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobHandle {
    pub job_id: String,
    pub state: JobState,
}

/// Lifecycle state of a background job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
    DeadlineExceeded,
}

/// Request parameters for starting an application session via [`CoreCapability::launch`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreLaunchRequest {
    pub session_id: String,
    pub app_id: AppId,
    pub executable_path: PathBuf,
    pub runtime_env_path: Option<PathBuf>,
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub working_dir: Option<PathBuf>,
    pub deadline: Option<DateTime<Utc>>,
}

/// Health report returned by a plugin's core service.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginHealth {
    pub healthy: bool,
    pub message: String,
    pub active_sessions: u32,
    pub active_jobs: u32,
}

/// Metadata describing a snapshot of an application's managed runtime environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub app_id: AppId,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub size_bytes: u64,
}

/// Metadata describing a host-to-guest file share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRecord {
    pub share_id: String,
    pub app_id: AppId,
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
}

/// Required core capability implemented by every runtime plugin.
pub trait CoreCapability: Send + Sync {
    fn health(&self) -> BridgeResult<PluginHealth>;
    fn launch(&self, request: &CoreLaunchRequest) -> BridgeResult<JobHandle>;
    fn stop(&self, session_id: &str, force: bool, grace_timeout_ms: u32) -> BridgeResult<bool>;
    fn list_sessions(&self) -> BridgeResult<Vec<SessionRecord>>;
    fn reattach(
        &self,
        session_id: &str,
        app_id: &AppId,
        unit_name: &str,
        pid: Option<u32>,
    ) -> BridgeResult<SessionRecord>;
}

/// Optional capability for inspecting executable or package formats using real headers.
pub trait InspectorCapability: Send + Sync {
    fn inspect(&self, path: &Path) -> BridgeResult<InspectionReport>;
}

/// Optional capability for installing/uninstalling applications into managed runtime storage.
pub trait InstallerCapability: Send + Sync {
    fn install(
        &self,
        app_id: &AppId,
        source_path: &Path,
        managed_dir: &Path,
        runtime_env_path: &Path,
    ) -> BridgeResult<JobHandle>;
    fn uninstall(
        &self,
        app_id: &AppId,
        managed_dir: &Path,
        runtime_env_path: &Path,
        purge_data: bool,
    ) -> BridgeResult<JobHandle>;
}

/// Optional capability for snapshotting and restoring per-application environments (e.g. VMs).
pub trait SnapshotCapability: Send + Sync {
    fn create_snapshot(&self, app_id: &AppId, label: &str) -> BridgeResult<JobHandle>;
    fn restore_snapshot(&self, app_id: &AppId, snapshot_id: &str) -> BridgeResult<JobHandle>;
    fn delete_snapshot(&self, app_id: &AppId, snapshot_id: &str) -> BridgeResult<bool>;
    fn list_snapshots(&self, app_id: &AppId) -> BridgeResult<Vec<SnapshotRecord>>;
}

/// Optional capability for desktop entries and window focus integration.
pub trait WindowIntegrationCapability: Send + Sync {
    fn register_desktop_entry(
        &self,
        app_id: &AppId,
        display_name: &str,
        icon_path: Option<&Path>,
    ) -> BridgeResult<PathBuf>;
    fn unregister_desktop_entry(&self, app_id: &AppId) -> BridgeResult<bool>;
    fn focus_window(&self, session_id: &str) -> BridgeResult<bool>;
}

/// Optional capability for sharing host folders with a runtime guest environment.
pub trait FileSharingCapability: Send + Sync {
    fn mount_share(
        &self,
        app_id: &AppId,
        host_path: &Path,
        guest_path: &str,
        read_only: bool,
    ) -> BridgeResult<ShareRecord>;
    fn unmount_share(&self, app_id: &AppId, share_id: &str) -> BridgeResult<bool>;
    fn list_shares(&self, app_id: &AppId) -> BridgeResult<Vec<ShareRecord>>;
}
