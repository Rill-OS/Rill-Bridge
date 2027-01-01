//! Shared permission broker models and validation helpers for future
//! integration with `Rill-Security` and trusted `Rill-Shell` dialogs.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::manifest::PluginPermission;
use crate::models::AppId;

/// Maximum length in bytes accepted for a `resource_scope` string.
pub const MAX_RESOURCE_SCOPE_BYTES: usize = 512;

/// Maximum length in bytes accepted for a permission request `reason` string.
pub const MAX_REQUEST_REASON_BYTES: usize = 512;

/// Validates an optional resource scope string (e.g. a directory path or host)
/// against null bytes, control characters, length limits, and `..` traversal.
pub fn validate_resource_scope(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("resource_scope cannot be empty or whitespace".to_owned());
    }
    if trimmed.len() > MAX_RESOURCE_SCOPE_BYTES {
        return Err(format!(
            "resource_scope exceeds maximum length of {MAX_RESOURCE_SCOPE_BYTES} bytes"
        ));
    }
    if trimmed.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
        return Err("resource_scope contains null or control characters".to_owned());
    }
    // Reject parent-directory traversal segments regardless of slash style.
    for seg in trimmed.split(['/', '\\']) {
        if seg == ".." {
            return Err("resource_scope must not contain '..' path traversal segments".to_owned());
        }
    }
    Ok(trimmed.to_owned())
}

/// Validates a free-text permission request reason string against control
/// characters and excessive length.
pub fn validate_request_reason(raw: &str) -> Result<String, String> {
    if raw.len() > MAX_REQUEST_REASON_BYTES {
        return Err(format!(
            "reason exceeds maximum length of {MAX_REQUEST_REASON_BYTES} bytes"
        ));
    }
    if raw.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\n')) {
        return Err("reason contains null or disallowed control characters".to_owned());
    }
    Ok(raw.trim().to_owned())
}

/// Returns `true` if granting or revoking `perm` requires restarting an already-running
/// application scope (because enforcement happens via `bwrap` namespace/mount setup
/// at launch time, and already-open file descriptors or device handles cannot be
/// transparently revoked inside the running process).
pub fn permission_requires_restart(perm: PluginPermission) -> bool {
    match perm {
        PluginPermission::Network
        | PluginPermission::Gpu
        | PluginPermission::Audio
        | PluginPermission::HomeRead
        | PluginPermission::HomeWrite
        | PluginPermission::DisplayX11
        | PluginPermission::DisplayWayland
        | PluginPermission::Usb => true,
        // `systemd_scope` only controls launch-time scope wrapping.
        PluginPermission::SystemdScope => true,
    }
}

/// Kind of persisted decision attached to a permission grant record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionGrantKind {
    Persistent,
    Temporary,
    Denied,
}

impl PermissionGrantKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Persistent => "persistent",
            Self::Temporary => "temporary",
            Self::Denied => "denied",
        }
    }
}

impl fmt::Display for PermissionGrantKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PermissionGrantKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "persistent" => Ok(Self::Persistent),
            "temporary" => Ok(Self::Temporary),
            "denied" => Ok(Self::Denied),
            other => Err(format!(
                "unknown permission grant kind '{other}' (expected: persistent, temporary, denied)"
            )),
        }
    }
}

/// Lifecycle status of an application's permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionRequestStatus {
    Pending,
    ApprovedPersistent,
    ApprovedTemporary,
    Denied,
}

impl PermissionRequestStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::ApprovedPersistent => "approved_persistent",
            Self::ApprovedTemporary => "approved_temporary",
            Self::Denied => "denied",
        }
    }
}

impl fmt::Display for PermissionRequestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PermissionRequestStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pending" => Ok(Self::Pending),
            "approved_persistent" => Ok(Self::ApprovedPersistent),
            "approved_temporary" => Ok(Self::ApprovedTemporary),
            "denied" => Ok(Self::Denied),
            other => Err(format!("unknown permission request status '{other}'")),
        }
    }
}

/// Record representing an unprivileged permission request awaiting broker resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRequestRecord {
    pub request_id: String,
    pub app_id: AppId,
    pub permission: PluginPermission,
    pub resource_scope: Option<String>,
    pub reason: String,
    pub status: PermissionRequestStatus,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
    pub resolved_by: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Record representing an explicit broker decision (persistent grant, temporary grant,
/// or explicit denial) with optional revocation audit timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionGrantRecord {
    pub grant_id: String,
    pub app_id: AppId,
    pub permission: PluginPermission,
    pub grant_kind: PermissionGrantKind,
    pub resource_scope: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub granted_by: String,
}

impl PermissionGrantRecord {
    /// Returns `true` if this grant record is currently active (not revoked and not expired).
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        if self.revoked_at.is_some() {
            return false;
        }
        match self.expires_at {
            Some(exp) => exp > now,
            None => true,
        }
    }
}
