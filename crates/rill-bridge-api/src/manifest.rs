use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{BridgeError, BridgeResult};
use crate::models::RuntimeId;

/// Inclusive protocol version range supported by a plugin or host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolRange {
    pub min: u32,
    pub max: u32,
}

impl ProtocolRange {
    pub const fn new(min: u32, max: u32) -> Self {
        Self { min, max }
    }

    pub fn validate(&self) -> BridgeResult<()> {
        if self.min == 0 || self.max == 0 {
            return Err(BridgeError::Internal {
                message: "protocol version range must use versions >= 1".to_owned(),
            });
        }
        if self.min > self.max {
            return Err(BridgeError::Internal {
                message: format!(
                    "invalid protocol range: min ({}) > max ({})",
                    self.min, self.max
                ),
            });
        }
        Ok(())
    }

    /// Returns the highest mutually supported protocol version, if the ranges overlap.
    pub fn negotiate_with(&self, other: &Self) -> Option<u32> {
        if self.min == 0 || other.min == 0 || self.min > self.max || other.min > other.max {
            return None;
        }
        let low = self.min.max(other.min);
        let high = self.max.min(other.max);
        (low <= high).then_some(high)
    }
}

/// Capabilities declared by a plugin in `plugin.toml` and confirmed during handshake.
///
/// `Core` (launch, stop, health, session listing, reattach) is required for every plugin.
/// All other capabilities are optional so runtimes like Wine and a Windows VM do not share
/// one bloated interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    Core,
    Inspect,
    Install,
    Snapshots,
    WindowIntegration,
    FileSharing,
}

impl PluginCapability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Inspect => "inspect",
            Self::Install => "install",
            Self::Snapshots => "snapshots",
            Self::WindowIntegration => "window_integration",
            Self::FileSharing => "file_sharing",
        }
    }
}

impl fmt::Display for PluginCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit permissions requested by a plugin.
///
/// The host persists approved permissions and fails closed if an updated plugin requests
/// any permission not yet explicitly approved by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginPermission {
    Network,
    Gpu,
    Audio,
    HomeRead,
    HomeWrite,
    DisplayX11,
    DisplayWayland,
    Usb,
    SystemdScope,
}

impl PluginPermission {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Gpu => "gpu",
            Self::Audio => "audio",
            Self::HomeRead => "home_read",
            Self::HomeWrite => "home_write",
            Self::DisplayX11 => "display_x11",
            Self::DisplayWayland => "display_wayland",
            Self::Usb => "usb",
            Self::SystemdScope => "systemd_scope",
        }
    }
}

impl fmt::Display for PluginPermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for PluginPermission {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "network" => Ok(Self::Network),
            "gpu" => Ok(Self::Gpu),
            "audio" => Ok(Self::Audio),
            "home_read" => Ok(Self::HomeRead),
            "home_write" => Ok(Self::HomeWrite),
            "display_x11" => Ok(Self::DisplayX11),
            "display_wayland" => Ok(Self::DisplayWayland),
            "usb" => Ok(Self::Usb),
            "systemd_scope" => Ok(Self::SystemdScope),
            other => Err(format!(
                "unknown permission '{other}' (expected one of: network, gpu, audio, home_read, home_write, display_x11, display_wayland, usb, systemd_scope)"
            )),
        }
    }
}

/// Optional integrity and signature metadata carried in `plugin.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginIntegrity {
    /// Expected lowercase or uppercase hex SHA-256 digest of the plugin entrypoint binary.
    pub sha256: Option<String>,
    /// Optional detached Ed25519 signature (hex or base64 encoded).
    pub signature: Option<String>,
    /// Optional signing key identifier trusted by the host.
    pub key_id: Option<String>,
}

/// Declarative plugin manifest (`plugin.toml`), inspected by Rill Bridge without
/// executing the plugin binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: RuntimeId,
    pub version: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Relative path from the plugin directory to the executable entrypoint.
    pub entrypoint: PathBuf,
    pub protocol: ProtocolRange,
    pub capabilities: BTreeSet<PluginCapability>,
    #[serde(default)]
    pub permissions: BTreeSet<PluginPermission>,
    #[serde(default)]
    pub integrity: PluginIntegrity,
}

impl PluginManifest {
    /// Reads, parses, and validates a `plugin.toml` manifest from disk without running the plugin.
    pub fn from_file(path: &Path) -> BridgeResult<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            BridgeError::io(format!("reading plugin manifest {}", path.display()), e)
        })?;
        Self::parse_toml(&raw)
    }

    /// Parses and validates a manifest from a TOML string.
    pub fn parse_toml(raw: &str) -> BridgeResult<Self> {
        let manifest: Self = toml::from_str(raw).map_err(|e| BridgeError::Internal {
            message: format!("invalid plugin manifest TOML: {e}"),
        })?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates manifest invariants before the host ever considers launching the plugin.
    pub fn validate(&self) -> BridgeResult<()> {
        if self.version.trim().is_empty() {
            return Err(BridgeError::Internal {
                message: format!("plugin '{}' manifest version must not be empty", self.id),
            });
        }
        self.protocol.validate()?;

        if self.entrypoint.as_os_str().is_empty() {
            return Err(BridgeError::InvalidPath {
                path: self.entrypoint.clone(),
                reason: "plugin entrypoint must not be empty".to_owned(),
            });
        }
        if self.entrypoint.is_absolute() {
            return Err(BridgeError::InvalidPath {
                path: self.entrypoint.clone(),
                reason: "plugin entrypoint must be relative to the plugin directory".to_owned(),
            });
        }
        if self
            .entrypoint
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(BridgeError::InvalidPath {
                path: self.entrypoint.clone(),
                reason: "plugin entrypoint must not contain '..'".to_owned(),
            });
        }

        if !self.capabilities.contains(&PluginCapability::Core) {
            return Err(BridgeError::Internal {
                message: format!(
                    "plugin '{}' manifest must declare the required 'core' capability",
                    self.id
                ),
            });
        }

        if let Some(sha) = &self.integrity.sha256
            && (sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(BridgeError::Internal {
                message: format!(
                    "plugin '{}' integrity.sha256 must be a 64-character hex digest",
                    self.id
                ),
            });
        }

        Ok(())
    }

    /// Returns `true` if this plugin's protocol range overlaps with the host's range.
    pub fn is_compatible_with(&self, host_range: &ProtocolRange) -> bool {
        self.protocol.negotiate_with(host_range).is_some()
    }

    /// Returns `true` if the plugin declares the specified capability.
    pub fn has_capability(&self, cap: PluginCapability) -> bool {
        self.capabilities.contains(&cap)
    }

    /// Returns permissions requested by this manifest that are not yet in `approved`.
    pub fn unapproved_permissions(
        &self,
        approved: &BTreeSet<PluginPermission>,
    ) -> BTreeSet<PluginPermission> {
        self.permissions.difference(approved).copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_TOML: &str = r#"
id = "wine"
version = "0.1.0"
display_name = "Wine Runtime"
description = "Runs portable Windows PE executables via Wine"
entrypoint = "bin/rill-plugin-wine"
capabilities = ["core", "inspect", "install", "snapshots"]
permissions = ["network", "audio", "display_wayland", "systemd_scope"]

[protocol]
min = 1
max = 2

[integrity]
sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
"#;

    #[test]
    fn parses_and_validates_manifest() {
        let m = PluginManifest::parse_toml(VALID_TOML).expect("manifest should be valid");
        assert_eq!(m.id.as_str(), "wine");
        assert!(m.has_capability(PluginCapability::Core));
        assert!(m.has_capability(PluginCapability::Snapshots));
        assert!(!m.has_capability(PluginCapability::FileSharing));
        assert!(m.is_compatible_with(&ProtocolRange::new(1, 1)));
        assert!(!m.is_compatible_with(&ProtocolRange::new(3, 4)));

        let approved = BTreeSet::from([
            PluginPermission::Audio,
            PluginPermission::DisplayWayland,
            PluginPermission::SystemdScope,
        ]);
        let missing = m.unapproved_permissions(&approved);
        assert_eq!(missing, BTreeSet::from([PluginPermission::Network]));
    }

    #[test]
    fn rejects_manifest_without_core_capability() {
        let raw = r#"
id = "broken"
version = "0.1.0"
entrypoint = "bin/plugin"
capabilities = ["inspect"]

[protocol]
min = 1
max = 1
"#;
        assert!(PluginManifest::parse_toml(raw).is_err());
    }

    #[test]
    fn rejects_parent_escape_and_absolute_entrypoint() {
        let escape = r#"
id = "escape"
version = "0.1.0"
entrypoint = "../evil"
capabilities = ["core"]

[protocol]
min = 1
max = 1
"#;
        assert!(PluginManifest::parse_toml(escape).is_err());

        let abs = r#"
id = "abs"
version = "0.1.0"
entrypoint = "/usr/bin/evil"
capabilities = ["core"]

[protocol]
min = 1
max = 1
"#;
        assert!(PluginManifest::parse_toml(abs).is_err());
    }

    #[test]
    fn rejects_invalid_sha256_and_protocol_range() {
        let bad_sha = r#"
id = "badsha"
version = "0.1.0"
entrypoint = "bin/plugin"
capabilities = ["core"]

[protocol]
min = 1
max = 1

[integrity]
sha256 = "not-a-sha256"
"#;
        assert!(PluginManifest::parse_toml(bad_sha).is_err());

        let bad_range = r#"
id = "badrange"
version = "0.1.0"
entrypoint = "bin/plugin"
capabilities = ["core"]

[protocol]
min = 3
max = 1
"#;
        assert!(PluginManifest::parse_toml(bad_range).is_err());
    }
}
