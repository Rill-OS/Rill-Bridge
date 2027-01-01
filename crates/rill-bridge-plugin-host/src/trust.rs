//! Plugin integrity verification and permission approval enforcement.
//!
//! Fails closed: any unapproved permission or mismatched SHA-256 digest prevents
//! the host from launching the plugin.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use rill_bridge_api::{BridgeError, BridgeResult, PluginManifest, PluginPermission};
use rill_bridge_registry::PluginApproval;

/// Result of verifying a plugin's binary hash and requested permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustVerification {
    pub computed_sha256: String,
    pub approved_permissions: BTreeSet<PluginPermission>,
}

/// Reason a plugin was refused execution by the trust gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustViolation {
    /// Plugin has no stored approval record yet.
    MissingApproval {
        requested_permissions: BTreeSet<PluginPermission>,
    },
    /// Computed binary hash does not match the manifest or stored approval.
    HashMismatch {
        source: &'static str,
        expected: String,
        actual: String,
    },
    /// Updated plugin requested permissions not yet approved by the user.
    UnapprovedPermissions { missing: BTreeSet<PluginPermission> },
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn sha256_file(path: &Path) -> BridgeResult<String> {
    let mut file = File::open(path)
        .map_err(|e| BridgeError::io(format!("opening {} for SHA-256", path.display()), e))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let read = file
            .read(&mut buf)
            .map_err(|e| BridgeError::io(format!("reading {} for SHA-256", path.display()), e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}

/// Verifies a plugin binary's integrity digest and checks that every requested permission
/// has been explicitly approved in SQLite.
pub fn verify_plugin_trust(
    manifest: &PluginManifest,
    entrypoint_path: &Path,
    approval: Option<&PluginApproval>,
) -> BridgeResult<Result<TrustVerification, TrustViolation>> {
    let computed_sha256 = sha256_file(entrypoint_path)?;

    if let Some(manifest_sha) = &manifest.integrity.sha256
        && !manifest_sha.eq_ignore_ascii_case(&computed_sha256)
    {
        return Ok(Err(TrustViolation::HashMismatch {
            source: "manifest.integrity.sha256",
            expected: manifest_sha.to_ascii_lowercase(),
            actual: computed_sha256,
        }));
    }

    let Some(approval) = approval else {
        return Ok(Err(TrustViolation::MissingApproval {
            requested_permissions: manifest.permissions.clone(),
        }));
    };

    if let Some(approved_sha) = &approval.approved_sha256
        && !approved_sha.eq_ignore_ascii_case(&computed_sha256)
    {
        return Ok(Err(TrustViolation::HashMismatch {
            source: "approval.approved_sha256",
            expected: approved_sha.to_ascii_lowercase(),
            actual: computed_sha256,
        }));
    }

    let missing = manifest.unapproved_permissions(&approval.approved_permissions);
    if !missing.is_empty() {
        return Ok(Err(TrustViolation::UnapprovedPermissions { missing }));
    }

    Ok(Ok(TrustVerification {
        computed_sha256,
        approved_permissions: approval.approved_permissions.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::fs;

    #[test]
    fn verifies_hash_and_fails_closed_on_missing_or_new_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("plugin");
        fs::write(&bin, b"rill-bridge-test-plugin").unwrap();
        let sha = sha256_file(&bin).unwrap();
        assert_eq!(sha.len(), 64);

        let manifest = PluginManifest::parse_toml(&format!(
            r#"
id = "demo"
version = "0.1.0"
entrypoint = "plugin"
capabilities = ["core"]
permissions = ["network", "systemd_scope"]

[protocol]
min = 1
max = 1

[integrity]
sha256 = "{sha}"
"#
        ))
        .unwrap();

        // Missing approval fails closed.
        let res = verify_plugin_trust(&manifest, &bin, None).unwrap();
        assert!(matches!(res, Err(TrustViolation::MissingApproval { .. })));

        // Partial approval fails closed on new permission.
        let partial = PluginApproval {
            plugin_id: manifest.id.clone(),
            plugin_version: "0.1.0".to_owned(),
            approved_sha256: Some(sha.clone()),
            approved_permissions: BTreeSet::from([PluginPermission::SystemdScope]),
            approved_runners: BTreeSet::new(),
            approved_at: Utc::now(),
        };
        let res = verify_plugin_trust(&manifest, &bin, Some(&partial)).unwrap();
        assert!(matches!(
            res,
            Err(TrustViolation::UnapprovedPermissions { ref missing })
                if missing.contains(&PluginPermission::Network)
        ));

        // Full approval succeeds.
        let full = PluginApproval {
            approved_permissions: BTreeSet::from([
                PluginPermission::Network,
                PluginPermission::SystemdScope,
            ]),
            ..partial
        };
        let res = verify_plugin_trust(&manifest, &bin, Some(&full)).unwrap();
        assert!(res.is_ok());

        // Tampered binary fails hash check.
        fs::write(&bin, b"tampered-bytes").unwrap();
        let res = verify_plugin_trust(&manifest, &bin, Some(&full)).unwrap();
        assert!(matches!(res, Err(TrustViolation::HashMismatch { .. })));
    }
}
