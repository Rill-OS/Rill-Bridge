//! Public gRPC/Protobuf contract and protocol version negotiation for Rill Bridge.
//!
//! Source of truth: `proto/rill/bridge/v1/bridge.proto`.
//! Plugins return a declarative [`v1::LaunchPlan`] instead of spawning applications
//! directly; the host validates the plan and launches the application in its own
//! systemd user scope so plugin crashes never kill running apps.

/// Latest protocol version implemented by this host.
pub const PROTOCOL_VERSION_CURRENT: u32 = 1;

/// Oldest protocol version still supported by this host.
pub const PROTOCOL_VERSION_MIN_SUPPORTED: u32 = 1;

/// Generated gRPC client/server code and messages for `rill.bridge.v1` (plugin protocol).
#[allow(clippy::result_large_err)]
pub mod v1 {
    tonic::include_proto!("rill.bridge.v1");
}

/// Generated gRPC client/server code and messages for `rill.bridge.host.v1` (daemon host API).
#[allow(clippy::result_large_err)]
pub mod host_v1 {
    tonic::include_proto!("rill.bridge.host.v1");
}

/// Negotiates the highest mutually supported protocol version between host and plugin.
///
/// Returns `None` if the ranges do not overlap or if either range is invalid (`0` or `min > max`).
pub fn negotiate_protocol_version(
    host_min: u32,
    host_max: u32,
    plugin_min: u32,
    plugin_max: u32,
) -> Option<u32> {
    if host_min == 0 || plugin_min == 0 || host_min > host_max || plugin_min > plugin_max {
        return None;
    }
    let overlap_min = host_min.max(plugin_min);
    let overlap_max = host_max.min(plugin_max);
    if overlap_min <= overlap_max {
        Some(overlap_max)
    } else {
        None
    }
}

/// Convenience helper checking a plugin's supported range against this host's
/// `[PROTOCOL_VERSION_MIN_SUPPORTED, PROTOCOL_VERSION_CURRENT]` window.
pub fn negotiate_with_host(plugin_min: u32, plugin_max: u32) -> Option<u32> {
    negotiate_protocol_version(
        PROTOCOL_VERSION_MIN_SUPPORTED,
        PROTOCOL_VERSION_CURRENT,
        plugin_min,
        plugin_max,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn negotiates_overlapping_ranges() {
        assert_eq!(negotiate_with_host(1, 1), Some(1));
        assert_eq!(negotiate_with_host(1, 2), Some(1));
        assert_eq!(negotiate_with_host(2, 3), None);
        assert_eq!(negotiate_with_host(0, 0), None);
        assert_eq!(negotiate_protocol_version(1, 2, 1, 2), Some(2));
    }

    #[test]
    fn v1_handshake_response_roundtrips_with_protocol_features() {
        let original = v1::HandshakeResponse {
            plugin_id: "wine".to_owned(),
            plugin_version: "0.1.0".to_owned(),
            negotiated_protocol_version: 1,
            capabilities: vec![v1::Capability::Core as i32, v1::Capability::Inspect as i32],
            permissions: vec![v1::Permission::Network as i32],
            protocol_features: vec!["launch_plan".to_owned()],
        };

        let encoded = original.encode_to_vec();
        let decoded = v1::HandshakeResponse::decode(encoded.as_slice()).expect("decode failed");
        assert_eq!(decoded.plugin_id, "wine");
        assert_eq!(decoded.protocol_features, vec!["launch_plan"]);
    }

    #[test]
    fn launch_plan_roundtrips_through_prost() {
        let plan = v1::LaunchPlan {
            command: "/usr/bin/wine".to_owned(),
            args: vec!["/tmp/app.exe".to_owned()],
            env: [("WINEPREFIX".to_owned(), "/tmp/prefix".to_owned())]
                .into_iter()
                .collect(),
            working_dir: "/tmp".to_owned(),
            mounts: vec![v1::LaunchPlanMount {
                host_path: "/tmp/prefix".to_owned(),
                target_path: "/tmp/prefix".to_owned(),
                read_only: false,
            }],
            requested_permissions: vec![v1::Permission::DisplayWayland as i32],
        };

        let decoded = v1::LaunchPlan::decode(plan.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded.command, "/usr/bin/wine");
        assert_eq!(decoded.args, vec!["/tmp/app.exe"]);
        assert_eq!(decoded.mounts.len(), 1);
    }
}
