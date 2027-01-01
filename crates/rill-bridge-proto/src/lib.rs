//! Public gRPC/Protobuf contracts and protocol version negotiation for Rill Bridge.
//!
//! Sources of truth:
//! - `proto/rill/bridge/v1/bridge.proto` (previous supported version)
//! - `proto/rill/bridge/v2/bridge.proto` (current version with feature negotiation)
//!
//! The host supports `[PROTOCOL_VERSION_MIN_SUPPORTED, PROTOCOL_VERSION_CURRENT]`,
//! i.e. both the current and previous major protocol versions.

/// Latest protocol version implemented by this host.
pub const PROTOCOL_VERSION_CURRENT: u32 = 2;

/// Oldest protocol version still supported by this host (current - 1).
pub const PROTOCOL_VERSION_MIN_SUPPORTED: u32 = 1;

/// Generated gRPC client/server code and messages for `rill.bridge.v1`.
#[allow(clippy::result_large_err)]
pub mod v1 {
    tonic::include_proto!("rill.bridge.v1");
}

/// Generated gRPC client/server code and messages for `rill.bridge.v2`.
#[allow(clippy::result_large_err)]
pub mod v2 {
    tonic::include_proto!("rill.bridge.v2");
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
    fn host_supports_current_v2_and_previous_v1_only() {
        assert_eq!(negotiate_with_host(1, 1), Some(1));
        assert_eq!(negotiate_with_host(1, 2), Some(2));
        assert_eq!(negotiate_with_host(2, 3), Some(2));
        assert_eq!(negotiate_with_host(3, 4), None);
        assert_eq!(negotiate_with_host(0, 0), None);
    }

    #[test]
    fn v1_handshake_response_roundtrips_through_prost() {
        let original = v1::HandshakeResponse {
            plugin_id: "wine".to_owned(),
            plugin_version: "0.1.0".to_owned(),
            negotiated_protocol_version: 1,
            capabilities: vec![
                v1::Capability::Core as i32,
                v1::Capability::Inspect as i32,
                v1::Capability::Install as i32,
            ],
            permissions: vec![
                v1::Permission::Network as i32,
                v1::Permission::DisplayWayland as i32,
            ],
        };

        let encoded = original.encode_to_vec();
        let decoded = v1::HandshakeResponse::decode(encoded.as_slice()).expect("decode failed");
        assert_eq!(decoded.plugin_id, "wine");
        assert_eq!(decoded.negotiated_protocol_version, 1);
        assert_eq!(decoded.capabilities.len(), 3);
        assert_eq!(decoded.permissions.len(), 2);
    }

    #[test]
    fn v2_handshake_response_roundtrips_with_protocol_features() {
        let original = v2::HandshakeResponse {
            plugin_id: "windows-vm".to_owned(),
            plugin_version: "0.2.0".to_owned(),
            negotiated_protocol_version: 2,
            capabilities: vec!["core".to_owned(), "snapshots".to_owned()],
            permissions: vec!["systemd_scope".to_owned()],
            protocol_features: vec!["job_logs_structured".to_owned()],
        };

        let encoded = original.encode_to_vec();
        let decoded = v2::HandshakeResponse::decode(encoded.as_slice()).expect("decode failed");
        assert_eq!(decoded.negotiated_protocol_version, 2);
        assert_eq!(decoded.protocol_features, vec!["job_logs_structured"]);
    }
}
