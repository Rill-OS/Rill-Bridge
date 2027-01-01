//! Public gRPC/Protobuf contracts and protocol version negotiation for Rill Bridge.
//!
//! The source of truth is `proto/rill/bridge/v1/bridge.proto` at the workspace root.
//! Plugins communicate with the host over a per-user Unix domain socket using these
//! typed services and streaming messages.

/// Latest protocol version implemented by this host.
pub const PROTOCOL_VERSION_CURRENT: u32 = 1;

/// Oldest protocol version still supported by this host.
/// Once v2 is introduced, this stays at `v2 - 1` (i.e. `1`) to support current and previous.
pub const PROTOCOL_VERSION_MIN_SUPPORTED: u32 = 1;

/// Generated gRPC client/server code and messages for `rill.bridge.v1`.
#[allow(clippy::result_large_err)]
pub mod v1 {
    tonic::include_proto!("rill.bridge.v1");
}

/// Negotiates the highest mutually supported protocol version between host and plugin.
///
/// Returns `None` if the ranges do not overlap or if either range is inverted (`min > max`).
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

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn negotiates_highest_overlapping_protocol_version() {
        assert_eq!(negotiate_protocol_version(1, 2, 1, 1), Some(1));
        assert_eq!(negotiate_protocol_version(1, 2, 2, 3), Some(2));
        assert_eq!(negotiate_protocol_version(2, 3, 1, 1), None);
        assert_eq!(negotiate_protocol_version(0, 1, 1, 1), None);
        assert_eq!(negotiate_protocol_version(3, 1, 1, 2), None);
    }

    #[test]
    fn handshake_response_roundtrips_through_prost() {
        let original = v1::HandshakeResponse {
            plugin_id: "wine".to_owned(),
            plugin_version: "0.1.0".to_owned(),
            negotiated_protocol_version: PROTOCOL_VERSION_CURRENT,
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
}
