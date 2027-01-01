//! Deterministic fuzz/mutation tests for untrusted-input parsers in `rill-bridge-api`.
//! Ensures malformed, truncated, oversized, and traversal inputs never panic.

use std::str::FromStr;

use rill_bridge_api::{
    AppId, PluginManifest, PluginPermission, RuntimeId, validate_request_reason,
    validate_resource_scope,
};

struct XorShift64(u64);
impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

#[test]
fn fuzz_identifiers_permissions_and_scopes_no_panic() {
    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    let alphabet: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-/\\:\0\n\x07\x7f ";

    for _ in 0..2000 {
        let len = rng.next_usize(700);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            s.push(alphabet[rng.next_usize(alphabet.len())] as char);
        }
        let _ = AppId::parse(&s);
        let _ = RuntimeId::parse(&s);
        let _ = PluginPermission::from_str(&s);
        let _ = validate_resource_scope(&s);
        let _ = validate_request_reason(&s);
    }

    // Explicit adversarial assertions.
    assert!(validate_resource_scope("../etc/shadow").is_err());
    assert!(validate_resource_scope("/home/u/a/../../b").is_err());
    assert!(validate_resource_scope("a\\..\\b").is_err());
    assert!(validate_resource_scope("a\0b").is_err());
    assert!(validate_resource_scope("").is_err());
    assert!(validate_resource_scope(&"x".repeat(513)).is_err());
    assert!(validate_resource_scope("/home/user/Documents/report.pdf").is_ok());
}

#[test]
fn fuzz_plugin_manifest_toml_no_panic() {
    let mut rng = XorShift64(0xfeed_face_cafe_babe);
    let seed = r#"
id = "wine"
version = "0.1.0"
display_name = "Wine"
entrypoint = "bin/rill-plugin-wine"
capabilities = ["core"]
permissions = ["network", "systemd_scope"]

[protocol]
min = 1
max = 1
"#;
    let seed_bytes = seed.as_bytes();
    for _ in 0..1000 {
        let mut buf = seed_bytes.to_vec();
        let mutations = 1 + rng.next_usize(6);
        for _ in 0..mutations {
            let idx = rng.next_usize(buf.len());
            buf[idx] = (rng.next_u64() & 0xff) as u8;
        }
        if let Ok(text) = std::str::from_utf8(&buf) {
            let _ = PluginManifest::parse_toml(text);
        }
    }
}
