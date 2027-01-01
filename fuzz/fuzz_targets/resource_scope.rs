#![no_main]

use std::str::FromStr;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = rill_bridge_api::AppId::parse(text);
        let _ = rill_bridge_api::RuntimeId::parse(text);
        let _ = rill_bridge_api::PluginPermission::from_str(text);
        let _ = rill_bridge_api::validate_resource_scope(text);
        let _ = rill_bridge_api::validate_request_reason(text);
    }
});
