#![no_main]

use std::path::Path;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = rill_bridge_wine::pe::parse_pe_bytes(data, data.len() as u64, Path::new("fuzz.exe"));
});
