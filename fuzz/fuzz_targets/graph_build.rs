#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let selector = data.first().copied().unwrap_or(0);
    if let Ok(body) = std::str::from_utf8(data.get(1..).unwrap_or_default()) {
        dep_vet::fuzz_api::graph_build(selector, body);
    }
});
