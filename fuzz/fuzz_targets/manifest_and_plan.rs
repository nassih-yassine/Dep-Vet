#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut parts = text.split('\0');
    let manifest = parts.next().unwrap_or("");
    let spec = parts.next().unwrap_or("");
    let range = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("1.0.0");
    dep_vet::fuzz_api::manifest_parse(manifest);
    dep_vet::fuzz_api::plan_split_spec(spec);
    dep_vet::fuzz_api::plan_range_matches(range, version);
});
