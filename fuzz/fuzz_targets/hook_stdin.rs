#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let selector = data.first().copied().unwrap_or(0);
    let strict = selector & 1 == 1;
    let bytes = data.get(1..).unwrap_or_default();
    dep_vet::fuzz_api::hook_stdin(selector, strict, bytes);
});
