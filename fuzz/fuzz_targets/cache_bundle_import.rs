#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    dep_vet::fuzz_api::cache_bundle_import(data);
});
