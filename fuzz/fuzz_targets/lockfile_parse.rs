#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((selector, body)) = data.split_first() else {
        return;
    };
    let body = String::from_utf8_lossy(body);
    dep_vet::fuzz_api::lockfile_parse(*selector, &body);
});
