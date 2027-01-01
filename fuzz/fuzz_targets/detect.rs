#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = rs_pass_import_export::detect(Some("input.csv"), data);
});
