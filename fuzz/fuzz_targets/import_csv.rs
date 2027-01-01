#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_import_export::{Format, ImportOptions, import};
use rs_pass_model::{Timestamp, VaultId};
use secrecy::SecretString;

fuzz_target!(|data: &[u8]| {
    let password = SecretString::from("fuzz");
    let options = ImportOptions {
        vault_id: VaultId::from_bytes([0; 16]),
        now: Timestamp(0),
        password: Some(&password),
        keyfile: None,
    };
    for format in [Format::BitwardenCsv, Format::ChromeCsv, Format::RsPassCsv] {
        let _ = import(format, data, &options);
    }
});
