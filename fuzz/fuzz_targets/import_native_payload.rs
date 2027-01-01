#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use rs_pass_crypto::{Aad, ExportKey, KdfParams, Salt, derive_export_key, seal};
use rs_pass_import_export::{Format, ImportOptions, import};
use rs_pass_model::{Timestamp, VaultId};
use secrecy::SecretString;

// Payload decoder behind the AEAD: whoever hands over a file and its password controls it.
static PASSWORD: LazyLock<SecretString> = LazyLock::new(|| SecretString::from("fuzz"));
static HEADER: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let params = KdfParams::insecure_for_tests();
    let mut head = b"RSPX\x01".to_vec();
    for part in [params.m_cost_kib(), params.t_cost(), params.p_cost()] {
        head.extend(part.to_le_bytes());
    }
    head.extend([0u8; 16]);
    head
});
static KEY: LazyLock<Option<ExportKey>> = LazyLock::new(|| {
    derive_export_key(
        &PASSWORD,
        &Salt::from_bytes([0; 16]),
        &KdfParams::insecure_for_tests(),
    )
    .ok()
});

fuzz_target!(|data: &[u8]| {
    let Some(key) = KEY.as_ref() else { return };
    let Ok(blob) = seal(key, data, &Aad::export(&HEADER)) else {
        return;
    };
    let options = ImportOptions {
        vault_id: VaultId::from_bytes([0; 16]),
        now: Timestamp(0),
        password: Some(&PASSWORD),
        keyfile: None,
    };
    let _ = import(
        Format::RsPassNative,
        &[HEADER.as_slice(), &blob].concat(),
        &options,
    );
});
