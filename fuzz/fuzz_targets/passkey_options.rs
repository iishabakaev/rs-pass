#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_model::Timestamp;
use rs_pass_passkey::{allowed_credential_ids, create, get, origin_of, rp_id_for};

// Page-supplied WebAuthn options (and page URL) through creation and assertion.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let (url, options) = text
        .split_once('\n')
        .unwrap_or(("https://login.example.com/", text));
    let Ok(origin) = origin_of(url) else {
        return;
    };
    let _ = rp_id_for(&origin, options);
    let _ = allowed_credential_ids(options);
    if let Ok((passkey, _)) = create(&origin, options, &[], true, Timestamp(0)) {
        let _ = get(&origin, options, &passkey, true);
    }
});
