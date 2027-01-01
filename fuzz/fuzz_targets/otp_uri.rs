#![no_main]

use libfuzzer_sys::fuzz_target;
use rs_pass_model::SecretText;

// First 8 bytes: clock for `code`; the rest: the URI (QR scan, import, typed).
fuzz_target!(|data: &[u8]| {
    let (clock, uri) = data.split_at(data.len().min(8));
    let mut secs = [0u8; 8];
    secs[..clock.len()].copy_from_slice(clock);
    let Ok(uri) = std::str::from_utf8(uri) else {
        return;
    };
    // Autofill and the item view compute codes from every URI that parsed.
    if let Ok(totp) = rs_pass_otp::parse_uri(SecretText::from(uri.to_owned())) {
        let _ = rs_pass_otp::code(&totp.uri, u64::from_le_bytes(secs));
        if let Ok((_, next_uri)) = rs_pass_otp::hotp_next(&totp.uri) {
            let _ = rs_pass_otp::parse_uri(next_uri);
        }
    }
});
