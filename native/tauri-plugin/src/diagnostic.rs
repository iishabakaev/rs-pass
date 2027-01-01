//! Fixed-format, Rust-only payload for the native diagnostic share sheets.

use std::io::{self, Cursor};

use base64ct::{Base64, Encoding as _};
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Share {
    data: String,
    archive: bool,
}

impl Share {
    pub(crate) fn new(report: &str, archive: bool) -> io::Result<Self> {
        let data = if archive {
            let bytes = rs_pass_diagnostics::archive::write(Cursor::new(Vec::new()), report)?;
            Base64::encode_string(bytes.get_ref())
        } else {
            Base64::encode_string(report.as_bytes())
        };
        Ok(Self { data, archive })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::*;

    #[test]
    fn native_share_payload_preserves_reviewed_text_in_both_formats() {
        let reviewed = "rs-pass mobile\nЖурнал 🔐\nIOS KEYCHAIN OS -34018\n";
        for archive in [false, true] {
            let payload = serde_json::to_value(Share::new(reviewed, archive).expect("payload"))
                .expect("native IPC");
            assert_eq!(payload["archive"], archive);
            let bytes = Base64::decode_vec(payload["data"].as_str().expect("base64"))
                .expect("native decoding");
            if archive {
                let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).expect("native staged ZIP");
                assert_eq!(zip.len(), 1);
                let mut text = String::new();
                zip.by_name("report.txt")
                    .expect("reviewed report")
                    .read_to_string(&mut text)
                    .expect("UTF-8");
                assert_eq!(text, reviewed);
            } else {
                assert_eq!(bytes, reviewed.as_bytes());
            }
        }
    }
}
