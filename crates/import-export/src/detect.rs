//! Guess the source format from file name and content.

use crate::Format;

const KDBX_SIGNATURE: [u8; 8] = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
const ZIP_SIGNATURE: &[u8] = b"PK\x03\x04";

/// Best guess, or `None`. Content decides; the extension only marks JSON. CXF JSON has
/// `exporterRpId`, Bitwarden JSON `items`. CSV flavour comes from
/// the header row.
#[must_use]
pub fn detect(file_name: Option<&str>, bytes: &[u8]) -> Option<Format> {
    let ext = file_name
        .and_then(|n| n.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase());
    if bytes.starts_with(&KDBX_SIGNATURE) {
        return Some(Format::KeePass);
    }
    if bytes.starts_with(b"RSPX") {
        return Some(Format::RsPassNative);
    }
    if bytes.starts_with(ZIP_SIGNATURE) {
        // Only zip-based format supported; the extension disambiguates nothing yet.
        return Some(Format::OnePassword);
    }
    let prefix = String::from_utf8_lossy(bytes.get(..bytes.len().min(4096))?);
    let text = prefix.trim_start_matches('\u{feff}').trim_start();
    if text.starts_with('{') || ext.as_deref() == Some("json") {
        if text.contains("\"exporterRpId\"") {
            return Some(Format::Cxf);
        }
        return text.contains("\"items\"").then_some(Format::BitwardenJson);
    }
    csv_flavour(text.lines().next()?)
}

fn csv_flavour(header: &str) -> Option<Format> {
    let columns: Vec<String> = header
        .split(',')
        .map(|c| c.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    let has = |name: &str| columns.iter().any(|c| c == name);
    if has("login_password") {
        Some(Format::BitwardenCsv)
    } else if has("otpauth") || (has("title") && has("url") && has("password")) {
        Some(Format::AppleCsv)
    } else if has("httprealm") || has("formactionorigin") {
        Some(Format::FirefoxCsv)
    } else if columns.first().map(String::as_str) == Some("type") && has("fields") {
        Some(Format::RsPassCsv)
    } else if has("name") && has("url") && has("password") {
        Some(Format::ChromeCsv)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_fixtures() {
        let cases: [(&[u8], Format); 7] = [
            (include_bytes!("../tests/fixtures/cxf.json"), Format::Cxf),
            (
                include_bytes!("../tests/fixtures/bitwarden.json"),
                Format::BitwardenJson,
            ),
            (
                include_bytes!("../tests/fixtures/bitwarden.csv"),
                Format::BitwardenCsv,
            ),
            (
                include_bytes!("../tests/fixtures/chrome.csv"),
                Format::ChromeCsv,
            ),
            (
                include_bytes!("../tests/fixtures/firefox.csv"),
                Format::FirefoxCsv,
            ),
            (
                include_bytes!("../tests/fixtures/apple.csv"),
                Format::AppleCsv,
            ),
            (
                b"type,title,username,password,urls,totp,notes,tags,favorite,fields\n",
                Format::RsPassCsv,
            ),
        ];
        for (bytes, format) in cases {
            assert_eq!(detect(None, bytes), Some(format));
        }
    }

    #[test]
    fn recognises_binary_signatures() {
        assert_eq!(detect(None, &KDBX_SIGNATURE), Some(Format::KeePass));
        assert_eq!(
            detect(Some("x.1pux"), b"PK\x03\x04rest"),
            Some(Format::OnePassword)
        );
        assert_eq!(detect(None, b"RSPX\x01"), Some(Format::RsPassNative));
        assert_eq!(detect(None, b"hello world"), None);
    }
}
