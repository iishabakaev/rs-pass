//! `login.fido2Credentials`: Bitwarden's decrypted `Fido2CredentialExport`, all values strings.
//! Decoding follows Bitwarden's `parseCredentialId` and `Fido2Utils.stringToArray`.

use credential_exchange_format::B64Url;
use rs_pass_model::{Passkey, SecretBytes, Timestamp};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Secret, expose};
use crate::cxf::key::{is_ed25519, is_p256};
use crate::draft::{parse_rfc3339, text_opt};

/// Every field optional: a malformed credential is skipped with a warning, not a parse error.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Fido2Credential {
    credential_id: Option<String>,
    key_type: Option<String>,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    key_value: Secret,
    rp_id: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    counter: Option<String>,
    user_display_name: Option<String>,
    discoverable: Option<String>,
    creation_date: Option<String>,
}

/// Model passkey, or `None` when it is not a supported key with RP ID and credential ID.
/// `rpName` has no model field and is dropped.
pub(super) fn to_model(c: &Fido2Credential, item_created: Timestamp) -> Option<Passkey> {
    let declared = |v: Option<&str>, want: &str| {
        v.is_none_or(|v| v.is_empty() || v.eq_ignore_ascii_case(want))
    };
    if !declared(c.key_type.as_deref(), "public-key") {
        return None;
    }
    let rp_id = text_opt(c.rp_id.as_deref())?;
    let credential_id = credential_id(c.credential_id.as_deref()?)?;
    let mut key = Zeroizing::new(decode(expose(&c.key_value)?)?);
    let matches = |alg, curve| {
        declared(c.key_algorithm.as_deref(), alg) && declared(c.key_curve.as_deref(), curve)
    };
    if !((matches("ECDSA", "P-256") && is_p256(&key))
        || (matches("EdDSA", "Ed25519") && is_ed25519(&key)))
    {
        return None;
    }
    let user_handle = match c.user_handle.as_deref().filter(|h| !h.is_empty()) {
        Some(h) => decode(h)?,
        None => Vec::new(),
    };
    Some(Passkey {
        rp_id,
        user_handle,
        user_name: c.user_name.clone().unwrap_or_default(),
        user_display_name: text_opt(c.user_display_name.as_deref()),
        credential_id,
        private_key: SecretBytes::from(std::mem::take(&mut *key)),
        // Kept as Bitwarden counted (`parseInt`); unreadable = 0, "not supported".
        sign_count: c
            .counter
            .as_deref()
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0),
        created: c
            .creation_date
            .as_deref()
            .and_then(parse_rfc3339)
            .unwrap_or(item_created),
        discoverable: c.discoverable.as_deref() == Some("true"),
    })
}

/// `b64.<base64url>` for credentials Bitwarden imported, else a GUID (credentials Bitwarden
/// created) as its 16 bytes in text order. Anything else Bitwarden cannot use either.
fn credential_id(id: &str) -> Option<Vec<u8>> {
    let bytes = match id.strip_prefix("b64.") {
        Some(encoded) => decode(encoded)?,
        None => guid_bytes(id)?.to_vec(),
    };
    (!bytes.is_empty()).then_some(bytes)
}

/// Bitwarden's `Utils.guidRegex`: `8-4-4-4-12` hex digits, any case.
fn guid_bytes(guid: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = guid.split('-').collect();
    let lengths = groups.iter().map(|g| g.len());
    if !lengths.eq([8, 4, 4, 4, 12]) {
        return None;
    }
    let hex: String = groups.concat();
    let mut out = [0; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        let pair = hex.get(2 * i..2 * i + 2)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Base64url or standard base64, padding optional, as `Fido2Utils.stringToArray` accepts.
fn decode(value: &str) -> Option<Vec<u8>> {
    let url: Zeroizing<String> = Zeroizing::new(
        value
            .trim()
            .chars()
            .map(|c| match c {
                '+' => '-',
                '/' => '_',
                c => c,
            })
            .collect(),
    );
    B64Url::try_from(url.as_str()).ok().map(Vec::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_credential_id_is_its_bytes_in_text_order() {
        assert_eq!(
            credential_id("00112233-4455-6677-8899-AaBbCcDdEeFf"),
            Some(vec![
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ])
        );
    }

    #[test]
    fn b64_prefixed_credential_id_decodes_either_alphabet() {
        assert_eq!(credential_id("b64.-_8"), Some(vec![0xfb, 0xff]));
        assert_eq!(credential_id("b64.+/8="), Some(vec![0xfb, 0xff]));
    }

    #[test]
    fn other_credential_ids_are_rejected_as_bitwarden_does() {
        for id in [
            "",
            "x",
            "b64.",
            "b64.***",
            "00112233445566778899aabbccddeeff",
            "{00112233-4455-6677-8899-aabbccddeeff}",
            "00112233-4455-6677-8899-aabbccddeefg",
            "0011223-34455-6677-8899-aabbccddeeff",
            "+0112233-4455-6677-8899-aabbccddeeff",
            "AAECAwQFBgcICQoLDA0ODw",
        ] {
            assert_eq!(credential_id(id), None, "{id:?}");
        }
    }
}
