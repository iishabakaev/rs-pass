//! Encrypted native export, `docs/tech/crypto.md` § Encrypted export.

use minicbor::{CborLen, Decode, Encode};
use rs_pass_crypto::{Aad, KdfParams, Salt, derive_export_key, open, seal};
use rs_pass_model::{Item, ItemId, Timestamp};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{Error, Format, ImportOptions, Imported, Result};

const MAGIC: &[u8; 4] = b"RSPX";
const VERSION: u8 = 1;
const WITH_ATTACHMENTS: u8 = 2;
const HEADER_LEN: usize = 4 + 1 + 12 + 16;

#[derive(Encode, CborLen)]
#[cbor(map)]
struct PayloadRef<'a> {
    #[n(0)]
    created: Timestamp,
    #[n(1)]
    items: &'a [Item],
}

#[derive(Decode)]
#[cbor(map)]
struct Payload {
    #[n(0)]
    _created: Timestamp,
    #[n(1)]
    items: Vec<Item>,
}

fn header(version: u8, params: &KdfParams, salt: &Salt) -> [u8; HEADER_LEN] {
    let mut out = [0u8; HEADER_LEN];
    let parts: [&[u8]; 6] = [
        MAGIC,
        &[version],
        &params.m_cost_kib().to_le_bytes(),
        &params.t_cost().to_le_bytes(),
        &params.p_cost().to_le_bytes(),
        salt.as_bytes(),
    ];
    let mut at = 0;
    for part in parts {
        if let Some(dst) = out.get_mut(at..at + part.len()) {
            dst.copy_from_slice(part);
        }
        at += part.len();
    }
    out
}

/// Seal `items` under a key from `password` alone. `params` must be [`KdfParams::V1`] for
/// files other installs can open (tests pass the `test-util` set).
///
/// # Errors
/// Crypto errors (RNG, KDF), or [`Error::Model`] if an item cannot be encoded.
pub fn export_native(
    items: &[Item],
    password: &SecretString,
    params: &KdfParams,
    now: Timestamp,
) -> Result<Vec<u8>> {
    crate::operation_log::run("export", Format::RsPassNative, || {
        let salt = Salt::generate()?;
        let key = derive_export_key(password, &salt, params)?;
        let payload = PayloadRef {
            created: now,
            items,
        };
        let mut plain = Zeroizing::new(Vec::with_capacity(minicbor::len(&payload)));
        minicbor::encode(&payload, &mut *plain).map_err(|_| rs_pass_model::Error::Encode {
            what: "export payload",
        })?;
        let version = if items.iter().any(|i| !i.attachments.is_empty()) {
            WITH_ATTACHMENTS
        } else {
            VERSION
        };
        let head = header(version, params, &salt);
        let blob = seal(&key, &plain, &Aad::export(&head))?;
        Ok([head.as_slice(), &blob].concat())
    })
}

fn parse_error(reason: &str) -> Error {
    Error::Parse {
        format: Format::RsPassNative,
        reason: reason.to_owned(),
    }
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32> {
    let raw: [u8; 4] = bytes
        .get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| parse_error("truncated header"))?;
    Ok(u32::from_le_bytes(raw))
}

pub(crate) fn import(bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    let (head, blob) = bytes
        .split_at_checked(HEADER_LEN)
        .ok_or_else(|| parse_error("truncated header"))?;
    if head.get(..4) != Some(MAGIC.as_slice()) {
        return Err(parse_error("not an rs-pass export"));
    }
    if !matches!(head.get(4), Some(&VERSION | &WITH_ATTACHMENTS)) {
        return Err(Error::Unsupported {
            format: Format::RsPassNative,
            reason: "unknown format version",
        });
    }
    let params = KdfParams::known(read_u32(head, 5)?, read_u32(head, 9)?, read_u32(head, 13)?)
        .ok_or(Error::Unsupported {
            format: Format::RsPassNative,
            reason: "unknown key derivation parameters",
        })?;
    let salt: [u8; 16] = head
        .get(17..)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| parse_error("truncated header"))?;
    let password = options
        .password
        .ok_or(Error::PasswordRequired(Format::RsPassNative))?;
    let key = derive_export_key(password, &Salt::from_bytes(salt), &params)?;
    let plain = open(&key, blob, &Aad::export(head)).map_err(|e| match e {
        rs_pass_crypto::Error::Decrypt => Error::WrongPassword,
        _ => parse_error("malformed ciphertext"),
    })?;
    let payload: Payload =
        minicbor::decode(plain.expose_secret()).map_err(|_| parse_error("malformed payload"))?;
    if head.get(4) == Some(&VERSION) && payload.items.iter().any(|i| !i.attachments.is_empty()) {
        return Err(parse_error("attachments require version 2"));
    }
    let items = payload
        .items
        .into_iter()
        .map(|mut item| {
            item.id = ItemId::new_random();
            item.vault_id = options.vault_id;
            item
        })
        .collect();
    Ok(Imported {
        items,
        warnings: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rs_pass_model::{ItemKind, Login, Note, SecretText, VaultId};

    use super::*;
    use crate::draft::new_item;

    fn password() -> SecretString {
        SecretString::from("correct horse")
    }

    fn options(password: &SecretString) -> ImportOptions<'_> {
        ImportOptions {
            vault_id: VaultId::new_random(),
            now: Timestamp(9),
            password: Some(password),
            keyfile: None,
        }
    }

    fn sample(title: String, secret: String, note: bool) -> Item {
        let pw = password();
        let kind = if note {
            ItemKind::Note(Note {
                body: SecretText::from(secret),
            })
        } else {
            ItemKind::Login(Login {
                password: Some(SecretText::from(secret)),
                ..Login::default()
            })
        };
        new_item(&options(&pw), title, kind)
    }

    fn encoded(item: &Item, id: ItemId, vault: VaultId) -> Result<Vec<u8>> {
        let mut copy = item.clone();
        copy.id = id;
        copy.vault_id = vault;
        Ok(copy.split().1.to_cbor()?.to_vec())
    }

    proptest! {
        #[test]
        fn native_round_trip_keeps_every_field(entries in proptest::collection::vec((".*", ".*", any::<bool>()), 0..6)) {
            let items: Vec<Item> = entries.into_iter().map(|(t, s, n)| sample(t, s, n)).collect();
            let pw = password();
            let bytes = export_native(&items, &pw, &KdfParams::insecure_for_tests(), Timestamp(1))?;
            let opts = options(&pw);
            let back = import(&bytes, &opts)?;
            prop_assert_eq!(back.items.len(), items.len());
            for (a, b) in items.iter().zip(&back.items) {
                prop_assert_eq!(b.vault_id, opts.vault_id);
                prop_assert_ne!(b.id, a.id);
                prop_assert_eq!(encoded(a, b.id, b.vault_id)?, encoded(b, b.id, b.vault_id)?);
            }
        }
    }

    fn one_item_export() -> Result<Vec<u8>> {
        let item = sample("Mail".into(), "hunter2".into(), false);
        export_native(
            &[item],
            &password(),
            &KdfParams::insecure_for_tests(),
            Timestamp(1),
        )
    }

    #[test]
    fn wrong_password_and_tampering_are_rejected() -> Result<()> {
        let bytes = one_item_export()?;
        let wrong = SecretString::from("wrong");
        assert!(matches!(
            import(&bytes, &options(&wrong)),
            Err(Error::WrongPassword)
        ));
        let mut tampered = bytes.clone();
        if let Some(b) = tampered.get_mut(20) {
            *b ^= 1;
        }
        assert!(import(&tampered, &options(&password())).is_err());
        Ok(())
    }

    #[test]
    fn header_with_unknown_params_is_refused_before_kdf() -> Result<()> {
        let mut bytes = one_item_export()?;
        if let Some(m) = bytes.get_mut(5..9) {
            m.copy_from_slice(&u32::MAX.to_le_bytes());
        }
        assert!(matches!(
            import(&bytes, &options(&password())),
            Err(Error::Unsupported { .. })
        ));
        Ok(())
    }

    #[test]
    fn missing_password_and_truncation() -> Result<()> {
        let bytes = one_item_export()?;
        let unused = SecretString::from("");
        let mut opts = options(&unused);
        opts.password = None;
        assert!(matches!(
            import(&bytes, &opts),
            Err(Error::PasswordRequired(_))
        ));
        assert!(matches!(
            import(b"RSPX", &options(&password())),
            Err(Error::Parse { .. })
        ));
        Ok(())
    }
}
