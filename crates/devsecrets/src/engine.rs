//! Encrypt, decrypt, edit, rotate, re-key (`docs/tech/crypto.md` § Dev secret files).

use std::collections::BTreeMap;

use rs_pass_crypto::{Aad, DataKey, SymmetricKey, UserPublicKey, open, seal, seal_data_key};
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::document::{Document, parse};
use crate::leaf::{Leaf, Scalar, classify, token, untoken};
use crate::meta::{Meta, Recipient, USER, VAULT, hex, user_bytes};
use crate::path::{Path, Segment, path_cbor, show};
use crate::{Error, Format, KeyRing, Recipients, Result};

fn random_id() -> Result<[u8; 16]> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(|_| Error::Crypto(rs_pass_crypto::Error::Rng))?;
    Ok(id)
}

fn seal_value(
    key: &DataKey,
    file_id: &[u8; 16],
    path: &[Segment],
    value: &Scalar,
) -> Result<String> {
    let (tag, bytes) = value.tag_and_bytes();
    let mut plain = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    plain.push(tag);
    plain.extend_from_slice(&bytes);
    Ok(token(&seal(
        key,
        &plain,
        &Aad::dev_value(file_id, &path_cbor(path)),
    )?))
}

fn open_value(key: &DataKey, file_id: &[u8; 16], path: &[Segment], tok: &str) -> Result<Scalar> {
    let blob = untoken(tok).ok_or(Error::Integrity)?;
    let plain = open(key, &blob, &Aad::dev_value(file_id, &path_cbor(path)))
        .map_err(|_| Error::Integrity)?;
    Scalar::from_tagged(plain.expose_secret()).ok_or(Error::Integrity)
}

/// SHA-256 over CBOR `[[path, leaf text]…]` sorted by CBOR(path).
fn digest(leaves: &[(Path, String)]) -> [u8; 32] {
    let mut sorted: Vec<(Vec<u8>, &Path, &String)> =
        leaves.iter().map(|(p, t)| (path_cbor(p), p, t)).collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let pairs: Vec<(&Path, &String)> = sorted.iter().map(|(_, p, t)| (*p, *t)).collect();
    Sha256::digest(minicbor::to_vec(&pairs).unwrap_or_default()).into()
}

fn wrap(
    key: &DataKey,
    file_id: &[u8; 16],
    vault: bool,
    users: &[UserPublicKey],
    ring: &dyn KeyRing,
) -> Result<Vec<Recipient>> {
    let mut out = Vec::new();
    if vault {
        let (vault, epoch, wrapped) = ring.wrap_for_vault(key, file_id)?;
        out.push(Recipient {
            kind: VAULT,
            vault: Some(vault),
            epoch: Some(epoch),
            user: None,
            wrapped,
        });
    }
    for user in users {
        if out.iter().any(|r| {
            r.user_key()
                .is_some_and(|k| k.fingerprint() == user.fingerprint())
        }) {
            continue;
        }
        let wrapped = seal_data_key(user, key, file_id)?;
        out.push(Recipient {
            kind: USER,
            vault: None,
            epoch: None,
            user: Some(user_bytes(user)),
            wrapped,
        });
    }
    Ok(out)
}

/// Data key from the first recipient this device can open.
fn unwrap(meta: &Meta, ring: &dyn KeyRing) -> Result<DataKey> {
    let me = ring.user().map(|u| u.fingerprint());
    for r in &meta.recipients {
        let key = match (r.kind, r.vault) {
            (VAULT, Some(vault)) if Some(vault) == ring.vault_id() => {
                ring.unwrap_from_vault(vault, r.epoch.unwrap_or(1), &r.wrapped, &meta.file_id)
            }
            (USER, _) if me.is_some() && r.user_key().map(|k| k.fingerprint()) == me => {
                ring.open_for_user(&r.wrapped, &meta.file_id)
            }
            _ => continue,
        };
        if let Ok(key) = key {
            return Ok(key);
        }
    }
    Err(Error::NoRecipient)
}

/// Decrypted file: values by path with their current token (or reference).
struct Opened {
    meta: Meta,
    key: DataKey,
    doc: Box<dyn Document>,
    /// `(path, leaf text in file, plaintext)`; references have no plaintext.
    values: Vec<(Path, String, Option<Scalar>)>,
}

fn open_file(bytes: &[u8], format: Format, ring: &dyn KeyRing) -> Result<Opened> {
    let doc = parse(format, bytes)?;
    let meta = Meta::from_text(format, &doc.meta().ok_or(Error::NotEncrypted)?)?;
    let key = unwrap(&meta, ring)?;
    let mut texts = Vec::new();
    for (path, scalar) in doc.leaves() {
        match classify(scalar) {
            Leaf::Encrypted(t) | Leaf::Reference(t) => texts.push((path, t)),
            Leaf::Plain(_) => return Err(Error::PlaintextValue(show(&path))),
        }
    }
    let expected =
        open(&key, &meta.mac, &Aad::dev_digest(&meta.file_id)).map_err(|_| Error::Integrity)?;
    if expected.expose_secret() != crate::integrity::hash(&meta, format, digest(&texts))?.as_slice()
    {
        return Err(Error::Integrity);
    }
    let values = texts
        .into_iter()
        .map(|(path, text)| {
            let plain = if text.starts_with(crate::leaf::REFERENCE_PREFIX) {
                None
            } else {
                Some(open_value(&key, &meta.file_id, &path, &text)?)
            };
            Ok((path, text, plain))
        })
        .collect::<Result<_>>()?;
    Ok(Opened {
        meta,
        key,
        doc,
        values,
    })
}

/// Seal every plaintext leaf of `doc` (reusing `previous` tokens for unchanged values) and
/// write the metadata block.
fn seal_doc(
    mut doc: Box<dyn Document>,
    format: Format,
    key: &DataKey,
    mut meta: Meta,
    previous: &BTreeMap<Path, (String, Scalar)>,
    previous_mac: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let mut texts = Vec::new();
    for (path, scalar) in doc.leaves() {
        let text = match classify(scalar) {
            Leaf::Reference(r) => r,
            Leaf::Encrypted(_) => return Err(Error::AlreadyEncrypted),
            Leaf::Plain(value) => match previous.get(&path) {
                Some((tok, old)) if *old == value => tok.clone(),
                _ => seal_value(key, &meta.file_id, &path, &value)?,
            },
        };
        doc.set(&path, Scalar::Str(text.clone()))?;
        texts.push((path, text));
    }
    if meta.version == Meta::CURRENT_VERSION {
        meta.validate_recipients(format)?;
    }
    let hash = crate::integrity::hash(&meta, format, digest(&texts))?;
    // Identical leaves and roster: retain the old tag for byte-stable edits.
    let unchanged = previous_mac.filter(|old| {
        open(key, old, &Aad::dev_digest(&meta.file_id))
            .is_ok_and(|d| d.expose_secret() == hash.as_slice())
    });
    meta.mac = match unchanged {
        Some(old) => old.to_vec(),
        None => seal(key, &hash, &Aad::dev_digest(&meta.file_id))?,
    };
    doc.set_meta(Some(meta.to_text()));
    doc.to_bytes()
}

/// Encrypt a plaintext file for `recipients` using authenticated metadata V2.
///
/// # Errors
/// [`Error::AlreadyEncrypted`], parse and crypto errors.
pub fn encrypt(
    plain: &[u8],
    format: Format,
    recipients: &Recipients,
    ring: &dyn KeyRing,
) -> Result<Vec<u8>> {
    crate::operation_log::run("encrypt", format, || {
        let doc = parse(format, plain)?;
        if doc.meta().is_some() {
            return Err(Error::AlreadyEncrypted);
        }
        let key = DataKey::generate()?;
        let file_id = random_id()?;
        let wrapped = wrap(&key, &file_id, recipients.vault, &recipients.users, ring)?;
        seal_doc(
            doc,
            format,
            &key,
            Meta {
                version: Meta::CURRENT_VERSION,
                file_id,
                recipients: wrapped,
                mac: Vec::new(),
            },
            &BTreeMap::new(),
            None,
        )
    })
}

/// Plaintext file; references resolved through the key ring when `resolve` is set.
///
/// # Errors
/// [`Error::NoRecipient`], [`Error::Integrity`], parse and reference errors.
pub fn decrypt(
    bytes: &[u8],
    format: Format,
    ring: &dyn KeyRing,
    resolve: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    crate::operation_log::run("decrypt", format, || {
        let mut opened = open_file(bytes, format, ring)?;
        for (path, text, plain) in &opened.values {
            let value = match plain {
                Some(v) => v.clone(),
                None if resolve => Scalar::Str(ring.resolve(text)?.to_string()),
                None => Scalar::Str(text.clone()),
            };
            opened.doc.set(path, value)?;
        }
        opened.doc.set_meta(None);
        Ok(Zeroizing::new(opened.doc.to_bytes()?))
    })
}

/// After editing: re-encrypt `new_plain` with the old file's key and recipients, keeping the
/// ciphertext of every value whose path and plaintext did not change.
/// Legacy V1 stays V1; this operation never authenticates an unverified source roster.
///
/// # Errors
/// As [`decrypt`] for `old`, parse errors for `new_plain`.
pub fn reencrypt(
    old: &[u8],
    new_plain: &[u8],
    format: Format,
    ring: &dyn KeyRing,
) -> Result<Vec<u8>> {
    crate::operation_log::run("reencrypt", format, || {
        let mut opened = open_file(old, format, ring)?;
        let recipients = std::mem::take(&mut opened.meta.recipients);
        reencrypt_opened(opened, new_plain, format, recipients)
    })
}

/// Re-encrypt edited plaintext with the existing data key and file identity, wrapping that
/// key only for the supplied recipients. Unchanged values keep their ciphertext and
/// references remain literal. Callers must authorize the complete roster independently of
/// source metadata. This does not revoke access from anyone who already has the data key.
///
/// # Errors
/// As [`reencrypt`], or failure to wrap for the supplied recipients.
pub fn reencrypt_for_recipients(
    old: &[u8],
    new_plain: &[u8],
    format: Format,
    recipients: &Recipients,
    ring: &dyn KeyRing,
) -> Result<Vec<u8>> {
    crate::operation_log::run("reencrypt", format, || {
        let mut opened = open_file(old, format, ring)?;
        let wrapped = wrap(
            &opened.key,
            &opened.meta.file_id,
            recipients.vault,
            &recipients.users,
            ring,
        )?;
        opened.meta.version = Meta::CURRENT_VERSION;
        reencrypt_opened(opened, new_plain, format, wrapped)
    })
}

fn reencrypt_opened(
    opened: Opened,
    new_plain: &[u8],
    format: Format,
    recipients: Vec<Recipient>,
) -> Result<Vec<u8>> {
    let previous: BTreeMap<Path, (String, Scalar)> = opened
        .values
        .into_iter()
        .filter_map(|(p, t, v)| Some((p, (t, v?))))
        .collect();
    let doc = parse(format, new_plain)?;
    let old_mac = opened.meta.mac.clone();
    let meta = Meta {
        recipients,
        ..opened.meta
    };
    seal_doc(doc, format, &opened.key, meta, &previous, Some(&old_mac))
}

fn plaintext_doc(opened: &mut Opened) -> Result<()> {
    for (path, text, plain) in &opened.values {
        opened.doc.set(
            path,
            plain.clone().unwrap_or_else(|| Scalar::Str(text.clone())),
        )?;
    }
    opened.doc.set_meta(None);
    Ok(())
}

fn rekey(
    opened: Opened,
    format: Format,
    key: &DataKey,
    recipients: Vec<Recipient>,
) -> Result<Vec<u8>> {
    let Opened {
        meta,
        mut doc,
        values,
        ..
    } = opened;
    for (path, text, plain) in &values {
        doc.set(
            path,
            plain.clone().unwrap_or_else(|| Scalar::Str(text.clone())),
        )?;
    }
    doc.set_meta(None);
    seal_doc(
        doc,
        format,
        key,
        Meta {
            version: Meta::CURRENT_VERSION,
            recipients,
            ..meta
        },
        &BTreeMap::new(),
        None,
    )
}

fn users_of(meta: &Meta) -> Vec<UserPublicKey> {
    meta.recipients
        .iter()
        .filter_map(Recipient::user_key)
        .collect()
}

/// New data key, every value re-encrypted, same recipients (vault wrap moves to the current
/// epoch of this device's vault).
///
/// # Errors
/// As [`decrypt`], [`Error::UnauthenticatedRecipients`] for V1, or
/// [`Error::RecipientVaultMismatch`] when retaining a different vault.
pub fn rotate(bytes: &[u8], format: Format, ring: &dyn KeyRing) -> Result<Vec<u8>> {
    crate::operation_log::run("rotate", format, || {
        let opened = open_file(bytes, format, ring)?;
        crate::integrity::require_retained_roster(&opened.meta, ring)?;
        let has_vault = opened.meta.recipients.iter().any(|r| r.kind == VAULT);
        let key = DataKey::generate()?;
        let recipients = wrap(
            &key,
            &opened.meta.file_id,
            has_vault,
            &users_of(&opened.meta),
            ring,
        )?;
        rekey(opened, format, &key, recipients)
    })
}

/// New data key and re-encrypted values, keeping the file identity and literal references.
/// Only the caller-supplied recipients receive the new key; the source roster is not trusted.
/// Callers must authorize the complete output roster independently of file metadata.
///
/// # Errors
/// As [`decrypt`], or failure to wrap for the supplied recipients.
pub fn rotate_for_recipients(
    bytes: &[u8],
    format: Format,
    recipients: &Recipients,
    ring: &dyn KeyRing,
) -> Result<Vec<u8>> {
    crate::operation_log::run("rotate", format, || {
        let opened = open_file(bytes, format, ring)?;
        let key = DataKey::generate()?;
        let wrapped = wrap(
            &key,
            &opened.meta.file_id,
            recipients.vault,
            &recipients.users,
            ring,
        )?;
        rekey(opened, format, &key, wrapped)
    })
}

/// Add / remove user recipients (by hex fingerprint) and move the vault wrap to the current
/// key epoch. Values and their ciphertext are unchanged.
///
/// # Errors
/// As [`decrypt`], [`Error::UnauthenticatedRecipients`] for V1, or
/// [`Error::RecipientVaultMismatch`] when retaining a different vault.
pub fn update_keys(
    bytes: &[u8],
    format: Format,
    add: &[UserPublicKey],
    remove: &[String],
    ring: &dyn KeyRing,
) -> Result<Vec<u8>> {
    crate::operation_log::run("update_keys", format, || {
        let mut opened = open_file(bytes, format, ring)?;
        crate::integrity::require_retained_roster(&opened.meta, ring)?;
        let has_vault = opened.meta.recipients.iter().any(|r| r.kind == VAULT);
        let mut users: Vec<UserPublicKey> = users_of(&opened.meta)
            .into_iter()
            .filter(|u| {
                !remove
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(&hex(&u.fingerprint())))
            })
            .collect();
        users.extend(add.iter().cloned());
        let recipients = wrap(&opened.key, &opened.meta.file_id, has_vault, &users, ring)?;
        let previous: BTreeMap<Path, (String, Scalar)> = opened
            .values
            .iter()
            .filter_map(|(p, t, v)| Some((p.clone(), (t.clone(), v.clone()?))))
            .collect();
        plaintext_doc(&mut opened)?;
        let old_mac = opened.meta.mac.clone();
        let meta = Meta {
            recipients,
            ..opened.meta
        };
        seal_doc(
            opened.doc,
            format,
            &opened.key,
            meta,
            &previous,
            Some(&old_mac),
        )
    })
}

/// Top-level scalar values as `(name, value)` for `exec-env`; references resolved.
///
/// # Errors
/// As [`decrypt`]; [`Error::Reference`].
pub fn env_values(
    bytes: &[u8],
    format: Format,
    ring: &dyn KeyRing,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    env_values_with_resolution(bytes, format, ring, true)
}

/// Top-level scalar environment values, with explicit reference-read permission.
/// With `resolve` false, references remain literal and [`KeyRing::resolve`] is never called.
///
/// # Errors
/// As [`env_values`].
pub fn env_values_with_resolution(
    bytes: &[u8],
    format: Format,
    ring: &dyn KeyRing,
    resolve: bool,
) -> Result<Vec<(String, Zeroizing<String>)>> {
    crate::operation_log::run("env_values", format, || {
        let opened = open_file(bytes, format, ring)?;
        opened
            .values
            .into_iter()
            .filter_map(|(path, text, plain)| match path.as_slice() {
                [Segment::Key(name)] => Some((name.clone(), text, plain)),
                _ => None,
            })
            .map(|(name, text, plain)| {
                let value = match plain {
                    Some(v) => {
                        Zeroizing::new(v.text().ok_or_else(|| Error::Unsupported(name.clone()))?)
                    }
                    None if resolve => ring.resolve(&text)?,
                    None => Zeroizing::new(text),
                };
                Ok((name, value))
            })
            .collect()
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod roster_tests;
