//! Open shared record ciphertext after the caller verifies the original signature.

mod chunks;

pub use chunks::RecordChunks;
use rs_pass_crypto::{Aad, IndexKey, ItemKey, Revision, VaultKey, open, unwrap_key};
use rs_pass_model::{IndexTier, Record};
use secrecy::ExposeSecret as _;

use crate::{Error, ItemState, Result};

/// Revision used as authenticated data when sealing a shared record.
#[must_use]
pub fn record_revision(record: &Record) -> Revision {
    Revision {
        wall_ms: record.hlc.wall_ms(),
        counter: record.hlc.counter(),
        device: *record.device.as_bytes(),
    }
}

fn item_key<'a>(
    record: &Record,
    revision: &Revision,
    mut vault_keys: impl Iterator<Item = &'a VaultKey>,
) -> Option<ItemKey> {
    let aad = Aad::item_key(record.vault_id.as_bytes(), record.id.as_bytes(), revision);
    vault_keys.find_map(|key| unwrap_key(key, &record.item_key, &aad).ok())
}

/// Open the shared index, including the variant hidden from the locked index.
///
/// # Errors
/// Unknown key, invalid ciphertext or invalid index.
pub fn open_index<'a>(
    record: &Record,
    mut keys: impl Iterator<Item = (&'a VaultKey, &'a IndexKey)> + Clone,
) -> Result<IndexTier> {
    let revision = record_revision(record);
    let aad = Aad::item_index(record.vault_id.as_bytes(), record.id.as_bytes(), &revision);
    let plain = keys
        .clone()
        .find_map(|(_, key)| open(key, &record.index, &aad).ok())
        .or_else(|| {
            let item_key = item_key(record, &revision, keys.by_ref().map(|(vault, _)| vault))?;
            open(&item_key, &record.index, &aad).ok()
        })
        .ok_or(Error::Signature)?;
    let index = IndexTier::from_cbor(plain.expose_secret())?;
    if index.id != record.id {
        return Err(Error::Signature);
    }
    Ok(index)
}

/// Open item state and field clocks using the applicable vault key epoch.
///
/// # Errors
/// Unknown key, invalid ciphertext or invalid item state.
pub fn open_state<'a>(
    record: &Record,
    index: &IndexTier,
    keys: impl Iterator<Item = &'a VaultKey>,
) -> Result<ItemState> {
    let revision = record_revision(record);
    let key = item_key(record, &revision, keys).ok_or(Error::Signature)?;
    if record.secret.first().is_some_and(|v| *v > chunks::VERSION) {
        return Err(Error::NewerFormat("record"));
    }
    let chunked = record.secret.first() == Some(&chunks::VERSION);
    let state = if chunked {
        let plain = RecordChunks {
            vault: record.vault_id,
            item: record.id,
            revision: &revision,
        }
        .open(&key, &record.secret)?;
        ItemState::from_cbor(&plain, index)?
    } else {
        let aad = Aad::item_secret(record.vault_id.as_bytes(), record.id.as_bytes(), &revision);
        let plain = open(&key, &record.secret, &aad)?;
        ItemState::from_cbor(plain.expose_secret(), index)?
    };
    if state.item.vault_id != record.vault_id || chunked == state.item.attachments.is_empty() {
        return Err(Error::Signature);
    }
    Ok(state)
}
