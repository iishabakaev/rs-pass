//! Item ⇄ signed [`Record`]: tier encryption and device signatures
//! (`docs/tech/crypto.md` § Key wrap, § Signatures).

use rs_pass_crypto::{
    Aad, IndexKey, ItemKey, Purpose, Revision, Signature, SigningKey, SymmetricKey, VaultKey,
    VerifyingKey, seal, wrap_key,
};
use rs_pass_model::{DeviceId, Hlc, IndexTier, ItemId, Record, VaultId};
use rs_pass_sync_proto::ItemState;
pub(crate) use rs_pass_sync_proto::sealed_record::record_revision;
use rs_pass_sync_proto::sealed_record::{RecordChunks, open_index, open_state};

use crate::{Error, Result};

/// Record plus its author's signature over `Record::to_cbor()`.
#[derive(Debug, Clone)]
pub(crate) struct SignedRecord {
    pub(crate) record: Record,
    pub(crate) signature: Signature,
}

/// Keys needed to read and write records of one vault.
#[derive(Debug)]
pub(crate) struct RecordKeys {
    pub(crate) vault: VaultKey,
    pub(crate) index: IndexKey,
    pub(crate) device: SigningKey,
    /// User keyset: signs the join file, device certificates and revocations.
    pub(crate) user: rs_pass_crypto::UserKeyset,
    /// Keys of earlier key epochs, newest first: decrypt records sealed before a rotation.
    pub(crate) retired: Vec<Retired>,
}

/// Vault and index key of one earlier epoch.
#[derive(Debug)]
pub(crate) struct Retired {
    pub(crate) epoch: u32,
    pub(crate) vault: VaultKey,
    pub(crate) index: IndexKey,
}

impl RecordKeys {
    /// Current keys first, then retired ones, newest first.
    fn epochs(&self) -> impl Iterator<Item = (&VaultKey, &IndexKey)> + Clone {
        std::iter::once((&self.vault, &self.index))
            .chain(self.retired.iter().map(|r| (&r.vault, &r.index)))
    }
}

/// Author identity of new records.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Author {
    pub(crate) vault: VaultId,
    pub(crate) device: DeviceId,
}

/// Login kept out of locked suggestions ([`rs_pass_model::Login::hide_while_locked`]).
fn hidden_while_locked(item: &rs_pass_model::Item) -> bool {
    matches!(&item.kind, rs_pass_model::ItemKind::Login(l) if l.hide_while_locked)
}

/// The revision a record's ciphertexts are bound to (`crypto.md` § AAD).
pub(crate) fn revision(hlc: Hlc, device: DeviceId) -> Revision {
    Revision {
        wall_ms: hlc.wall_ms(),
        counter: hlc.counter(),
        device: *device.as_bytes(),
    }
}

/// Check the signatures of stored records in batches, one per thread (`crypto.md`
/// § Signatures). Each passed a single check when it arrived; this catches rows changed in
/// the file since.
///
/// # Errors
/// [`Error::Integrity`] naming a record whose author is unknown or whose signature fails.
pub(crate) fn verify_stored<'a>(
    records: &[SignedRecord],
    author: impl Fn(&SignedRecord) -> Option<&'a VerifyingKey> + Sync,
) -> Result<()> {
    crate::parallel::chunks(records, |chunk| verify_batch(chunk, &author)).map(drop)
}

fn verify_batch<'a>(
    records: &[SignedRecord],
    author: &impl Fn(&SignedRecord) -> Option<&'a VerifyingKey>,
) -> Result<()> {
    let mut bodies = Vec::with_capacity(records.len());
    let mut keys = Vec::with_capacity(records.len());
    for signed in records {
        keys.push(*author(signed).ok_or(Error::Integrity(signed.record.id))?);
        bodies.push(signed.record.to_cbor()?);
    }
    let items: Vec<_> = records
        .iter()
        .zip(&keys)
        .zip(&bodies)
        .map(|((s, k), b)| (*k, Purpose::Record, b.as_slice(), s.signature))
        .collect();
    if rs_pass_crypto::verify_batch(&items).is_ok() {
        return Ok(());
    }
    for (signed, key) in records.iter().zip(&keys) {
        signed.verify(key)?;
    }
    // The batch failed but every single check passed: refuse rather than guess.
    Err(Error::Format)
}

/// Seal the shared record format before the caller applies its signature envelope.
pub(crate) fn seal_record(
    vault_key: &VaultKey,
    index_key: &IndexKey,
    author: Author,
    hlc: Hlc,
    state: &ItemState,
) -> Result<Record> {
    let item = &state.item;
    let (v, i) = (author.vault.as_bytes(), item.id.as_bytes());
    let rev = revision(hlc, author.device);
    let index = item.index_tier();
    let item_key = ItemKey::generate()?;
    let record = Record {
        id: item.id,
        vault_id: author.vault,
        hlc,
        device: author.device,
        deleted: false,
        item_key: wrap_key(vault_key, &item_key, &Aad::item_key(v, i, &rev))?,
        index: if hidden_while_locked(item) {
            seal(&item_key, &index.to_cbor()?, &Aad::item_index(v, i, &rev))?
        } else {
            seal(index_key, &index.to_cbor()?, &Aad::item_index(v, i, &rev))?
        },
        secret: if item.attachments.is_empty() {
            seal(&item_key, &state.to_cbor()?, &Aad::item_secret(v, i, &rev))?
        } else {
            RecordChunks {
                vault: author.vault,
                item: item.id,
                revision: &rev,
            }
            .seal(&item_key, &state.to_cbor()?)
            .map_err(|error| match error {
                rs_pass_sync_proto::Error::Format { .. } => Error::AttachmentRecordLimit,
                rs_pass_sync_proto::Error::Crypto(error) => Error::Crypto(error),
                other => other.into(),
            })?
        },
    };
    // Leaves room for the log header, signature and CBOR framing.
    if !item.attachments.is_empty() && minicbor::len(&record) > 15 * 1024 * 1024 {
        return Err(Error::AttachmentRecordLimit);
    }
    Ok(record)
}

impl SignedRecord {
    /// Encrypt both tiers under a fresh item key and sign. Secret tier = item + field clocks.
    pub(crate) fn seal(
        keys: &RecordKeys,
        author: Author,
        hlc: Hlc,
        state: &ItemState,
    ) -> Result<Self> {
        Self::seal_as(keys, author, hlc, state, &keys.device)
    }

    pub(crate) fn seal_as(
        keys: &RecordKeys,
        author: Author,
        hlc: Hlc,
        state: &ItemState,
        signing: &SigningKey,
    ) -> Result<Self> {
        let record = seal_record(&keys.vault, &keys.index, author, hlc, state)?;
        Self::sign(signing, record)
    }

    /// Purged item: no ciphertexts, kept so other devices learn of the purge.
    pub(crate) fn tombstone(
        keys: &RecordKeys,
        author: Author,
        hlc: Hlc,
        id: ItemId,
    ) -> Result<Self> {
        let record = Record {
            id,
            vault_id: author.vault,
            hlc,
            device: author.device,
            deleted: true,
            item_key: Vec::new(),
            index: Vec::new(),
            secret: Vec::new(),
        };
        Self::sign(&keys.device, record)
    }

    fn sign(device: &SigningKey, record: Record) -> Result<Self> {
        let signature = device.sign(Purpose::Record, &record.to_cbor()?);
        Ok(Self { record, signature })
    }

    /// Check the signature; only then may the record be decrypted or trusted.
    pub(crate) fn verify(&self, author: &VerifyingKey) -> Result<()> {
        author
            .verify(Purpose::Record, &self.record.to_cbor()?, &self.signature)
            .map_err(|_| Error::Integrity(self.record.id))
    }

    pub(crate) fn open_index(&self, keys: &RecordKeys) -> Result<IndexTier> {
        open_index(&self.record, keys.epochs()).map_err(|error| match error {
            rs_pass_sync_proto::Error::Model(error) => error.into(),
            _ => Error::Integrity(self.record.id),
        })
    }

    pub(crate) fn open_state(&self, keys: &RecordKeys, index: &IndexTier) -> Result<ItemState> {
        open_state(&self.record, index, keys.epochs().map(|(vault, _)| vault)).map_err(|error| {
            match error {
                rs_pass_sync_proto::Error::NewerFormat(_) => Error::NewerFormat,
                _ => Error::Integrity(self.record.id),
            }
        })
    }

    pub(crate) fn open_item(
        &self,
        keys: &RecordKeys,
        index: &IndexTier,
    ) -> Result<rs_pass_model::Item> {
        Ok(self.open_state(keys, index)?.item)
    }

    pub(crate) fn to_proto(&self) -> rs_pass_sync_proto::SignedRecord {
        rs_pass_sync_proto::SignedRecord {
            record: self.record.clone(),
            signature: self.signature,
        }
    }

    pub(crate) fn from_proto(signed: rs_pass_sync_proto::SignedRecord) -> Self {
        Self {
            record: signed.record,
            signature: signed.signature,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rs_pass_crypto::{IndexKey, SigningKey, SymmetricKey, VaultKey};
    use rs_pass_model::{DeviceId, Hlc, ItemId, ItemKind, Record, UrlRule, VaultId};
    use rs_pass_sync_proto::{ItemState, Stamp};

    use super::{Author, SignedRecord, open_index, open_state, seal_record};
    use crate::store::Store;

    #[test]
    fn hidden_index_and_chunked_state_stay_bound_to_the_revision() -> crate::Result<()> {
        let mut item = crate::new_login("https://example.test", "", "", None, UrlRule::Exact)
            .ok_or(crate::Error::Format)?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(crate::Error::Format);
        };
        login.hide_while_locked = true;
        let bytes = vec![42; 128 * 1024 + 1];
        item.attachments.add_bytes("two.bin", &bytes)?;
        let vault = VaultKey::generate()?;
        let index = IndexKey::generate()?;
        let author = Author {
            vault: item.vault_id,
            device: DeviceId::new_random(),
        };
        let hlc = Hlc::new(1, 2);
        let state = ItemState::new(
            item,
            Stamp {
                hlc,
                device: author.device,
            },
        );
        let mut record = seal_record(&vault, &index, author, hlc, &state)?;
        assert!(open_index(&record, [(&VaultKey::generate()?, &index)].into_iter()).is_err());
        let hidden = open_index(&record, [(&vault, &IndexKey::generate()?)].into_iter())?;
        let opened = open_state(&record, &hidden, [&vault].into_iter())?;
        assert!(
            opened
                .item
                .attachments
                .get("two.bin")
                .is_some_and(|b| b.expose() == bytes)
        );
        record.hlc = Hlc::new(1, 3);
        assert!(open_index(&record, [(&vault, &index)].into_iter()).is_err());
        assert!(open_state(&record, &hidden, [&vault].into_iter()).is_err());
        Ok(())
    }

    fn record() -> impl Strategy<Value = Record> {
        (
            any::<[u8; 16]>(),
            any::<(u32, u32)>(),
            any::<bool>(),
            proptest::collection::vec(any::<u8>(), 0..80),
            proptest::collection::vec(any::<u8>(), 0..80),
            proptest::collection::vec(any::<u8>(), 0..80),
        )
            .prop_map(
                |(id, (wall, counter), deleted, item_key, index, secret)| Record {
                    id: ItemId::from_bytes(id),
                    vault_id: VaultId::from_bytes([7; 16]),
                    hlc: Hlc::new(wall.into(), counter),
                    device: DeviceId::from_bytes([9; 16]),
                    deleted,
                    item_key,
                    index,
                    secret,
                },
            )
    }

    proptest! {
        #[test]
        fn record_survives_store_round_trip_and_verifies(record in record()) {
            let dir = tempfile::tempdir()?;
            let store = Store::create(&dir.path().join("v"))?;
            let key = SigningKey::generate()?;
            let signed = SignedRecord::sign(&key, record.clone())?;
            store.insert(&signed)?;
            let back = store.item(record.vault_id, record.id)?;
            prop_assert_eq!(back.len(), 1);
            let back = &back[0];
            prop_assert_eq!(&back.record, &record);
            prop_assert!(back.verify(&key.verifying_key()).is_ok());
        }
    }
}
