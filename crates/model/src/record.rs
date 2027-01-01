use minicbor::{CborLen, Decode, Encode};

use crate::{DeviceId, Hlc, ItemId, Result, VaultId};

/// Stored and synced unit: plaintext metadata plus ciphertexts
/// (`docs/tech/sync.md` § Records). Signature added by `sync-proto`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Record {
    #[n(0)]
    pub id: ItemId,
    #[n(1)]
    pub vault_id: VaultId,
    #[n(2)]
    pub hlc: Hlc,
    #[n(3)]
    pub device: DeviceId,
    /// Tombstone: purged item, ciphertexts empty.
    #[n(4)]
    pub deleted: bool,
    /// Item key wrapped by vault key.
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    pub item_key: Vec<u8>,
    /// Under index key, or item key if the item opted out of locked suggestions.
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    pub index: Vec<u8>,
    #[n(7)]
    #[cbor(with = "minicbor::bytes")]
    pub secret: Vec<u8>,
}

impl Record {
    /// # Errors
    /// [`crate::Error::Encode`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        crate::tier::encode(self, "record").map(|b| b.to_vec())
    }

    /// # Errors
    /// [`crate::Error::Decode`] on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        minicbor::decode(bytes).map_err(|e| crate::Error::Decode {
            what: "record",
            reason: e.to_string(),
        })
    }
}
