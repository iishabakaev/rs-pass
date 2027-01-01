//! Encrypted HOTP authority and counter high-water marks, carried in item state.

use std::collections::BTreeMap;

use minicbor::{CborLen, Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, VerifyingKey};
use rs_pass_model::{CustomFieldId, DeviceId, ItemId, VaultId};
use sha2::{Digest as _, Sha256};

/// Stable scope of one HOTP field. A legacy custom field has no UUID.
#[derive(Debug, Clone, Copy)]
pub enum CounterSource {
    Builtin,
    Custom(CustomFieldId),
    LegacyCustom,
}

impl CounterSource {
    fn fingerprint(self, seed: &[u8; 32]) -> [u8; 32] {
        let input = Sha256::new().chain_update(seed);
        match self {
            Self::Builtin => input.chain_update([0]),
            Self::Custom(id) => input.chain_update([1]).chain_update(id.as_bytes()),
            Self::LegacyCustom => input.chain_update([2]),
        }
        .finalize()
        .into()
    }

    fn custom_max(seed: &[u8; 32]) -> [u8; 32] {
        Sha256::new()
            .chain_update(seed)
            .chain_update([3])
            .finalize()
            .into()
    }
}

#[derive(Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(array)]
struct Transfer {
    #[n(0)]
    destination: DeviceId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

/// One chain rooted in the item's creation device. A conflicting chain is permanently
/// unusable. Counter floors survive edits to the URI and keep pace with the chain.
#[derive(Clone, Default, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct HotpState {
    #[n(0)]
    transfers: Vec<Transfer>,
    #[n(1)]
    floors: BTreeMap<[u8; 32], u64>,
    #[n(2)]
    conflicted: bool,
}

impl std::fmt::Debug for HotpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HotpState").finish_non_exhaustive()
    }
}

impl HotpState {
    /// Validate the entire transfer chain against certified device keys. The item and
    /// vault binding prevents replay into a different item or vault.
    #[must_use]
    pub fn authority(
        &self,
        vault: VaultId,
        item: ItemId,
        origin: DeviceId,
        key_for: impl Fn(DeviceId) -> Option<VerifyingKey>,
    ) -> Option<DeviceId> {
        if self.conflicted {
            return None;
        }
        let (mut owner, mut previous) = (origin, [0; 64]);
        for transfer in &self.transfers {
            let key = key_for(owner)?;
            let body = message(vault, item, &previous, transfer.destination);
            let signature = Signature::from_bytes(&transfer.signature);
            key.verify(Purpose::HotpTransfer, &body, &signature).ok()?;
            owner = transfer.destination;
            previous = transfer.signature;
        }
        Some(owner)
    }

    /// Append a surrender signed with the current authority's key. The caller checks
    /// authority and commits this state before the destination can receive it.
    pub fn transfer(
        &mut self,
        vault: VaultId,
        item: ItemId,
        destination: DeviceId,
        key: &SigningKey,
    ) {
        let previous = self.transfers.last().map_or([0; 64], |t| t.signature);
        let body = message(vault, item, &previous, destination);
        let signature = key.sign(Purpose::HotpTransfer, &body).to_bytes();
        self.transfers.push(Transfer {
            destination,
            signature,
        });
    }

    #[must_use]
    pub fn floor(&self, source: CounterSource, seed: &[u8; 32]) -> u64 {
        let stored = |key: CounterSource| {
            self.floors
                .get(&key.fingerprint(seed))
                .copied()
                .unwrap_or_default()
        };
        let floor = stored(source);
        match source {
            CounterSource::Builtin => floor,
            // Ordinary edits can give a legacy field a UUID. History restores can also
            // remove a UUID. Use the seed as a fallback when the stable ID is missing.
            CounterSource::Custom(_) => floor.max(stored(CounterSource::LegacyCustom)),
            CounterSource::LegacyCustom => floor.max(
                self.floors
                    .get(&CounterSource::custom_max(seed))
                    .copied()
                    .unwrap_or_default(),
            ),
        }
    }

    pub fn advance(&mut self, source: CounterSource, seed: &[u8; 32], next: u64) {
        self.advance_floor(source.fingerprint(seed), next);
        if matches!(source, CounterSource::Custom(_)) {
            self.advance_floor(CounterSource::custom_max(seed), next);
        }
    }

    fn advance_floor(&mut self, key: [u8; 32], next: u64) {
        self.floors
            .entry(key)
            .and_modify(|counter| *counter = (*counter).max(next))
            .or_insert(next);
    }

    pub(crate) fn merge(&self, other: &Self) -> Self {
        if self.conflicted || other.conflicted {
            return Self {
                conflicted: true,
                ..Self::default()
            };
        }
        let mut merged = if self.transfers.starts_with(&other.transfers) {
            self.clone()
        } else if other.transfers.starts_with(&self.transfers) {
            other.clone()
        } else {
            return Self {
                conflicted: true,
                ..Self::default()
            };
        };
        for (key, counter) in self.floors.iter().chain(&other.floors) {
            merged.advance_floor(*key, *counter);
        }
        merged
    }

    pub(crate) fn rehome(&mut self) {
        self.transfers.clear();
    }
}

fn message(vault: VaultId, item: ItemId, previous: &[u8; 64], destination: DeviceId) -> [u8; 112] {
    let mut message = [0; 112];
    message[..16].copy_from_slice(vault.as_bytes());
    message[16..32].copy_from_slice(item.as_bytes());
    message[32..96].copy_from_slice(previous);
    message[96..].copy_from_slice(destination.as_bytes());
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_proof_rejects_replay_to_a_different_item_and_conflicting_grants()
    -> rs_pass_crypto::Result<()> {
        let vault = VaultId::new_random();
        let item = ItemId::new_random();
        let a = DeviceId::new_random();
        let b = DeviceId::new_random();
        let c = DeviceId::new_random();
        let a_key = SigningKey::generate()?;
        let b_key = SigningKey::generate()?;
        let keys = |id| {
            if id == a {
                Some(a_key.verifying_key())
            } else if id == b {
                Some(b_key.verifying_key())
            } else {
                None
            }
        };
        let mut to_b = HotpState::default();
        to_b.advance(CounterSource::Builtin, &[1; 32], 7);
        to_b.transfer(vault, item, b, &a_key);
        let mut to_c = to_b.clone();
        to_c.transfer(vault, item, c, &b_key);
        assert_eq!(to_c.merge(&to_b).authority(vault, item, a, keys), Some(c));
        assert_eq!(to_c.authority(vault, ItemId::new_random(), a, keys), None);
        assert_eq!(to_c.authority(VaultId::new_random(), item, a, keys), None);
        let mut fork = HotpState::default();
        fork.transfer(vault, item, c, &a_key);
        assert_eq!(
            to_c.merge(&fork)
                .merge(&to_b)
                .authority(vault, item, a, keys),
            None
        );
        assert_eq!(to_c.floor(CounterSource::Builtin, &[1; 32]), 7);
        Ok(())
    }
}
