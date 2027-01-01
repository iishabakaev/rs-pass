//! Reuse by keyed hash: HMAC-SHA256 under a random per-run key, so the grouping table holds
//! no password and nothing comparable across runs or devices.

use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit, Mac};
use rs_pass_model::{Item, ItemId};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result, passwords};

pub(crate) fn groups(items: &[Item]) -> Result<Vec<Vec<ItemId>>> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| Error::Rng)?;
    let mut by_digest: BTreeMap<[u8; 32], Vec<ItemId>> = BTreeMap::new();
    for (item, password) in passwords(items) {
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).map_err(|_| Error::Rng)?;
        mac.update(password.expose().as_bytes());
        by_digest
            .entry(mac.finalize().into_bytes().into())
            .or_default()
            .push(item.id);
    }
    Ok(by_digest
        .into_values()
        .filter(|ids| ids.len() > 1)
        .collect())
}
