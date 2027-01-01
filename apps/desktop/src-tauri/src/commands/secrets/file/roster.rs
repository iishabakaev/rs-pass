//! Validate a source snapshot against independently authorized recipients.

use std::collections::BTreeSet;

use rs_pass_crypto::UserPublicKey;
use rs_pass_devsecrets::{Error, Format, RecipientInfo};
use rs_pass_model::VaultId;

pub(super) fn validate(
    bytes: &[u8],
    format: Format,
    selected: VaultId,
    users: &[UserPublicKey],
) -> rs_pass_devsecrets::Result<()> {
    let expected: BTreeSet<_> = users.iter().map(super::replacement::fingerprint).collect();
    let mut seen = BTreeSet::new();
    let mut vault_seen = false;
    for recipient in rs_pass_devsecrets::recipients(bytes, format)? {
        match recipient {
            RecipientInfo::Vault { vault, .. } if vault == selected && !vault_seen => {
                vault_seen = true;
            }
            RecipientInfo::User { fingerprint } => {
                if !expected.contains(&fingerprint) || !seen.insert(fingerprint) {
                    return Err(Error::NoRecipient);
                }
            }
            RecipientInfo::Vault { .. } => return Err(Error::NoRecipient),
        }
    }
    if !vault_seen || seen != expected || expected.len() != users.len() {
        return Err(Error::NoRecipient);
    }
    Ok(())
}
