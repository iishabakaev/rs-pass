//! The extra vaults and certificate acknowledgements carried inside an approved own-device offer.

use std::{collections::HashSet, path::Path};

use minicbor::{Decode, Decoder, Encode, Encoder};
use rs_pass_model::VaultId;
use rs_pass_sync_p2p::PeerAddr;
use rs_pass_sync_proto::JoinInfo;
use zeroize::Zeroizing;

use super::P2pSettings;
use crate::{Error, Result, Vault, header::Header};

const BUNDLE: &[u8] = b"rspair-account1\0";
const RECEIPT: &[u8] = b"rspair-certs1\0";
const MAX_PACKAGE: usize = 64 * 1024 * 1024 - 1024;
// Bound the number of fixed-size device certificates before any vault is installed.
const MAX_VAULTS: usize = 1024;
const MAX_CERTS: usize = 256 * 1024 - 1024;

#[derive(Encode, Decode)]
#[cbor(map)]
pub struct PairingVault {
    #[n(0)]
    id: VaultId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    join: Vec<u8>,
    #[n(2)]
    endpoint: PeerAddr,
}

impl std::fmt::Debug for PairingVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingVault")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// This account may pair its own devices to this direct vault.
    ///
    /// # Errors
    /// Storage and membership decoding errors.
    pub fn eligible_for_device_pairing(&self) -> Result<bool> {
        Ok(self.archived_to()?.is_none()
            && self.sync_p2p()?.is_some()
            && self.roster()?.is_none_or(|r| {
                r.genesis_user == self.header.user_id()
                    && r.active(&self.header.user_id()).is_some()
            }))
    }

    pub(super) fn reconnect_own_join(
        &mut self,
        id: VaultId,
        bytes: &[u8],
        peer: PeerAddr,
    ) -> Result<()> {
        if self.id() != id || !self.eligible_for_device_pairing()? {
            return Err(Error::FolderMismatch);
        }
        let join = JoinInfo::from_cbor(bytes)?;
        if join.user_id != self.header.user_id() {
            return Err(Error::NotMember);
        }
        Header::join_with_kek(&join, id, self.kek())?;
        self.add_p2p_peer(peer)
    }
}

impl PairingVault {
    #[must_use]
    pub fn id(&self) -> VaultId {
        self.id
    }

    /// Make the signed snapshot for a second direct vault of the same account.
    ///
    /// # Errors
    /// An unattached vault, a different endpoint, a member vault or storage error.
    pub fn for_endpoint(vault: &Vault, endpoint: PeerAddr) -> Result<Self> {
        if vault.sync_p2p()?.is_none() {
            return Err(Error::NotAttached);
        }
        if vault.p2p_id() != endpoint.id {
            return Err(Error::FolderMismatch);
        }
        if !vault.eligible_for_device_pairing()? {
            return Err(Error::NotOwner);
        }
        Ok(Self {
            id: vault.id(),
            join: vault.current_join()?.to_cbor()?,
            endpoint,
        })
    }

    /// Resume an interrupted group join using this device's existing certificate.
    ///
    /// # Errors
    /// A different vault, a detached vault, or join material that fails authentication.
    pub fn reconnect(&self, vault: &mut Vault) -> Result<()> {
        vault.reconnect_own_join(self.id, &self.join, self.endpoint.clone())
    }

    /// Install alongside an unlocked account, using its process-held key.
    ///
    /// # Errors
    /// An existing file, a foreign account, an invalid signed join file, or storage errors.
    pub fn install(&self, account: &Vault, path: &Path) -> Result<Vault> {
        if path.try_exists().unwrap_or(true) {
            return Err(Error::Exists(path.to_path_buf()));
        }
        let join = JoinInfo::from_cbor(&self.join)?;
        if join.user_id != account.header.user_id() {
            return Err(Error::NotMember);
        }
        let header = Header::join_with_kek(&join, self.id, account.kek())?;
        let settings = P2pSettings {
            relay: self.endpoint.relay.clone(),
            mdns: false,
        };
        Vault::create_p2p(
            header,
            &join,
            &self.join,
            self.endpoint.clone(),
            path,
            &settings,
        )
    }
}

pub struct AccountPairing<'a> {
    pub primary: &'a [u8],
    pub additional: Vec<PairingVault>,
}

impl std::fmt::Debug for AccountPairing<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountPairing")
            .field("additional_vault_count", &self.additional.len())
            .finish_non_exhaustive()
    }
}

impl<'a> AccountPairing<'a> {
    /// Preserve single-vault wire bytes. A group has a version marker and carries the
    /// existing Secret Key package once, after all the public join material.
    ///
    /// # Errors
    /// Duplicated vault IDs or a group too large for the pairing channel.
    pub fn encode(
        primary_id: VaultId,
        primary: Zeroizing<Vec<u8>>,
        additional: &[PairingVault],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if additional.is_empty() {
            return Ok(primary);
        }
        if additional.len() >= MAX_VAULTS {
            return Err(Error::Format);
        }
        unique(primary_id, additional.iter().map(PairingVault::id))?;
        let mut bytes = Zeroizing::new(BUNDLE.to_vec());
        let mut codec = Encoder::new(&mut *bytes);
        codec
            .array(2)
            .and_then(|e| e.array(additional.len() as u64))
            .map_err(|_| Error::Format)?;
        for vault in additional {
            codec.encode(vault).map_err(|_| Error::Format)?;
            if codec.writer().len() > MAX_PACKAGE {
                return Err(Error::Format);
            }
        }
        if codec
            .writer()
            .len()
            .saturating_add(primary.len())
            .saturating_add(9)
            > MAX_PACKAGE
        {
            return Err(Error::Format);
        }
        codec.bytes(&primary).map_err(|_| Error::Format)?;
        Ok(bytes)
    }

    /// Read one confirmed own-device package. Legacy single-vault packages pass through.
    ///
    /// # Errors
    /// Malformed, oversized or repeated entries.
    pub fn decode(primary_id: VaultId, bytes: &'a [u8]) -> Result<Self> {
        let Some(body) = bytes.strip_prefix(BUNDLE) else {
            return Ok(Self {
                primary: bytes,
                additional: Vec::new(),
            });
        };
        let mut d = Decoder::new(body);
        if bytes.len() > MAX_PACKAGE || d.array().ok() != Some(Some(2)) {
            return Err(Error::Format);
        }
        let vaults = d.array_iter::<PairingVault>().map_err(|_| Error::Format)?;
        let mut keys = HashSet::from([primary_id]);
        let mut additional = Vec::new();
        for entry in vaults {
            let vault = entry.map_err(|_| Error::Format)?;
            if keys.len() >= MAX_VAULTS || !keys.insert(vault.id) {
                return Err(Error::Format);
            }
            additional.push(vault);
        }
        let primary = d.bytes().map_err(|_| Error::Format)?;
        if additional.is_empty() || d.position() != body.len() {
            return Err(Error::Format);
        }
        Ok(Self {
            primary,
            additional,
        })
    }
}

fn unique(primary: VaultId, ids: impl Iterator<Item = VaultId>) -> Result<()> {
    let mut keys = HashSet::from([primary]);
    for id in ids {
        if !keys.insert(id) {
            return Err(Error::Format);
        }
    }
    Ok(())
}

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct PairedCertificate {
    #[n(0)]
    pub id: VaultId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub cert: Vec<u8>,
}

impl PairedCertificate {
    /// # Errors
    /// The local vault's certificate cannot be read.
    pub fn of(vault: &Vault) -> Result<Self> {
        Ok(Self {
            id: vault.id(),
            cert: vault.own_cert_cbor()?,
        })
    }

    /// Return one raw certificate to an old peer, or a bound list for a group offer.
    ///
    /// # Errors
    /// Empty or oversized receipt.
    pub fn encode(mut certificates: Vec<Self>, group: bool) -> Result<Vec<u8>> {
        if !group {
            return match certificates.pop() {
                Some(one) if certificates.is_empty() => Ok(one.cert),
                _ => Err(Error::Format),
            };
        }
        let mut out = RECEIPT.to_vec();
        minicbor::encode(&certificates, &mut out).map_err(|_| Error::Format)?;
        if certificates.is_empty() || out.len() > MAX_CERTS {
            return Err(Error::Format);
        }
        Ok(out)
    }

    /// Admit only certificate IDs named by this particular offer. A recipient can skip
    /// local vaults it already has. All IDs are checked before the first write.
    ///
    /// # Errors
    /// Mismatched mode, malformed or duplicate acknowledgement, or unoffered vault.
    pub fn decode(primary: VaultId, additional: &[VaultId], bytes: Vec<u8>) -> Result<Vec<Self>> {
        if additional.is_empty() {
            if bytes.starts_with(RECEIPT) {
                return Err(Error::Format);
            }
            return Ok(vec![Self {
                id: primary,
                cert: bytes,
            }]);
        }
        let body = bytes.strip_prefix(RECEIPT).ok_or(Error::Format)?;
        if bytes.len() > MAX_CERTS {
            return Err(Error::Format);
        }
        let mut d = Decoder::new(body);
        let mut allowed: HashSet<_> = additional.iter().copied().chain([primary]).collect();
        let mut out = Vec::new();
        for entry in d.array_iter::<Self>().map_err(|_| Error::Format)? {
            let cert = entry.map_err(|_| Error::Format)?;
            if !allowed.remove(&cert.id) {
                return Err(Error::Format);
            }
            out.push(cert);
        }
        if d.position() != body.len() || allowed.contains(&primary) {
            return Err(Error::Format);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acknowledgements_only_admit_the_primary_and_distinct_offered_vaults() -> Result<()> {
        let primary = VaultId::new_random();
        let sibling = VaultId::new_random();
        let other = VaultId::new_random();
        let receipt = |ids: &[VaultId]| {
            PairedCertificate::encode(
                ids.iter()
                    .map(|&id| PairedCertificate { id, cert: vec![1] })
                    .collect(),
                true,
            )
        };
        for invalid in [
            &[sibling][..],
            &[primary, other],
            &[primary, sibling, sibling],
        ] {
            assert!(PairedCertificate::decode(primary, &[sibling], receipt(invalid)?).is_err());
        }
        assert!(PairedCertificate::decode(primary, &[], receipt(&[primary])?).is_err());
        assert!(PairedCertificate::decode(primary, &[sibling], vec![1]).is_err());
        let partial = PairedCertificate::decode(primary, &[sibling], receipt(&[primary])?)?;
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].id, primary);
        Ok(())
    }
}
