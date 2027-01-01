//! A signed, replaceable device history. This format is independent of item log frames.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Aad, DataKey, Purpose, Signature, SigningKey, SymmetricKey, UserKeyset};
use rs_pass_model::{DeviceId, VaultId};

use crate::membership::{Role, Roster, UserId};
use crate::{DeviceCert, Error, Result, decode_error, format_error};

/// Bounded independently of item log and checkpoint storage.
pub const MAX_ACTIVITY_PACKET: usize = 128 * 1024;
const WHAT: &str = "activity packet";

#[cfg(test)]
mod tests;

#[derive(Debug, Encode, Decode)]
#[cbor(array)]
struct Wrap {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    user: UserId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    fingerprint: [u8; 32],
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    key: Vec<u8>,
}

#[derive(Debug, Encode, Decode)]
#[cbor(array)]
struct Body {
    #[n(0)]
    vault: VaultId,
    #[n(1)]
    device: DeviceId,
    #[n(2)]
    version: i64,
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    cert: Vec<u8>,
    #[n(4)]
    wraps: Vec<Wrap>,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    ciphertext: Vec<u8>,
}

/// Validated packet framing. The device signature and current roster are checked separately.
#[derive(Debug)]
pub struct ActivityPacket {
    body: Body,
    cert: DeviceCert,
    signature: Signature,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct Wire<'a> {
    #[n(0)]
    format: u8,
    #[b(1)]
    #[cbor(with = "minicbor::bytes")]
    body: &'a [u8],
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    signature: [u8; 64],
}

fn encode<T: Encode<()>>(value: T) -> Result<Vec<u8>> {
    minicbor::to_vec(value).map_err(|_| format_error(WHAT, "cannot encode"))
}

fn owners(roster: &Roster) -> impl Iterator<Item = &crate::membership::Member> {
    roster
        .members
        .values()
        .filter(|m| !m.removed && m.role == Role::Owner)
}

impl ActivityPacket {
    /// Sign encrypted history for the current owners using an existing certified device key.
    ///
    /// # Errors
    /// The author is stale, the owner set is empty, or the packet exceeds its wire limit.
    pub fn seal(
        vault: VaultId,
        version: i64,
        cert: &DeviceCert,
        signer: &SigningKey,
        roster: &Roster,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        Self::actor(cert, roster)?;
        if version <= 0 || signer.verifying_key() != cert.device_key {
            return Err(Error::Signature);
        }
        let key = DataKey::generate()?;
        let wraps = owners(roster)
            .map(|m| {
                let public = &m.key.public;
                Ok(Wrap {
                    user: m.key.user_id,
                    fingerprint: public.fingerprint(),
                    key: rs_pass_crypto::seal_activity_key(
                        public,
                        &key,
                        vault.as_bytes(),
                        cert.device_id.as_bytes(),
                        &m.key.user_id,
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if wraps.is_empty() {
            return Err(Error::Signature);
        }
        let aad = Aad::human_activity(vault.as_bytes(), cert.device_id.as_bytes());
        let body = encode(Body {
            vault,
            device: cert.device_id,
            version,
            cert: cert.to_cbor()?,
            wraps,
            ciphertext: rs_pass_crypto::seal(&key, plaintext, &aad)?,
        })?;
        let signature = signer.sign(Purpose::HumanActivity, &body).to_bytes();
        let wire = encode(Wire {
            format: 1,
            body: &body,
            signature,
        })?;
        if wire.len() > MAX_ACTIVITY_PACKET {
            return Err(format_error(WHAT, "packet too large"));
        }
        Ok(wire)
    }

    /// Parse bounded framing and verify the signature under the included certificate key.
    ///
    /// # Errors
    /// Malformed, oversized, newer-format or unauthenticated bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ACTIVITY_PACKET {
            return Err(format_error(WHAT, "packet too large"));
        }
        let wire: Wire<'_> = minicbor::decode(bytes).map_err(|e| decode_error(WHAT, &e))?;
        if wire.format != 1 {
            return Err(Error::NewerFormat(WHAT));
        }
        let body: Body = minicbor::decode(wire.body).map_err(|e| decode_error(WHAT, &e))?;
        let cert = DeviceCert::from_cbor(&body.cert)?;
        let signature = Signature::from_bytes(&wire.signature);
        if body.version <= 0 || cert.device_id != body.device {
            return Err(Error::Signature);
        }
        cert.device_key
            .verify(Purpose::HumanActivity, wire.body, &signature)?;
        Ok(Self {
            body,
            cert,
            signature,
        })
    }

    /// Verified author's current membership, including viewers. Historical device
    /// certificates used for item replay do not authorize activity.
    ///
    /// # Errors
    /// Unknown, removed or superseded member certificate.
    pub fn actor<'a>(
        cert: &DeviceCert,
        roster: &'a Roster,
    ) -> Result<&'a crate::membership::Member> {
        let user = cert.user_id.unwrap_or(roster.genesis_user);
        let member = roster.active(&user).ok_or(Error::Signature)?;
        cert.verify(member.key.public.signing())?;
        Ok(member)
    }

    /// Require the expected vault, current author and exact audience effective now.
    ///
    /// # Errors
    /// Signature or audience does not match the current policy.
    pub fn verify(&self, vault: VaultId, roster: &Roster) -> Result<()> {
        Self::actor(&self.cert, roster)?;
        if self.body.vault != vault
            || self.body.wraps.is_empty()
            || !self
                .body
                .wraps
                .iter()
                .map(|w| (w.user, w.fingerprint))
                .eq(owners(roster).map(|m| (m.key.user_id, m.key.public.fingerprint())))
        {
            return Err(Error::Signature);
        }
        Ok(())
    }

    /// Open the packet with the current owner's keyset.
    ///
    /// # Errors
    /// The audience, author, role or ciphertext does not match.
    pub fn open(
        &self,
        vault: VaultId,
        roster: &Roster,
        user: &UserId,
        keys: &UserKeyset,
    ) -> Result<secrecy::SecretBox<[u8]>> {
        self.verify(vault, roster)?;
        let wrap = self
            .body
            .wraps
            .iter()
            .find(|w| &w.user == user)
            .ok_or(Error::Signature)?;
        let key = rs_pass_crypto::open_activity_key(
            keys,
            &wrap.key,
            vault.as_bytes(),
            self.cert.device_id.as_bytes(),
            user,
        )?;
        let aad = Aad::human_activity(vault.as_bytes(), self.cert.device_id.as_bytes());
        Ok(rs_pass_crypto::open(&key, &self.body.ciphertext, &aad)?)
    }

    #[must_use]
    pub fn vault(&self) -> VaultId {
        self.body.vault
    }

    #[must_use]
    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    #[must_use]
    pub fn version(&self) -> i64 {
        self.body.version
    }

    #[must_use]
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}
