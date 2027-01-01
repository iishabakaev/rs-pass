//! `vault.join`: what a new device needs to open the vault from a shared folder.

use minicbor::{Decode, Encode};
use rs_pass_crypto::{
    KdfParams, Purpose, Salt, Signature, SigningKey, UserPublicKey, VerifyingKey,
};

use crate::membership::Entry;
use crate::revoke::{DeviceRevocation, RevocationWire};
use crate::{Error, Result, format_error};

/// Vault and index key of an earlier key epoch, both wrapped under the current vault key
/// (`docs/tech/crypto.md` § Key wrap), so older records stay readable after rotation.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct RetiredKeys {
    #[n(0)]
    pub epoch: u32,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub wrapped_vault_key: Vec<u8>,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub wrapped_index_key: Vec<u8>,
}

/// Contents of `<folder>/<vault_id>/vault.join`. All secrets inside are wrapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinInfo {
    pub user_id: [u8; 16],
    pub salt: Salt,
    pub kdf: KdfParams,
    /// User keyset sealed under the KEK.
    pub wrapped_keyset: Vec<u8>,
    pub user_public: UserPublicKey,
    /// Vault key HPKE-sealed to the user key.
    pub wrapped_vault_key: Vec<u8>,
    /// Index key sealed under the vault key.
    pub wrapped_index_key: Vec<u8>,
    /// Revoked devices; a joining device learns them before reading any log.
    pub revocations: Vec<DeviceRevocation>,
    /// Key epoch of `wrapped_vault_key` / `wrapped_index_key`; starts at 1, +1 per rotation.
    pub epoch: u32,
    /// Keys of all earlier epochs.
    pub retired: Vec<RetiredKeys>,
    /// Membership log entries known to the writer (`docs/tech/sharing.md`).
    pub entries: Vec<Entry>,
    /// Member who signed, if not the creator (`user_id` / `user_public`).
    pub signer: Option<[u8; 16]>,
    /// User signature over the join metadata ([`Self::sign`]). Unsigned files are refused.
    pub signature: Option<Signature>,
    /// Independently authenticated on retrieval from the writer's signed log.
    pub checkpoint: Option<crate::CheckpointRef>,
    /// Optional device signatures associated with the advertised checkpoint.
    pub checkpoint_acks: Vec<crate::CheckpointAck>,
}

#[derive(Encode, Decode)]
#[cbor(map)]
struct JoinWire {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    user_id: [u8; 16],
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    salt: [u8; 16],
    #[n(2)]
    kdf: [u32; 3],
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    wrapped_keyset: Vec<u8>,
    #[n(4)]
    #[cbor(with = "minicbor::bytes")]
    xwing: Vec<u8>,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    ed25519: [u8; 32],
    #[n(6)]
    #[cbor(with = "minicbor::bytes")]
    wrapped_vault_key: Vec<u8>,
    #[n(7)]
    #[cbor(with = "minicbor::bytes")]
    wrapped_index_key: Vec<u8>,
    #[n(8)]
    #[cbor(with = "minicbor::bytes")]
    signature: Option<[u8; 64]>,
    #[n(9)]
    #[cbor(default)]
    revocations: Vec<RevocationWire>,
    #[n(10)]
    epoch: Option<u32>,
    #[n(11)]
    #[cbor(default)]
    retired: Vec<RetiredKeys>,
    #[n(12)]
    #[cbor(default)]
    entries: Vec<minicbor::bytes::ByteVec>,
    #[n(13)]
    #[cbor(with = "minicbor::bytes")]
    signer: Option<[u8; 16]>,
    /// Envelope version, absent = 1 (`docs/tech/formats.md`).
    #[n(14)]
    format: Option<u32>,
    #[n(15)]
    #[cbor(decode_with = "decode_checkpoint")]
    checkpoint: Option<crate::CheckpointRef>,
    #[n(16)]
    #[cbor(decode_with = "decode_checkpoint_acks")]
    checkpoint_acks: Option<Vec<crate::CheckpointAck>>,
}

fn decode_checkpoint<C>(
    decoder: &mut minicbor::Decoder<'_>,
    context: &mut C,
) -> std::result::Result<Option<crate::CheckpointRef>, minicbor::decode::Error> {
    let mut candidate = decoder.clone();
    decoder.skip()?;
    let reference = candidate.decode_with(context).ok();
    Ok(reference.filter(|_| candidate.position() == decoder.position()))
}

fn decode_checkpoint_acks<C>(
    decoder: &mut minicbor::Decoder<'_>,
    context: &mut C,
) -> std::result::Result<Option<Vec<crate::CheckpointAck>>, minicbor::decode::Error> {
    let mut candidate = decoder.clone();
    decoder.skip()?;
    let receipts: Option<Vec<_>> = candidate.decode_with(context).ok();
    Ok(receipts.filter(|acks| acks.len() <= 512 && candidate.position() == decoder.position()))
}

/// Join file version this build reads and writes.
const JOIN_FORMAT: u32 = 1;

impl JoinInfo {
    /// # Errors
    /// [`crate::Error::Format`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        self.encode(self.signature.as_ref())
    }

    fn encode(&self, signature: Option<&Signature>) -> Result<Vec<u8>> {
        let wire = JoinWire {
            user_id: self.user_id,
            salt: *self.salt.as_bytes(),
            kdf: [self.kdf.m_cost_kib(), self.kdf.t_cost(), self.kdf.p_cost()],
            wrapped_keyset: self.wrapped_keyset.clone(),
            xwing: self.user_public.xwing_bytes(),
            ed25519: self.user_public.signing().to_bytes(),
            wrapped_vault_key: self.wrapped_vault_key.clone(),
            wrapped_index_key: self.wrapped_index_key.clone(),
            signature: signature.map(Signature::to_bytes),
            revocations: self
                .revocations
                .iter()
                .map(DeviceRevocation::to_wire)
                .collect(),
            epoch: Some(self.epoch),
            retired: self.retired.clone(),
            entries: self
                .entries
                .iter()
                .map(|e| e.to_cbor().map(Into::into))
                .collect::<Result<_>>()?,
            signer: self.signer,
            format: None,
            checkpoint: signature.and(self.checkpoint),
            checkpoint_acks: signature
                .filter(|_| !self.checkpoint_acks.is_empty())
                .map(|_| self.checkpoint_acks.clone()),
        };
        minicbor::to_vec(&wire).map_err(|_| format_error("join file", "cannot encode"))
    }

    /// # Errors
    /// [`crate::Error::Format`] on malformed input, invalid public keys, or key-derivation
    /// parameters other than a known set (refused before any KDF runs).
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: JoinWire =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("join file", &e))?;
        crate::check_version("join file", wire.format, JOIN_FORMAT)?;
        let [m, t, p] = wire.kdf;
        let kdf = KdfParams::known(m, t, p)
            .ok_or_else(|| format_error("join file", "unknown KDF parameters"))?;
        let user_public = UserPublicKey::from_parts(&wire.xwing, &wire.ed25519)
            .map_err(|_| format_error("join file", "invalid user public key"))?;
        Ok(Self {
            user_id: wire.user_id,
            salt: Salt::from_bytes(wire.salt),
            kdf,
            wrapped_keyset: wire.wrapped_keyset,
            user_public,
            wrapped_vault_key: wire.wrapped_vault_key,
            wrapped_index_key: wire.wrapped_index_key,
            signature: wire.signature.map(|s| Signature::from_bytes(&s)),
            revocations: wire
                .revocations
                .iter()
                .map(DeviceRevocation::from_wire)
                .collect(),
            epoch: wire.epoch.unwrap_or(1),
            retired: wire.retired,
            entries: wire
                .entries
                .iter()
                .map(|b| Entry::from_cbor(b))
                .collect::<Result<_>>()?,
            signer: wire.signer,
            checkpoint: wire.checkpoint,
            checkpoint_acks: wire.checkpoint_acks.unwrap_or_default(),
        })
    }

    /// Sign the join metadata, including retired keys, with purpose `join-file`.
    /// The checkpoint reference and acknowledgments are authenticated separately.
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn sign(&mut self, user: &SigningKey) -> Result<()> {
        let body = self.encode(None)?;
        self.signature = Some(user.sign(Purpose::JoinFile, &body));
        Ok(())
    }

    /// Signature over the file and over every listed revocation.
    ///
    /// # Errors
    /// [`Error::Signature`] if unsigned or not signed by `user`.
    pub fn verify(&self, user: &VerifyingKey) -> Result<()> {
        self.verify_signed_by(user)?;
        self.revocations.iter().try_for_each(|r| r.verify(user))
    }

    /// File signature only, by `key` (creator, or the owner named in `signer`); revocations
    /// are checked against the membership by the caller.
    ///
    /// # Errors
    /// [`Error::Signature`] if unsigned or not signed by `key`.
    pub fn verify_signed_by(&self, key: &VerifyingKey) -> Result<()> {
        let signature = self.signature.as_ref().ok_or(Error::Signature)?;
        key.verify(Purpose::JoinFile, &self.encode(None)?, signature)
            .map_err(|_| Error::Signature)
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_crypto::UserKeyset;

    use super::*;

    fn sample() -> Result<JoinInfo> {
        Ok(JoinInfo {
            user_id: [3; 16],
            salt: Salt::generate()?,
            kdf: KdfParams::V1,
            wrapped_keyset: vec![1, 2, 3],
            user_public: UserKeyset::generate()?.public_key()?,
            wrapped_vault_key: vec![4; 40],
            wrapped_index_key: vec![5; 73],
            revocations: Vec::new(),
            epoch: 1,
            retired: Vec::new(),
            entries: Vec::new(),
            signer: None,
            signature: None,
            checkpoint: None,
            checkpoint_acks: Vec::new(),
        })
    }

    #[test]
    fn join_signature_binds_current_keys_epoch_and_key_history() -> Result<()> {
        let user = SigningKey::generate()?;
        let mut info = sample()?;
        info.epoch = 2;
        info.retired.push(RetiredKeys {
            epoch: 1,
            wrapped_vault_key: vec![6; 73],
            wrapped_index_key: vec![7; 73],
        });
        assert!(
            info.verify(&user.verifying_key()).is_err(),
            "unsigned refused"
        );
        info.sign(&user)?;
        let back = JoinInfo::from_cbor(&info.to_cbor()?)?;
        assert_eq!(back, info);
        back.verify(&user.verifying_key())?;
        let mut forged = back.clone();
        forged.wrapped_vault_key = vec![9; 40];
        assert!(forged.verify(&user.verifying_key()).is_err());
        let mut missing_history = back.clone();
        missing_history.retired.clear();
        assert!(matches!(
            missing_history.verify(&user.verifying_key()),
            Err(Error::Signature)
        ));
        let mut wrong_epoch = back.clone();
        wrong_epoch.epoch = 1;
        assert!(matches!(
            wrong_epoch.verify(&user.verifying_key()),
            Err(Error::Signature)
        ));
        assert!(
            back.verify(&SigningKey::generate()?.verifying_key())
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn malformed_checkpoint_hint_preserves_the_signed_join() -> Result<()> {
        let user = SigningKey::generate()?;
        let mut info = sample()?;
        info.sign(&user)?;
        let mut bytes = info.to_cbor()?;
        let header = bytes
            .first_mut()
            .ok_or_else(|| format_error("test", "empty"))?;
        assert!((0xa0..0xb7).contains(header));
        *header += 1;
        bytes.extend_from_slice(&[15, 0x01]);
        let decoded = JoinInfo::from_cbor(&bytes)?;
        decoded.verify(&user.verifying_key())?;
        assert_eq!(decoded, info);
        Ok(())
    }

    #[test]
    fn checkpoint_rejects_an_owner_signed_snapshot_with_a_forged_record() -> Result<()> {
        use rs_pass_model::{DeviceId, Hlc, ItemId, Record, Timestamp, VaultId};

        use crate::{Checkpoint, CheckpointHead, Cursor, DeviceCert, DeviceLabel, Payload};

        let user = SigningKey::generate()?;
        let writer = SigningKey::generate()?;
        let vault = VaultId::new_random();
        let device = DeviceId::new_random();
        let cert = DeviceCert::issue(
            &user,
            device,
            &writer.verifying_key(),
            Timestamp(1),
            DeviceLabel::this_platform(None),
        )?;
        let (first, before) = crate::append_frame(
            &writer,
            &Cursor::START,
            vault,
            device,
            Payload::DeviceCert(cert.clone()),
        )?;
        let record = Record {
            id: ItemId::new_random(),
            vault_id: vault,
            hlc: Hlc::new(1, 0),
            device,
            deleted: false,
            item_key: vec![1],
            secret: vec![2],
            index: vec![3],
        };
        let mut signed = crate::SignedRecord::sign(&writer, record)?;
        signed.record.index.push(4);
        let snapshot = Checkpoint {
            created: Timestamp(2),
            epoch: 1,
            heads: vec![CheckpointHead {
                cert: cert.clone(),
                cursor: before,
                left_at: None,
            }],
            records: vec![signed],
            revocations: Vec::new(),
            entries: Vec::new(),
        };
        let (raw, _) = crate::append_frame(
            &writer,
            &before,
            vault,
            device,
            Payload::Checkpoint(Box::new(snapshot)),
        )?;
        let read =
            crate::continue_log(&first, &raw, &user.verifying_key(), vault, device, &before)?;
        let frame = read.frames.into_iter().next().ok_or(Error::Signature)?;
        assert!(matches!(
            frame.into_checkpoint(&user.verifying_key(), None, &sample()?, &cert),
            Err(Error::Signature)
        ));
        Ok(())
    }

    #[test]
    fn newer_join_format_is_refused_and_unknown_fields_ignored() -> Result<()> {
        let bytes = sample()?.to_cbor()?;
        let mut wire: JoinWire =
            minicbor::decode(&bytes).map_err(|e| crate::decode_error("test", &e))?;
        wire.format = Some(2);
        let newer = minicbor::to_vec(&wire).map_err(|_| format_error("test", "encode"))?;
        assert!(matches!(
            JoinInfo::from_cbor(&newer),
            Err(Error::NewerFormat("join file"))
        ));
        // A map of fewer than 24 entries: bump its length and append key 99 => 1.
        let mut extended = bytes.clone();
        let header = extended
            .first_mut()
            .ok_or_else(|| format_error("test", "empty"))?;
        assert!((0xa0..0xb7).contains(header));
        *header += 1;
        extended.extend_from_slice(&[0x18, 99, 0x01]);
        assert_eq!(
            JoinInfo::from_cbor(&extended)?,
            JoinInfo::from_cbor(&bytes)?
        );
        Ok(())
    }

    #[test]
    fn unknown_kdf_params_are_refused() -> Result<()> {
        let mut bytes = sample()?.to_cbor()?;
        // Key 2 is `[65536, 3, 4]`: 0x02 0x83 0x1a 00 01 00 00 0x03 0x04; bump t to 1.
        let pos = bytes
            .windows(9)
            .position(|w| w == [0x02, 0x83, 0x1a, 0, 1, 0, 0, 0x03, 0x04])
            .ok_or_else(|| format_error("test", "kdf not found"))?;
        if let Some(t) = bytes.get_mut(pos + 7) {
            *t = 0x01;
        }
        assert!(JoinInfo::from_cbor(&bytes).is_err());
        Ok(())
    }
}
