//! Membership log entries: wire form, signing, hashing (`docs/tech/sharing.md` § Entries).

use minicbor::{Decode, Encode};
use rs_pass_crypto::{Purpose, Signature, SigningKey, UserPublicKey, VerifyingKey};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use sha2::{Digest, Sha256};

use crate::{Error, Result, RetiredKeys, format_error};

pub type EntryHash = [u8; 32];
pub type UserId = [u8; 16];

/// Member role; owners change membership, editors write items, viewers read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
#[cbor(index_only)]
pub enum Role {
    #[n(0)]
    Owner,
    #[n(1)]
    Editor,
    #[n(2)]
    Viewer,
}

impl Role {
    #[must_use]
    pub const fn writes(self) -> bool {
        matches!(self, Self::Owner | Self::Editor)
    }
}

/// A user's identity in a vault: id and public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberKey {
    pub user_id: UserId,
    pub public: UserPublicKey,
}

const MEMBER_KEY_PREFIX: &str = "rsmk1-";

impl MemberKey {
    /// `rsmk1-` + base32 (lowercase, unpadded) of `user_id || X-Wing pk || Ed25519 pk`; what a
    /// user hands an owner to be invited (`docs/tech/sharing.md` § Member identity).
    #[must_use]
    pub fn to_text(&self) -> String {
        use base32ct::{Base32Unpadded, Encoding};
        let bytes = [
            self.user_id.as_slice(),
            &self.public.xwing_bytes(),
            &self.public.signing().to_bytes(),
        ]
        .concat();
        format!(
            "{MEMBER_KEY_PREFIX}{}",
            Base32Unpadded::encode_string(&bytes)
        )
    }

    /// # Errors
    /// [`Error::Format`] on a wrong prefix, encoding or key.
    pub fn parse(text: &str) -> Result<Self> {
        use base32ct::{Base32Unpadded, Encoding};
        let bad = || format_error("member key", "not an rsmk1- key");
        let text = text.trim().to_ascii_lowercase();
        let body = text.strip_prefix(MEMBER_KEY_PREFIX).ok_or_else(bad)?;
        let bytes = Base32Unpadded::decode_vec(body).map_err(|_| bad())?;
        let (user_id, rest) = bytes.split_first_chunk::<16>().ok_or_else(bad)?;
        let split = rest.len().checked_sub(32).ok_or_else(bad)?;
        let (xwing, signing) = rest.split_at(split);
        let signing: [u8; 32] = signing.try_into().map_err(|_| bad())?;
        Ok(Self {
            user_id: *user_id,
            public: UserPublicKey::from_parts(xwing, &signing).map_err(|_| bad())?,
        })
    }

    /// Six groups of five digits compared out of band before trusting the key.
    #[must_use]
    pub fn safety_number(&self) -> String {
        let h: [u8; 32] = Sha256::new()
            .chain_update(b"rs-pass/v1/member-fingerprint")
            .chain_update(self.user_id)
            .chain_update(self.public.xwing_bytes())
            .chain_update(self.public.signing().to_bytes())
            .finalize()
            .into();
        h.as_chunks::<5>()
            .0
            .iter()
            .take(6)
            .map(|c| {
                let n = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
                format!("{:05}", n % 100_000)
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Frames of `device_id` after `accepted_until` are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Bound {
    #[n(0)]
    pub device_id: DeviceId,
    #[n(1)]
    pub accepted_until: u64,
}

/// Vault key of one epoch HPKE-wrapped to one member.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct Wrap {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    pub user_id: UserId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    pub vault_key: Vec<u8>,
}

/// Keys of a new epoch for every member.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct KeyEpoch {
    #[n(0)]
    pub epoch: u32,
    #[n(1)]
    pub wraps: Vec<Wrap>,
    /// Index key sealed under this epoch's vault key.
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    pub index_key: Vec<u8>,
    /// Earlier epochs, wrapped under this epoch's vault key.
    #[n(3)]
    pub retired: Vec<RetiredKeys>,
}

impl KeyEpoch {
    #[must_use]
    pub fn wrap_for(&self, user_id: &UserId) -> Option<&[u8]> {
        self.wraps
            .iter()
            .find(|w| &w.user_id == user_id)
            .map(|w| w.vault_key.as_slice())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Creator, first owner. No parents.
    Genesis(MemberKey),
    Add(MemberKey, Role),
    SetRole {
        user_id: UserId,
        role: Role,
        bounds: Vec<Bound>,
    },
    /// By an owner, or by the user itself (leave).
    Remove {
        user_id: UserId,
        bounds: Vec<Bound>,
    },
    Rotate(KeyEpoch),
    /// Rekey: signed by the old key; `accepted` is the new key's signature.
    Succession {
        key: MemberKey,
        accepted: Signature,
        bounds: Vec<Bound>,
    },
}

#[derive(Clone, Encode, Decode)]
#[cbor(map)]
struct KeyWire {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    user_id: UserId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    xwing: Vec<u8>,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    ed25519: [u8; 32],
}

#[derive(Clone, Encode, Decode)]
#[cbor(flat)]
enum OpWire {
    #[n(0)]
    Genesis(#[n(0)] KeyWire),
    #[n(1)]
    Add(#[n(0)] KeyWire, #[n(1)] Role),
    #[n(2)]
    SetRole(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        UserId,
        #[n(1)] Role,
        #[n(2)] Vec<Bound>,
    ),
    #[n(3)]
    Remove(
        #[n(0)]
        #[cbor(with = "minicbor::bytes")]
        UserId,
        #[n(1)] Vec<Bound>,
    ),
    #[n(4)]
    Rotate(#[n(0)] KeyEpoch),
    #[n(5)]
    Succession(
        #[n(0)] KeyWire,
        #[n(1)]
        #[cbor(with = "minicbor::bytes")]
        [u8; 64],
        #[n(2)] Vec<Bound>,
    ),
}

#[derive(Clone, Encode, Decode)]
#[cbor(map)]
struct EntryWire {
    #[n(0)]
    vault_id: VaultId,
    #[n(1)]
    parents: Vec<minicbor::bytes::ByteArray<32>>,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    signer: UserId,
    #[n(3)]
    op: OpWire,
    #[n(4)]
    created: Timestamp,
    #[n(5)]
    #[cbor(with = "minicbor::bytes")]
    signature: Option<[u8; 64]>,
}

/// Signed membership change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub vault_id: VaultId,
    /// Heads the signer knew; empty only for genesis.
    pub parents: Vec<EntryHash>,
    pub signer: UserId,
    pub op: Op,
    pub created: Timestamp,
    signature: Signature,
}

fn key_wire(k: &MemberKey) -> KeyWire {
    KeyWire {
        user_id: k.user_id,
        xwing: k.public.xwing_bytes(),
        ed25519: k.public.signing().to_bytes(),
    }
}

fn key_from(w: &KeyWire) -> Result<MemberKey> {
    Ok(MemberKey {
        user_id: w.user_id,
        public: UserPublicKey::from_parts(&w.xwing, &w.ed25519)
            .map_err(|_| format_error("membership entry", "invalid member key"))?,
    })
}

fn op_wire(op: &Op) -> OpWire {
    match op {
        Op::Genesis(k) => OpWire::Genesis(key_wire(k)),
        Op::Add(k, role) => OpWire::Add(key_wire(k), *role),
        Op::SetRole {
            user_id,
            role,
            bounds,
        } => OpWire::SetRole(*user_id, *role, bounds.clone()),
        Op::Remove { user_id, bounds } => OpWire::Remove(*user_id, bounds.clone()),
        Op::Rotate(k) => OpWire::Rotate(k.clone()),
        Op::Succession {
            key,
            accepted,
            bounds,
        } => OpWire::Succession(key_wire(key), accepted.to_bytes(), bounds.clone()),
    }
}

fn op_from(w: OpWire) -> Result<Op> {
    Ok(match w {
        OpWire::Genesis(k) => Op::Genesis(key_from(&k)?),
        OpWire::Add(k, role) => Op::Add(key_from(&k)?, role),
        OpWire::SetRole(user_id, role, bounds) => Op::SetRole {
            user_id,
            role,
            bounds,
        },
        OpWire::Remove(user_id, bounds) => Op::Remove { user_id, bounds },
        OpWire::Rotate(k) => Op::Rotate(k),
        OpWire::Succession(k, accepted, bounds) => Op::Succession {
            key: key_from(&k)?,
            accepted: Signature::from_bytes(&accepted),
            bounds,
        },
    })
}

/// What the new key signs in a succession: "this key succeeds `old` for `user_id`".
#[must_use]
pub fn succession_message(
    vault_id: VaultId,
    user_id: &UserId,
    old: &VerifyingKey,
    new: &VerifyingKey,
) -> Vec<u8> {
    [
        vault_id.as_bytes().as_slice(),
        user_id,
        &old.to_bytes(),
        &new.to_bytes(),
    ]
    .concat()
}

impl Entry {
    /// Sign `op` with the member's user signing key (purpose `membership`).
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn sign(
        key: &SigningKey,
        vault_id: VaultId,
        parents: Vec<EntryHash>,
        signer: UserId,
        op: Op,
        created: Timestamp,
    ) -> Result<Self> {
        let mut entry = Self {
            vault_id,
            parents,
            signer,
            op,
            created,
            signature: Signature::from_bytes(&[0; 64]),
        };
        entry.signature = key.sign(Purpose::Membership, &entry.encode(false)?);
        Ok(entry)
    }

    fn encode(&self, signed: bool) -> Result<Vec<u8>> {
        let wire = EntryWire {
            vault_id: self.vault_id,
            parents: self.parents.iter().map(|p| (*p).into()).collect(),
            signer: self.signer,
            op: op_wire(&self.op),
            created: self.created,
            signature: signed.then(|| self.signature.to_bytes()),
        };
        minicbor::to_vec(&wire).map_err(|_| format_error("membership entry", "cannot encode"))
    }

    /// Signature by `key` (the signer's key at this point of the log). A succession also
    /// needs the new key's acceptance.
    ///
    /// # Errors
    /// [`Error::Signature`].
    pub fn verify(&self, key: &VerifyingKey) -> Result<()> {
        key.verify(Purpose::Membership, &self.encode(false)?, &self.signature)
            .map_err(|_| Error::Signature)?;
        if let Op::Succession {
            key: new, accepted, ..
        } = &self.op
        {
            let message =
                succession_message(self.vault_id, &new.user_id, key, new.public.signing());
            new.public
                .signing()
                .verify(Purpose::Succession, &message, accepted)
                .map_err(|_| Error::Signature)?;
        }
        Ok(())
    }

    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        self.encode(true)
    }

    /// Parse only; validity comes from [`super::Membership::fold`].
    ///
    /// # Errors
    /// [`Error::Format`] on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        let wire: EntryWire =
            minicbor::decode(bytes).map_err(|e| crate::decode_error("membership entry", &e))?;
        let signature = wire
            .signature
            .ok_or_else(|| format_error("membership entry", "unsigned"))?;
        Ok(Self {
            vault_id: wire.vault_id,
            parents: wire.parents.into_iter().map(|p| *p).collect(),
            signer: wire.signer,
            op: op_from(wire.op)?,
            created: wire.created,
            signature: Signature::from_bytes(&signature),
        })
    }

    /// SHA-256 of the signed CBOR.
    ///
    /// # Errors
    /// [`Error::Format`] only on an encoder bug.
    pub fn hash(&self) -> Result<EntryHash> {
        Ok(Sha256::digest(self.to_cbor()?).into())
    }
}
