//! The local header is private to this device. A valid signature alone cannot
//! tell us whose keys to use. The external kit selects the original owner.

use std::path::Path;

use minicbor::{
    Decode, Encode,
    bytes::{ByteArray, ByteSlice},
};
use rs_pass_crypto::{
    Aad, IndexKey, KdfParams, Kek, Purpose, RecipientPublic, RecipientSecret, SEAL_OVERHEAD, Salt,
    SecretKey, SymmetricKey, VaultKey, derive_kek,
    signature_v2::{Signature, SignerId, SigningKey, VERSION, VerifyingKey},
    unwrap_key, wrap_key,
};
use rs_pass_model::{DeviceId, Timestamp, VaultId};
use rs_pass_sync_proto::{
    DeviceLabel,
    v2::{CertifiedDevice, DeviceCert, Scope as SigningScope},
};
use secrecy::SecretString;

use crate::store::v2::{Identity, MAX_HEADER};
use crate::{EmergencyKitV2, Error, Result, RootPinV2, session::now};

const FAMILY: u8 = 4;
const SCHEMA: u8 = 2;
const FIRST_EPOCH: u32 = 1;
const HPKE_LEN: usize = 1169;

pub(super) struct Keys {
    pub(super) vault: VaultKey,
    pub(super) index: IndexKey,
    pub(super) signer: SigningKey,
    pub(super) author: CertifiedDevice,
}

pub(super) fn generate(
    path: &Path,
    password: &SecretString,
    params: KdfParams,
) -> Result<(Identity, Keys, EmergencyKitV2)> {
    let secret_key = SecretKey::generate()?;
    let salt = Salt::generate()?;
    let kek = derive_kek(password, &secret_key, &salt, &params)?;
    let created = now();
    let id = issue(&kek, salt, params, created)?;
    let kit = EmergencyKitV2 {
        secret_key,
        pin: RootPinV2(id.scope.root()),
        vault_id: id.scope.vault_id(),
        vault_path: path.to_path_buf(),
        created,
    };
    // Exercise the same signed packets and wraps as a reopen before delivery.
    let keys = authenticate(&id, &kit.pin)?.open(&kek)?;
    Ok((id, keys, kit))
}

fn issue(kek: &Kek, salt: Salt, params: KdfParams, created: Timestamp) -> Result<Identity> {
    let vault = VaultId::new_random();
    let owner = *VaultId::new_random().as_bytes();
    let device = DeviceId::new_random();
    let recipient = RecipientSecret::generate()?;
    let user = SigningKey::generate(SignerId::User(owner))?;
    let signer = SigningKey::generate(SignerId::Device(*device.as_bytes()))?;
    let public = recipient.public_key()?;
    let xwing = public.xwing_bytes();
    let owner_pk = user.verifying_key();
    let scope = SigningScope::genesis(vault, owner, &xwing, &owner_pk)?;
    let verifying_key = signer.verifying_key();
    let cert = DeviceCert::issue(
        &scope,
        (owner, &user),
        device,
        &verifying_key,
        created,
        DeviceLabel::this_platform(None),
        None,
    )?;
    let key = VaultKey::generate()?;
    let header = Header {
        scope: wire_scope(scope),
        family: FAMILY,
        schema: SCHEMA,
        owner: owner.into(),
        xwing: &xwing,
        owner_pk: owner_pk.as_bytes(),
        salt: (*salt.as_bytes()).into(),
        kdf: (params.m_cost_kib(), params.t_cost(), params.p_cost()),
        wrapped_recipient: &recipient.wrap(kek, &owner)?,
        wrapped_user: &user.wrap(kek)?,
        hpke_vault: &public.seal_vault_key(&key, vault.as_bytes(), &owner)?,
        wrapped_index: &wrap_key(
            &key,
            &IndexKey::generate()?,
            &Aad::index_key(vault.as_bytes()),
        )?,
        epoch: FIRST_EPOCH,
        device,
        wrapped_device: &signer.wrap(kek)?,
        cert_digest: cert.packet_digest()?.into(),
    };
    Ok(Identity {
        scope,
        owner,
        device,
        key_epoch: FIRST_EPOCH,
        signed_header: header.sign(&user)?,
        verifying_key,
        cert: cert.to_cbor()?,
    })
}

pub(super) fn unlock(
    id: &Identity,
    password: &SecretString,
    secret: &SecretKey,
    pin: &RootPinV2,
) -> Result<Keys> {
    let trusted = authenticate(id, pin)?;
    let salt = Salt::from_bytes(*trusted.header.salt);
    trusted.open(&derive_kek(password, secret, &salt, &trusted.params)?)
}

type WireScope = (u8, VaultId, ByteArray<32>, u64);

fn wire_scope(scope: SigningScope) -> WireScope {
    (
        VERSION,
        scope.vault_id(),
        scope.root().into(),
        scope.generation(),
    )
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct Header<'a> {
    #[n(0)]
    scope: WireScope,
    #[n(1)]
    family: u8,
    #[n(2)]
    schema: u8,
    #[n(3)]
    owner: ByteArray<16>,
    #[cbor(b(4), with = "minicbor::bytes")]
    xwing: &'a [u8],
    #[cbor(b(5), with = "minicbor::bytes")]
    owner_pk: &'a [u8],
    #[n(6)]
    salt: ByteArray<16>,
    #[n(7)]
    kdf: (u32, u32, u32),
    #[cbor(b(8), with = "minicbor::bytes")]
    wrapped_recipient: &'a [u8],
    #[cbor(b(9), with = "minicbor::bytes")]
    wrapped_user: &'a [u8],
    #[cbor(b(10), with = "minicbor::bytes")]
    hpke_vault: &'a [u8],
    #[cbor(b(11), with = "minicbor::bytes")]
    wrapped_index: &'a [u8],
    #[n(12)]
    epoch: u32,
    #[n(13)]
    device: DeviceId,
    #[cbor(b(14), with = "minicbor::bytes")]
    wrapped_device: &'a [u8],
    #[n(15)]
    cert_digest: ByteArray<32>,
}

fn encode(value: impl Encode<()>) -> Result<Vec<u8>> {
    minicbor::to_vec(value).map_err(|_| Error::Format)
}

fn canonical<'a, T: Decode<'a, ()> + Encode<()>>(input: &'a [u8]) -> Result<T> {
    let value: T = minicbor::decode(input).map_err(|_| Error::Format)?;
    // Also rejects unknown fields, indefinite lengths and trailing bytes.
    if encode(&value)? != input {
        return Err(Error::Format);
    }
    Ok(value)
}

impl Header<'_> {
    fn sign(&self, user: &SigningKey) -> Result<Vec<u8>> {
        let body = encode(self)?;
        let signature = user.sign(Purpose::VaultHeader, &body)?;
        let packet: (&ByteSlice, &ByteSlice) = (
            body.as_slice().into(),
            signature.as_bytes().as_slice().into(),
        );
        encode(packet)
    }

    fn check(&self, id: &Identity) -> Result<KdfParams> {
        if self.family != FAMILY
            || self.schema != SCHEMA
            || self.scope != wire_scope(id.scope)
            || *self.owner != id.owner
            || self.device != id.device
            || self.epoch != FIRST_EPOCH
            || self.epoch != id.key_epoch
        {
            return Err(Error::Format);
        }
        for (blob, len, prefix) in [
            (
                self.wrapped_recipient,
                RecipientSecret::WRAPPED_LEN,
                &[VERSION, 1][..],
            ),
            (self.wrapped_user, SigningKey::WRAPPED_LEN, &[VERSION, 1]),
            (self.wrapped_device, SigningKey::WRAPPED_LEN, &[VERSION, 1]),
            (self.hpke_vault, HPKE_LEN, &[1]),
            (self.wrapped_index, SEAL_OVERHEAD + 32, &[1]),
        ] {
            if blob.len() != len || !blob.starts_with(prefix) {
                return Err(Error::Format);
            }
        }
        let (m, t, p) = self.kdf;
        KdfParams::known(m, t, p).ok_or(Error::Format)
    }
}

struct Authenticated<'a> {
    header: Header<'a>,
    params: KdfParams,
    recipient: RecipientPublic,
    owner_pk: VerifyingKey,
    author: CertifiedDevice,
}

fn authenticate<'a>(id: &'a Identity, pin: &RootPinV2) -> Result<Authenticated<'a>> {
    if id.scope.root() != pin.0 {
        return Err(Error::Unlock);
    }
    if id.signed_header.len() > MAX_HEADER {
        return Err(Error::Format);
    }
    let (body, signature): (&ByteSlice, &ByteSlice) = canonical(&id.signed_header)?;
    let header: Header<'_> = canonical(body)?;
    let params = header.check(id)?;
    let owner_pk = VerifyingKey::from_bytes(header.owner_pk)?;
    let scope = SigningScope::genesis(id.scope.vault_id(), id.owner, header.xwing, &owner_pk)?;
    if scope != id.scope {
        return Err(Error::Unlock);
    }
    owner_pk.verify(
        SignerId::User(id.owner),
        Purpose::VaultHeader,
        body,
        &Signature::from_bytes(signature)?,
    )?;
    let cert = DeviceCert::from_cbor(&id.cert, &scope)?;
    if cert.packet_digest()? != *header.cert_digest
        || cert.device_id() != id.device
        || cert.device_key() != &id.verifying_key
    {
        return Err(Error::Format);
    }
    let author = cert.verify(&scope, id.owner, &owner_pk)?;
    let recipient = RecipientPublic::from_bytes(header.xwing)?;
    Ok(Authenticated {
        header,
        params,
        recipient,
        owner_pk,
        author,
    })
}

impl Authenticated<'_> {
    fn open(&self, kek: &Kek) -> Result<Keys> {
        let h = &self.header;
        let recipient = RecipientSecret::unwrap(kek, h.wrapped_recipient, &h.owner)
            .map_err(|_| Error::Unlock)?;
        let user = SigningKey::unwrap(kek, h.wrapped_user, SignerId::User(*h.owner))
            .map_err(|_| Error::Unlock)?;
        let signer = SigningKey::unwrap(
            kek,
            h.wrapped_device,
            SignerId::Device(*h.device.as_bytes()),
        )
        .map_err(|_| Error::Unlock)?;
        // A wrap authenticates the role and ID, not a particular key for that ID.
        if recipient.public_key()? != self.recipient
            || user.verifying_key() != self.owner_pk
            || signer.verifying_key() != *self.author.device_key()
        {
            return Err(Error::Unlock);
        }
        let id = self.author.scope().vault_id();
        let vault = recipient.open_vault_key(h.hpke_vault, id.as_bytes(), &h.owner)?;
        let index = unwrap_key(&vault, h.wrapped_index, &Aad::index_key(id.as_bytes()))?;
        Ok(Keys {
            vault,
            index,
            signer,
            author: self.author.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_wraps_for_the_same_ids_must_open_the_exact_three_public_keys() -> Result<()> {
        let kek = Kek::generate()?;
        let mut id = issue(
            &kek,
            Salt::generate()?,
            KdfParams::insecure_for_tests(),
            now(),
        )?;
        let pin = RootPinV2(id.scope.root());
        let trusted = authenticate(&id, &pin)?;
        trusted.open(&kek)?;
        let header = trusted.header;
        let owner = SignerId::User(id.owner);
        let user = SigningKey::unwrap(&kek, header.wrapped_user, owner)?;
        let device = SignerId::Device(*id.device.as_bytes());
        let replacements = [
            Header {
                wrapped_recipient: &RecipientSecret::generate()?.wrap(&kek, &id.owner)?,
                ..header
            }
            .sign(&user)?,
            Header {
                wrapped_user: &SigningKey::generate(owner)?.wrap(&kek)?,
                ..header
            }
            .sign(&user)?,
            Header {
                wrapped_device: &SigningKey::generate(device)?.wrap(&kek)?,
                ..header
            }
            .sign(&user)?,
        ];
        for packet in replacements {
            id.signed_header = packet;
            let authorized = authenticate(&id, &pin)?;
            assert!(matches!(authorized.open(&kek), Err(Error::Unlock)));
        }
        Ok(())
    }

    #[test]
    fn only_the_original_certificate_packet_matches_the_signed_header() -> Result<()> {
        let kek = Kek::generate()?;
        let mut id = issue(
            &kek,
            Salt::generate()?,
            KdfParams::insecure_for_tests(),
            Timestamp(1),
        )?;
        let pin = RootPinV2(id.scope.root());
        let header = authenticate(&id, &pin)?.header;
        let user = SigningKey::unwrap(&kek, header.wrapped_user, SignerId::User(id.owner))?;
        let reissued = DeviceCert::issue(
            &id.scope,
            (id.owner, &user),
            id.device,
            &id.verifying_key,
            Timestamp(2),
            DeviceLabel::this_platform(None),
            None,
        )?;
        reissued.verify(&id.scope, id.owner, &user.verifying_key())?;
        id.cert = reissued.to_cbor()?;
        assert!(matches!(authenticate(&id, &pin), Err(Error::Format)));
        Ok(())
    }

    #[test]
    fn even_owner_signed_headers_require_canonical_bytes_and_known_parameters() -> Result<()> {
        let kek = Kek::generate()?;
        let mut id = issue(
            &kek,
            Salt::generate()?,
            KdfParams::insecure_for_tests(),
            now(),
        )?;
        let pin = RootPinV2(id.scope.root());
        let h = authenticate(&id, &pin)?.header;
        let user = SigningKey::unwrap(&kek, h.wrapped_user, SignerId::User(id.owner))?;
        let unsupported = Header {
            kdf: (u32::MAX, 1, 1),
            ..h
        }
        .sign(&user)?;
        let valid = encode(&h)?;
        let rest = valid.strip_prefix(&[0x90]).ok_or(Error::Format)?;
        let overlong = [&[0x98, 16][..], rest].concat();
        let signature = user.sign(Purpose::VaultHeader, &overlong)?;
        let packet: (&ByteSlice, &ByteSlice) = (
            overlong.as_slice().into(),
            signature.as_bytes().as_slice().into(),
        );
        let mut trailing = id.signed_header.clone();
        trailing.push(0);
        for invalid in [unsupported, encode(packet)?, trailing] {
            id.signed_header = invalid;
            assert!(matches!(authenticate(&id, &pin), Err(Error::Format)));
        }
        Ok(())
    }
}
