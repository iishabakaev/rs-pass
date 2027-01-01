//! Vault header in `meta`: KDF inputs and the wrapped key chain
//! password + Secret Key → KEK → user keyset → vault key → index key (`docs/tech/crypto.md`).

use std::collections::HashMap;

use rs_pass_crypto::{
    Aad, IndexKey, KdfParams, Kek, Salt, SecretKey, SigningKey, SymmetricKey, UserKeyset,
    UserPublicKey, VaultKey, VerifyingKey, derive_kek, open_vault_key, seal_vault_key, unwrap_key,
    wrap_key,
};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_proto::membership::KeyEpoch;
use rs_pass_sync_proto::{Authority, DeviceCert, DeviceLabel, JoinInfo, RetiredKeys};
use secrecy::SecretString;

use crate::record::RecordKeys;
use crate::store::{DeviceRow, Store, set_meta};
use crate::{Error, Result};

/// File family, frozen at 4 (the last pre-release break: revision-bound item AADs). Schema
/// changes are migrations (`store.rs`), content changes versioned envelopes
/// (`docs/tech/formats.md`).
const FORMAT_VERSION: i64 = 4;

mod epoch;

/// Plaintext header values; everything secret in here is wrapped.
#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) vault_id: VaultId,
    user_id: [u8; 16],
    salt: Salt,
    params: KdfParams,
    keyset: Vec<u8>,
    vault_key: Vec<u8>,
    index_key: Vec<u8>,
    pub(crate) device_id: DeviceId,
    device_key: Vec<u8>,
    /// Key epoch of `vault_key` / `index_key` (1 = creation, +1 per rotation).
    epoch: u32,
    /// Earlier epochs' keys, wrapped under the current vault key.
    retired: Vec<RetiredKeys>,
}

/// What every vault file of one account shares (`docs/tech/sharing.md` § Accounts).
struct Account {
    user_id: [u8; 16],
    salt: Salt,
    params: KdfParams,
    /// User keyset sealed under the KEK.
    keyset: Vec<u8>,
}

/// Unlocked key material plus the trusted device keys for signature checks.
#[derive(Debug)]
pub(crate) struct Unlocked {
    pub(crate) keys: RecordKeys,
    pub(crate) devices: HashMap<DeviceId, VerifyingKey>,
    /// Public user keys: certificate checks and the folder join file.
    pub(crate) user: UserPublicKey,
    /// Account KEK, kept for adding vaults to the account without another Argon2id run.
    pub(crate) kek: Kek,
}

pub(crate) fn copy_kek(kek: &Kek) -> Kek {
    Kek::from_bytes(&kek.to_bytes())
}

impl Header {
    /// Fresh key chain for a new vault. Returns header, keys and the Secret Key.
    pub(crate) fn generate(
        password: &SecretString,
        params: KdfParams,
    ) -> Result<(Self, Unlocked, SecretKey, DeviceRow)> {
        let secret_key = SecretKey::generate()?;
        let user_id = *VaultId::new_random().as_bytes();
        let salt = Salt::generate()?;
        let kek = derive_kek(password, &secret_key, &salt, &params)?;
        let keyset = UserKeyset::generate()?;
        let account = Account {
            user_id,
            salt,
            params,
            keyset: keyset.wrap(&kek, &user_id)?,
        };
        let (header, unlocked, row) = Self::fresh(account, &kek, keyset, VaultId::new_random())?;
        Ok((header, unlocked, secret_key, row))
    }

    /// New vault of the same account as `self` (same password and Secret Key): account block
    /// copied, fresh vault id, keys and device. `kek` must open this vault.
    pub(crate) fn sibling(
        &self,
        kek: &Kek,
        vault_id: VaultId,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let keyset = unwrap_keyset(kek, &self.keyset, &self.user_id)?;
        let account = Account {
            user_id: self.user_id,
            salt: self.salt,
            params: self.params,
            keyset: self.keyset.clone(),
        };
        Self::fresh(account, kek, keyset, vault_id)
    }

    fn fresh(
        account: Account,
        kek: &Kek,
        keyset: UserKeyset,
        vault_id: VaultId,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let Account {
            user_id,
            salt,
            params,
            keyset: wrapped_keyset,
        } = account;
        let device_id = DeviceId::new_random();
        let vault = VaultKey::generate()?;
        let index = IndexKey::generate()?;
        let device = SigningKey::generate()?;
        let v = vault_id.as_bytes();
        let header = Self {
            vault_id,
            user_id,
            salt,
            params,
            keyset: wrapped_keyset,
            vault_key: seal_vault_key(&keyset.public_key()?, &vault, v, &user_id)?,
            index_key: wrap_key(&vault, &index, &Aad::index_key(v))?,
            device_id,
            device_key: device.wrap(kek, device_id.as_bytes())?,
            epoch: 1,
            retired: Vec::new(),
        };
        let row = certify(keyset.signing_key(), device_id, &device.verifying_key())?;
        let devices = HashMap::from([(device_id, device.verifying_key())]);
        let user = keyset.public_key()?;
        let keys = RecordKeys {
            vault,
            index,
            device,
            user: keyset,
            retired: Vec::new(),
        };
        Ok((
            header,
            Unlocked {
                keys,
                devices,
                user,
                kek: copy_kek(kek),
            },
            row,
        ))
    }

    /// Header for a new device of an existing vault, from the folder join file.
    /// Wrong password or Secret Key: [`Error::Unlock`].
    pub(crate) fn join(
        join: &JoinInfo,
        vault_id: VaultId,
        password: &SecretString,
        secret_key: &SecretKey,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let kek = derive_kek(password, secret_key, &join.salt, &join.kdf)?;
        Self::join_with_kek(join, vault_id, &kek)
    }

    /// [`Self::join`] with the account KEK of an unlocked vault of the same account (same
    /// salt and parameters): no Argon2id run.
    pub(crate) fn join_with_kek(
        join: &JoinInfo,
        vault_id: VaultId,
        kek: &Kek,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let keyset = unwrap_keyset(kek, &join.wrapped_keyset, &join.user_id)?;
        if keyset.public_key()? != join.user_public {
            return Err(Error::Format);
        }
        // Folder writers cannot plant their own keys: the file must be signed by this user (or,
        // for a shared vault, by an owner of its membership log).
        if join.entries.is_empty() {
            join.verify(&keyset.signing_key().verifying_key())
                .map_err(|_| Error::FolderMismatch)?;
        } else {
            crate::sync::shared::join_roster(join, vault_id)?;
        }
        let v = vault_id.as_bytes();
        let vault = open_vault_key(&keyset, &join.wrapped_vault_key, v, &join.user_id)?;
        let index = unwrap_key(&vault, &join.wrapped_index_key, &Aad::index_key(v))?;
        let device_id = DeviceId::new_random();
        let device = SigningKey::generate()?;
        let header = Self {
            vault_id,
            user_id: join.user_id,
            salt: join.salt,
            params: join.kdf,
            keyset: join.wrapped_keyset.clone(),
            vault_key: join.wrapped_vault_key.clone(),
            index_key: join.wrapped_index_key.clone(),
            device_id,
            device_key: device.wrap(kek, device_id.as_bytes())?,
            epoch: join.epoch,
            retired: join.retired.clone(),
        };
        let row = certify(keyset.signing_key(), device_id, &device.verifying_key())?;
        let devices = HashMap::from([(device_id, device.verifying_key())]);
        let retired = epoch::unwrap_retired(&vault, vault_id, &join.retired)?;
        let keys = RecordKeys {
            vault,
            index,
            device,
            user: keyset,
            retired,
        };
        Ok((
            header,
            Unlocked {
                keys,
                devices,
                user: join.user_public.clone(),
                kek: copy_kek(kek),
            },
            row,
        ))
    }

    pub(crate) fn user_id(&self) -> [u8; 16] {
        self.user_id
    }

    /// Rekey (`docs/tech/sharing.md` § Rekey): new account block under `kek` (new Secret
    /// Key), current vault key re-wrapped to the new user key, new device certified by it.
    pub(crate) fn rekeyed(
        &self,
        kek: &Kek,
        keyset: &UserKeyset,
        salt: Salt,
        keys: &RecordKeys,
    ) -> Result<(Self, SigningKey, DeviceRow)> {
        let v = self.vault_id.as_bytes();
        let device_id = DeviceId::new_random();
        let device = SigningKey::generate()?;
        let header = Self {
            vault_id: self.vault_id,
            user_id: self.user_id,
            salt,
            params: self.params,
            keyset: keyset.wrap(kek, &self.user_id)?,
            vault_key: seal_vault_key(&keyset.public_key()?, &keys.vault, v, &self.user_id)?,
            index_key: self.index_key.clone(),
            device_id,
            device_key: device.wrap(kek, device_id.as_bytes())?,
            epoch: self.epoch,
            retired: self.retired.clone(),
        };
        let row = this_device_row(keyset, self.user_id, device_id, &device)?;
        Ok((header, device, row))
    }

    pub(crate) fn params(&self) -> KdfParams {
        self.params
    }

    /// Header for this account's first device in a shared vault: account block from `self`
    /// (any vault of the account), vault keys from this member's wrap in `keys`.
    pub(crate) fn member_of(
        &self,
        kek: &Kek,
        vault_id: VaultId,
        keys: &KeyEpoch,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let keyset = unwrap_keyset(kek, &self.keyset, &self.user_id)?;
        let v = vault_id.as_bytes();
        let wrap = keys.wrap_for(&self.user_id).ok_or(Error::NotMember)?;
        let vault = open_vault_key(&keyset, wrap, v, &self.user_id)?;
        let index = unwrap_key(&vault, &keys.index_key, &Aad::index_key(v))?;
        let retired = epoch::unwrap_retired(&vault, vault_id, &keys.retired)?;
        let device_id = DeviceId::new_random();
        let device = SigningKey::generate()?;
        let header = Self {
            vault_id,
            user_id: self.user_id,
            salt: self.salt,
            params: self.params,
            keyset: self.keyset.clone(),
            vault_key: wrap.to_vec(),
            index_key: keys.index_key.clone(),
            device_id,
            device_key: device.wrap(kek, device_id.as_bytes())?,
            epoch: keys.epoch,
            retired: keys.retired.clone(),
        };
        let row = this_device_row(&keyset, self.user_id, device_id, &device)?;
        let user = keyset.public_key()?;
        let devices = HashMap::from([(device_id, device.verifying_key())]);
        let keys = RecordKeys {
            vault,
            index,
            device,
            user: keyset,
            retired,
        };
        Ok((
            header,
            Unlocked {
                keys,
                devices,
                user,
                kek: copy_kek(kek),
            },
            row,
        ))
    }

    /// Header of a service account's cache of a vault (`docs/tech/machine-secrets.md`): the
    /// account block is the service keyset wrapped under a throwaway `kek`, the device is
    /// the token's.
    pub(crate) fn service(
        kek: &Kek,
        user_id: [u8; 16],
        keyset: UserKeyset,
        device: (DeviceId, SigningKey, DeviceRow),
        vault_id: VaultId,
        keys: &KeyEpoch,
    ) -> Result<(Self, Unlocked, DeviceRow)> {
        let (device_id, device_key, row) = device;
        let v = vault_id.as_bytes();
        let wrap = keys.wrap_for(&user_id).ok_or(Error::NotMember)?;
        let vault = open_vault_key(&keyset, wrap, v, &user_id)?;
        let index = unwrap_key(&vault, &keys.index_key, &Aad::index_key(v))?;
        let retired = epoch::unwrap_retired(&vault, vault_id, &keys.retired)?;
        let header = Self {
            vault_id,
            user_id,
            salt: Salt::generate()?,
            params: KdfParams::V1,
            keyset: keyset.wrap(kek, &user_id)?,
            vault_key: wrap.to_vec(),
            index_key: keys.index_key.clone(),
            device_id,
            device_key: device_key.wrap(kek, device_id.as_bytes())?,
            epoch: keys.epoch,
            retired: keys.retired.clone(),
        };
        let user = keyset.public_key()?;
        let devices = HashMap::from([(device_id, device_key.verifying_key())]);
        let keys = RecordKeys {
            vault,
            index,
            device: device_key,
            user: keyset,
            retired,
        };
        Ok((
            header,
            Unlocked {
                keys,
                devices,
                user,
                kek: copy_kek(kek),
            },
            row,
        ))
    }

    /// What another device needs to join (all secret parts stay wrapped), signed.
    pub(crate) fn join_info(&self, keyset: &UserKeyset) -> Result<JoinInfo> {
        let mut info = JoinInfo {
            user_id: self.user_id,
            salt: self.salt,
            kdf: self.params,
            wrapped_keyset: self.keyset.clone(),
            user_public: keyset.public_key()?,
            wrapped_vault_key: self.vault_key.clone(),
            wrapped_index_key: self.index_key.clone(),
            revocations: Vec::new(),
            epoch: self.epoch,
            retired: self.retired.clone(),
            entries: Vec::new(),
            signer: None,
            signature: None,
            checkpoint: None,
            checkpoint_acks: Vec::new(),
        };
        info.sign(keyset.signing_key())?;
        Ok(info)
    }

    pub(crate) fn write(&self, conn: &rusqlite::Connection) -> Result<()> {
        let set = |key: &str, value: &dyn rusqlite::ToSql| set_meta(conn, key, value);
        set("format_version", &FORMAT_VERSION)?;
        set("vault_id", self.vault_id.as_bytes())?;
        set("user_id", &self.user_id)?;
        set("kdf_salt", self.salt.as_bytes())?;
        set("kdf_m_kib", &self.params.m_cost_kib())?;
        set("kdf_t", &self.params.t_cost())?;
        set("kdf_p", &self.params.p_cost())?;
        set("user_keyset", &self.keyset)?;
        set("vault_key", &self.vault_key)?;
        set("index_key", &self.index_key)?;
        set("device_id", self.device_id.as_bytes())?;
        set("device_key", &self.device_key)?;
        self.write_keys(conn)
    }

    /// Any missing or malformed value means "not a vault": [`Error::Format`].
    pub(crate) fn read(store: &Store) -> Result<Self> {
        match get::<i64>(store, "format_version")? {
            FORMAT_VERSION => {}
            v if v > FORMAT_VERSION => return Err(Error::NewerFormat),
            _ => return Err(Error::Format),
        }
        let params = KdfParams::known(
            get(store, "kdf_m_kib")?,
            get(store, "kdf_t")?,
            get(store, "kdf_p")?,
        )
        .ok_or(Error::Format)?;
        Ok(Self {
            vault_id: VaultId::from_bytes(get(store, "vault_id")?),
            user_id: get(store, "user_id")?,
            salt: Salt::from_bytes(get(store, "kdf_salt")?),
            params,
            keyset: get(store, "user_keyset")?,
            vault_key: get(store, "vault_key")?,
            index_key: get(store, "index_key")?,
            device_id: DeviceId::from_bytes(get(store, "device_id")?),
            device_key: get(store, "device_key")?,
            epoch: get(store, "key_epoch")?,
            retired: minicbor::decode(&get::<Vec<u8>>(store, "retired_keys")?)
                .map_err(|_| Error::Format)?,
        })
    }

    /// KEK from password and Secret Key; not checked yet (see [`Self::open`]).
    pub(crate) fn kek(&self, password: &SecretString, secret_key: &SecretKey) -> Result<Kek> {
        Ok(derive_kek(password, secret_key, &self.salt, &self.params)?)
    }

    pub(crate) fn kdf(&self) -> (Salt, KdfParams) {
        (self.salt, self.params)
    }

    /// [`Error::Unlock`] unless `kek` opens this header's user keyset.
    pub(crate) fn check_kek(&self, kek: &Kek) -> Result<()> {
        unwrap_keyset(kek, &self.keyset, &self.user_id).map(drop)
    }

    /// A wrong KEK fails at the keyset unwrap: [`Error::Unlock`].
    /// Later failures mean a damaged or tampered header.
    pub(crate) fn open(&self, store: &Store, kek: &Kek) -> Result<Unlocked> {
        let keyset = unwrap_keyset(kek, &self.keyset, &self.user_id)?;
        let v = self.vault_id.as_bytes();
        let vault = open_vault_key(&keyset, &self.vault_key, v, &self.user_id)?;
        let index = unwrap_key(&vault, &self.index_key, &Aad::index_key(v))?;
        let device = SigningKey::unwrap(kek, &self.device_key, self.device_id.as_bytes())?;
        let user = keyset.public_key()?;
        let roster = crate::members::load_roster(store, self.vault_id)?;
        let auth: &dyn Authority = match &roster {
            Some(r) => r,
            None => user.signing(),
        };
        let devices = trusted_devices(store, auth)?;
        if devices.get(&self.device_id) != Some(&device.verifying_key()) {
            return Err(Error::Format);
        }
        let retired = epoch::unwrap_retired(&vault, self.vault_id, &self.retired)?;
        let keys = RecordKeys {
            vault,
            index,
            device,
            user: keyset,
            retired,
        };
        Ok(Unlocked {
            keys,
            devices,
            user,
            kek: copy_kek(kek),
        })
    }
}

fn unwrap_keyset(kek: &Kek, blob: &[u8], user_id: &[u8; 16]) -> Result<UserKeyset> {
    UserKeyset::unwrap(kek, blob, user_id).map_err(|e| match e {
        rs_pass_crypto::Error::Decrypt | rs_pass_crypto::Error::Format => Error::Unlock,
        other => Error::Crypto(other),
    })
}

fn get<T: rusqlite::types::FromSql>(store: &Store, key: &str) -> Result<T> {
    store.meta(key).ok().flatten().ok_or(Error::Format)
}

fn certify(user: &SigningKey, id: DeviceId, key: &VerifyingKey) -> Result<DeviceRow> {
    let label = DeviceLabel::this_platform(None);
    let cert = DeviceCert::issue(user, id, key, crate::session::now(), label)?;
    Ok(DeviceRow {
        id,
        verifying_key: key.to_bytes(),
        cert: cert.to_cbor()?,
    })
}

/// As [`certify`], with the certificate naming the account `user_id`.
fn this_device_row(
    keyset: &UserKeyset,
    user_id: [u8; 16],
    id: DeviceId,
    device: &SigningKey,
) -> Result<DeviceRow> {
    let cert = DeviceCert::issue_as(
        keyset.signing_key(),
        Some(user_id),
        id,
        &device.verifying_key(),
        crate::session::now(),
        DeviceLabel::this_platform(None),
    )?;
    Ok(DeviceRow {
        id,
        verifying_key: device.verifying_key().to_bytes(),
        cert: cert.to_cbor()?,
    })
}

/// Devices whose certificate verifies under the user signing key; others are ignored.
pub(crate) fn trusted_devices(
    store: &Store,
    auth: &dyn Authority,
) -> Result<HashMap<DeviceId, VerifyingKey>> {
    let mut out = HashMap::new();
    for row in store.devices()? {
        let Ok(cert) = DeviceCert::from_cbor(&row.cert) else {
            continue;
        };
        if cert.device_id == row.id
            && cert.device_key.to_bytes() == row.verifying_key
            && auth.certify(&cert).is_ok()
        {
            out.insert(row.id, cert.device_key);
        }
    }
    Ok(out)
}
