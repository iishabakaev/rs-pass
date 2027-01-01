//! Service accounts: created by an owner, token shown once, opened by machines
//! (`docs/tech/machine-secrets.md`).

use std::path::Path;

use base32ct::{Base32Unpadded, Encoding};
use rs_pass_crypto::{DataKey, Kek, SigningKey, SymmetricKey, UserKeyset};
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{ServerTransport, Transport};
use rs_pass_sync_proto::membership::{MemberKey, Role, UserId};
use rs_pass_sync_proto::service::{Anchor, PREFIX, TokenWire};
use rs_pass_sync_proto::{DeviceCert, DeviceLabel};
use zeroize::Zeroizing;

use crate::header::Header;
use crate::store::{DeviceRow, Store, add_device, set_meta};
use crate::sync::shared::{join_roster, store_membership};
use crate::{Error, Result, SyncReport, Vault};

mod operation_log;

impl Error {
    /// The last service sync refused the account, its device or its pinned vault.
    #[must_use]
    pub fn denies_service_access(&self) -> bool {
        use rs_pass_sync_client::Error as TransportError;
        matches!(
            self,
            Self::NotMember
                | Self::Revoked
                | Self::Rekeyed
                | Self::FolderMismatch
                | Self::KeyEpochConflict
                | Self::Sync(
                    TransportError::Unauthorized
                        | TransportError::Revoked
                        | TransportError::Server {
                            status: 401 | 403 | 404,
                            ..
                        }
                )
        )
    }
}

/// A machine's identity from its token. Zeroized on drop; not printed by `Debug`.
pub struct ServiceAccount {
    user_id: UserId,
    keyset: UserKeyset,
    device_id: DeviceId,
    device_key: SigningKey,
    /// `DeviceCert` CBOR, kept so writing a token allocates nothing but its own buffers.
    cert: Vec<u8>,
    server: String,
    vaults: Vec<VaultId>,
    anchors: Vec<Anchor>,
}

impl core::fmt::Debug for ServiceAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceAccount")
            .field("vault_count", &self.vaults.len())
            .finish_non_exhaustive()
    }
}

impl ServiceAccount {
    pub(crate) fn certificate(&self) -> &[u8] {
        &self.cert
    }

    /// # Errors
    /// [`Error::Format`] if not an `rsst1-` token.
    pub fn parse(text: &str) -> Result<Self> {
        let (wire, keyset, device_key) = TokenWire::parse(text).map_err(|_| Error::Format)?;
        Ok(Self {
            user_id: wire.user_id,
            keyset,
            device_id: wire.device_id,
            device_key,
            cert: wire.cert.clone(),
            server: wire.server.clone(),
            vaults: wire.vaults.clone(),
            anchors: wire.anchors.clone(),
        })
    }

    /// The token text again. Every buffer holding key material is sized up front and
    /// zeroized: a growing `Vec` or `String` would free unzeroized copies of the keyset.
    ///
    /// # Errors
    /// Encoding errors only.
    pub fn to_text(&self) -> Result<Zeroizing<String>> {
        let wire = TokenWire {
            user_id: self.user_id,
            seeds: *self.keyset.to_seeds(),
            device_id: self.device_id,
            device_seed: *self.device_key.transport_seed(),
            server: self.server.clone(),
            vaults: self.vaults.clone(),
            cert: self.cert.clone(),
            anchors: self.anchors.clone(),
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(minicbor::len(&wire)));
        minicbor::encode(&wire, &mut *bytes).map_err(|_| Error::Format)?;
        let mut text = Zeroizing::new(vec![0u8; Base32Unpadded::encoded_len(&bytes)]);
        let body = Base32Unpadded::encode(&bytes, &mut text).map_err(|_| Error::Format)?;
        let mut out = Zeroizing::new(String::with_capacity(PREFIX.len() + body.len()));
        out.push_str(PREFIX);
        out.push_str(body);
        Ok(out)
    }

    /// Public identity, to add this service account to another vault (`Vault::share`).
    ///
    /// # Errors
    /// [`Error::Format`] only on a broken keyset.
    pub fn member_key(&self) -> Result<MemberKey> {
        Ok(MemberKey {
            user_id: self.user_id,
            public: self.keyset.public_key()?,
        })
    }

    /// Open a dev-secret data key addressed to this account, without server access.
    ///
    /// # Errors
    /// Crypto errors if addressed to another account or tampered.
    pub fn open_user_data_key(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(rs_pass_crypto::open_data_key(&self.keyset, blob, file_id)?)
    }

    /// Name given at creation (its device certificate label), if readable.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        DeviceCert::from_cbor(&self.cert).ok()?.name
    }

    #[must_use]
    pub fn server(&self) -> &str {
        &self.server
    }

    #[must_use]
    pub fn vaults(&self) -> &[VaultId] {
        &self.vaults
    }

    /// Token listing `vault` as well, with its pinned anchor (after its owner added this
    /// account to it).
    ///
    /// # Errors
    /// [`Error::NotMember`] if `vault` has no membership log yet.
    pub fn with_vault(self, vault: &Vault) -> Result<Zeroizing<String>> {
        self.check_server(vault)?;
        self.pin_vault(vault)
    }

    fn check_server(&self, vault: &Vault) -> Result<()> {
        let server = vault.sync_server()?.ok_or(Error::NotAttached)?;
        if ServerTransport::same_server(&self.server, &server)? {
            Ok(())
        } else {
            Err(Error::AlreadyAttached)
        }
    }

    fn pin_vault(mut self, vault: &Vault) -> Result<Zeroizing<String>> {
        let anchor = vault_anchor(vault)?;
        self.anchors.retain(|a| a.vault != anchor.vault);
        self.anchors.push(anchor);
        if !self.vaults.contains(&vault.id()) {
            self.vaults.push(vault.id());
        }
        self.to_text()
    }

    /// Fresh local cache of `vault_id` in a unique subdirectory of `state_dir`, synced
    /// from the server. The keys are wrapped under a process-local key. Dropping the
    /// returned vault removes its cache.
    ///
    /// # Errors
    /// [`Error::NotMember`] if the vault does not list this account; network errors.
    pub fn open(&self, vault_id: VaultId, state_dir: &Path) -> Result<Vault> {
        self.open_with_report(vault_id, state_dir)
            .map(|(vault, _)| vault)
    }

    /// Open a fresh cache and return the first sync report for callers that require
    /// every device log to verify before releasing a field.
    ///
    /// # Errors
    /// The same membership, trust-anchor, storage and transport errors as [`Self::open`].
    pub fn open_with_report(
        &self,
        vault_id: VaultId,
        state_dir: &Path,
    ) -> Result<(Vault, SyncReport)> {
        operation_log::run("open", || self.open_cache(vault_id, state_dir))
    }

    fn open_cache(&self, vault_id: VaultId, state_dir: &Path) -> Result<(Vault, SyncReport)> {
        let join = ServerTransport::open(&self.server, vault_id)?
            .read_join()?
            .ok_or(Error::FolderVaults(0))?;
        let (roster, anchor) = join_roster(&join, vault_id)?.ok_or(Error::NotMember)?;
        let pinned = self.anchors.iter().find(|a| a.vault == vault_id);
        if pinned.is_none_or(|p| p.key != anchor) {
            return Err(Error::FolderMismatch);
        }
        roster.active(&self.user_id).ok_or(Error::NotMember)?;
        let keys = roster.keys.as_ref().ok_or(Error::NotMember)?;
        let kek = Kek::generate()?;
        let row = DeviceRow {
            id: self.device_id,
            verifying_key: self.device_key.verifying_key().to_bytes(),
            cert: self.cert.clone(),
        };
        let device = (self.device_id, self.device_key.duplicate(), row);
        let keyset = UserKeyset::from_seeds(&self.keyset.to_seeds())?;
        let (header, unlocked, device) =
            Header::service(&kek, self.user_id, keyset, device, vault_id, keys)?;
        std::fs::create_dir_all(state_dir).map_err(|source| Error::Io {
            op: "create state directory",
            source,
        })?;
        let mut store = Store::create_service_cache(state_dir)?;
        let tx = store.transaction()?;
        header.write(&tx)?;
        add_device(&tx, &device)?;
        // Fresh caches have no local cursor for this account's existing relay log.
        // Recover it before reading values or signing a new record on this device.
        set_meta(&tx, crate::sync::RESTORED, &true)?;
        store_membership(&tx, &join, vault_id)?;
        tx.commit()?;
        let mut vault = Vault::open_session(store, header, unlocked)?;
        vault.save_server(&self.server)?;
        let report = vault.sync_now()?;
        Ok((vault, report))
    }
}

impl Vault {
    /// New service account member of this vault (server-attached, owners only) with `role`;
    /// keys rotate to include it. Returns its token: show once, never store here.
    ///
    /// # Errors
    /// [`Error::NotOwner`]; [`Error::NotAttached`] unless a server is attached.
    pub fn create_service_account(&mut self, name: &str, role: Role) -> Result<Zeroizing<String>> {
        operation_log::run("create", || self.create_service_member(name, role))
    }

    fn create_service_member(&mut self, name: &str, role: Role) -> Result<Zeroizing<String>> {
        let server = self.sync_server()?.ok_or(Error::NotAttached)?;
        let keyset = UserKeyset::generate()?;
        let user_id = *VaultId::new_random().as_bytes();
        let device_id = DeviceId::new_random();
        let device_key = SigningKey::generate()?;
        let cert = DeviceCert::issue_as(
            keyset.signing_key(),
            Some(user_id),
            device_id,
            &device_key.verifying_key(),
            crate::session::now(),
            DeviceLabel {
                name: Some(name.to_owned()),
                platform: Some("service".to_owned()),
            },
        )?;
        let mut account = ServiceAccount {
            user_id,
            keyset,
            device_id,
            device_key,
            cert: cert.to_cbor()?,
            server,
            vaults: vec![self.id()],
            anchors: Vec::new(),
        };
        self.share(account.member_key()?, role)?;
        account.anchors.push(vault_anchor(self)?);
        set_meta(self.store.conn(), &service_key(&user_id), &name)?;
        account.to_text()
    }

    /// Add an existing service account (created in another vault) with `role` and local
    /// `name`; keys rotate to include it. Returns its token, now listing this vault too: hand
    /// it back to the machine, never store it here.
    ///
    /// # Errors
    /// [`Error::NotOwner`]; as [`Self::share`].
    pub fn add_service_account(
        &mut self,
        account: ServiceAccount,
        name: &str,
        role: Role,
    ) -> Result<Zeroizing<String>> {
        operation_log::run("add", || {
            account.check_server(self)?;
            let user_id = account.user_id;
            self.share(account.member_key()?, role)?;
            set_meta(self.store.conn(), &service_key(&user_id), &name)?;
            account.pin_vault(self)
        })
    }

    /// Service accounts created or added here: user id and local name.
    ///
    /// # Errors
    /// Storage errors.
    pub fn service_accounts(&self) -> Result<Vec<(UserId, String)>> {
        let mut out = Vec::new();
        for m in self.members()? {
            if let Some(name) = self.store.meta::<String>(&service_key(&m.key.user_id))? {
                out.push((m.key.user_id, name));
            }
        }
        Ok(out)
    }
}

fn vault_anchor(vault: &Vault) -> Result<Anchor> {
    let key = vault
        .store
        .meta::<Vec<u8>>(crate::members::ANCHOR)?
        .ok_or(Error::NotMember)?;
    Ok(Anchor {
        vault: vault.id(),
        key: key.try_into().map_err(|_| Error::Format)?,
    })
}

fn service_key(user_id: &UserId) -> String {
    use std::fmt::Write as _;
    user_id.iter().fold(String::from("sa."), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}
