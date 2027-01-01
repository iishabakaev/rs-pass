//! Authenticated usage requests detached from the vault before network I/O.

use rs_pass_crypto::SigningKey;
use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{AccountLookup, Login, ServerTransport};
use rs_pass_sync_proto::DeviceCert;
use rs_pass_sync_proto::membership::Role;
use rs_pass_sync_proto::server::VaultUsage;

use crate::{Error, Result, Vault};

/// Snapshot of the attached server and device credentials; no vault is needed to request usage.
pub struct SyncServerTransport {
    server: String,
    vault_id: VaultId,
    device_id: DeviceId,
    device_key: SigningKey,
    cert: DeviceCert,
}

impl core::fmt::Debug for SyncServerTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncServerTransport")
            .finish_non_exhaustive()
    }
}

impl SyncServerTransport {
    /// Probe the configured server without sending credentials or an email address.
    ///
    /// # Errors
    /// Invalid URL, network or malformed capability response.
    pub fn supports_account_discovery(&self) -> Result<bool> {
        Ok(ServerTransport::supports_account_discovery(
            &self.server,
            self.vault_id,
        )?)
    }

    /// Look up a candidate on the configured account directory, outside the vault lock.
    ///
    /// # Errors
    /// Invalid input, authentication, network or malformed response.
    pub fn lookup_account(self, email: &str) -> Result<AccountLookup> {
        let login = Login {
            device_id: self.device_id,
            device_key: &self.device_key,
            cert: self.cert,
        };
        Ok(ServerTransport::lookup_account(
            &self.server,
            self.vault_id,
            &login,
            email,
        )?)
    }

    /// Authenticate and read usage outside the vault lock, without syncing records.
    /// `None` means the server does not support usage.
    /// Blocking; run outside async runtimes and off the UI thread.
    ///
    /// # Errors
    /// [`Error::Revoked`], authentication, network, malformed response or other server errors.
    pub fn usage(self) -> Result<Option<VaultUsage>> {
        let login = Login {
            device_id: self.device_id,
            device_key: &self.device_key,
            cert: self.cert,
        };
        let result = ServerTransport::open(&self.server, self.vault_id)?
            .log_in(&login)
            .and_then(|transport| transport.usage());
        match result {
            Err(rs_pass_sync_client::Error::Revoked) => Err(Error::Revoked),
            other => other.map_err(Into::into),
        }
    }
}

impl Vault {
    /// Snapshot the configured directory transport for a current vault owner.
    ///
    /// # Errors
    /// The vault is archived or this account is not an owner, or storage errors.
    pub fn account_directory_transport(&self) -> Result<Option<SyncServerTransport>> {
        if self.my_role()? != Some(Role::Owner) {
            return Err(Error::NotOwner);
        }
        self.check_writable()?;
        self.sync_server_transport()
    }

    /// Snapshot attached server credentials without network I/O or local sync changes.
    /// Release any vault lock before calling [`SyncServerTransport::usage`].
    /// `None` means no sync server is attached (including folder and P2P vaults).
    ///
    /// # Errors
    /// Storage or device certificate errors.
    pub fn sync_server_transport(&self) -> Result<Option<SyncServerTransport>> {
        let Some(server) = self.sync_server()? else {
            return Ok(None);
        };
        Ok(Some(SyncServerTransport {
            server,
            vault_id: self.id(),
            device_id: self.author.device,
            device_key: self.keys.device.duplicate(),
            cert: self.own_cert()?,
        }))
    }
}
