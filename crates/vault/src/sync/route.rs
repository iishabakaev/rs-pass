//! An arbitrary server prefix can be a credential. Only the attachment marker
//! is public, so locked backup inspection still knows which log to reconcile.
use rusqlite::{Transaction, TransactionBehavior};
use zeroize::Zeroizing;

use super::SERVER;
use crate::store::{Store, set_meta};
use crate::{Error, Result, Vault};

pub(super) const LOCAL: &str = "local:v1";

impl Vault {
    /// Does a locked file still have a legacy address that must be protected
    /// before making a copy? Reading the address itself requires an unlock.
    ///
    /// # Errors
    /// Storage or file format errors.
    pub fn server_migration_required(path: &std::path::Path) -> Result<bool> {
        Self::legacy_server(&Store::open(path)?)
    }

    pub(crate) fn legacy_server(store: &Store) -> Result<bool> {
        Ok(store.conn().query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key=?1 AND value<>?2)",
            [SERVER, LOCAL],
            |row| row.get(0),
        )?)
    }

    /// Complete attached address for connections or an explicit reveal.
    /// Use [`Self::sync_server_label`] for status and hints.
    ///
    /// # Errors
    /// Storage or local-key errors, including a failed legacy migration.
    pub fn sync_server(&self) -> Result<Option<String>> {
        let Some(address) = self.store.meta::<String>(SERVER)? else {
            return Ok(None);
        };
        if address == LOCAL {
            let bytes = Zeroizing::new(self.local_get(SERVER)?.ok_or(Error::Format)?);
            return Ok(Some(
                std::str::from_utf8(&bytes)
                    .map_err(|_| Error::Format)?
                    .to_owned(),
            ));
        }
        let db = self.store.conn();
        let tx = db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(db, TransactionBehavior::Immediate))
            .transpose()?;
        // Never install the old address over a concurrent detach or replacement.
        let unchanged: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key=?1 AND value=?2)",
            [SERVER, &address],
            |row| row.get(0),
        )?;
        if !unchanged {
            return Err(Error::NotAttached);
        }
        self.write_server(&address)?;
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(Some(address))
    }

    pub(crate) fn save_server(&mut self, address: &str) -> Result<()> {
        self.batch(|v| v.write_server(address))
    }

    fn write_server(&self, address: &str) -> Result<()> {
        self.check_session_header()?;
        self.store_local(SERVER, address.as_bytes())?;
        set_meta(self.store.conn(), SERVER, &LOCAL)
    }

    /// The public origin and a placeholder for any hidden deployment prefix.
    ///
    /// # Errors
    /// As for [`Self::sync_server`].
    pub fn sync_server_label(&self) -> Result<Option<String>> {
        Ok(self
            .sync_server()?
            .map(|address| Self::server_label(&Zeroizing::new(address))))
    }

    /// Display an address without exposing a route, credentials or URL parameters.
    #[must_use]
    pub fn server_label(address: &str) -> String {
        let Ok(url) = url::Url::parse(address) else {
            return "…".into();
        };
        let mut label = url.origin().ascii_serialization();
        if url.path() != "/" {
            label.push_str("/…");
        }
        label
    }
}
