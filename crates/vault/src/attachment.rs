use rs_pass_model::{ItemId, SecretBytes};

use crate::{Result, Vault};

impl Vault {
    /// Attach a named file to the latest active revision.
    ///
    /// # Errors
    /// Rejects read-only or trashed items, duplicate names and size limits.
    pub fn add_attachment(&mut self, id: ItemId, name: String, bytes: SecretBytes) -> Result<()> {
        self.edit_active(id, |item| Ok(item.attachments.add(name, bytes)?))
    }

    /// Remove a named file. Restoring an earlier item revision also restores its files.
    ///
    /// # Errors
    /// Rejects read-only or trashed items and absent files.
    pub fn remove_attachment(&mut self, id: ItemId, name: &str) -> Result<()> {
        self.edit_active(id, |item| Ok(item.attachments.remove(name)?))
    }
}
