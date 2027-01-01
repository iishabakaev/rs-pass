//! Duplicate an item (`docs/product/desktop.md` § Layout).

use rs_pass_model::{ItemId, ItemKind};

use crate::session::now;
use crate::{Result, Vault};

impl Vault {
    /// New item in this vault with the fields of `id` and `title`: fresh id, times and custom
    /// field ids, out of trash, no earlier versions. A login loses its passkeys (credential
    /// ids must stay unique) and password history.
    ///
    /// # Errors
    /// [`crate::Error::NotFound`]; [`crate::Error::ReadOnly`]; storage or crypto errors.
    pub fn duplicate(&mut self, id: ItemId, title: String) -> Result<ItemId> {
        self.check_writable()?;
        let mut item = self.get(id)?;
        item.id = ItemId::new_random();
        item.title = title;
        item.created = now();
        item.deleted_at = None;
        for field in &mut item.custom {
            field.id = None;
        }
        if let ItemKind::Login(login) = &mut item.kind {
            login.passkeys.clear();
            login.password_history.clear();
        }
        let new_id = item.id;
        self.put(item)?;
        Ok(new_id)
    }
}
