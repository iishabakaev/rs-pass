//! Health findings dismissed per item (`docs/product/health.md` § Dismissing): stored in the
//! login or card itself, so encrypted and synced like any edit.

use rs_pass_model::{Dismissal, Finding, ItemId, ItemKind};

use crate::{Error, Result, Vault};

impl Vault {
    /// Dismiss `finding` on login or card `id` (replacing an earlier dismissal of it).
    /// Password findings come back once the password changes (`rs_pass_health::is_dismissed`).
    ///
    /// # Errors
    /// [`Error::NotFound`] for an unknown id or another item type; [`Error::ReadOnly`];
    /// storage and crypto errors.
    pub fn dismiss_finding(&mut self, id: ItemId, finding: Finding) -> Result<()> {
        self.edit_dismissals(id, |list| {
            list.retain(|d| d.finding != finding);
            list.push(Dismissal {
                finding,
                at: crate::session::now(),
            });
        })
    }

    /// Show `finding` on item `id` again.
    ///
    /// # Errors
    /// As [`Self::dismiss_finding`].
    pub fn restore_finding(&mut self, id: ItemId, finding: Finding) -> Result<()> {
        self.edit_dismissals(id, |list| list.retain(|d| d.finding != finding))
    }

    /// Hide or restore the passkey upgrade suggestion on a login.
    ///
    /// # Errors
    /// As [`Self::dismiss_finding`].
    pub fn hide_passkey_upgrade(&mut self, id: ItemId, hide: bool) -> Result<()> {
        let mut item = self.get(id)?;
        let ItemKind::Login(login) = &mut item.kind else {
            return Err(Error::NotFound(id));
        };
        if login.hide_passkey_upgrade == hide {
            return Ok(());
        }
        login.hide_passkey_upgrade = hide;
        self.put(item)
    }

    fn edit_dismissals(
        &mut self,
        id: ItemId,
        edit: impl FnOnce(&mut Vec<Dismissal>),
    ) -> Result<()> {
        let mut item = self.get(id)?;
        let list = match &mut item.kind {
            ItemKind::Login(l) => &mut l.dismissed,
            ItemKind::Card(c) => &mut c.dismissed,
            _ => return Err(Error::NotFound(id)),
        };
        let before = list.clone();
        edit(list);
        if *list == before {
            return Ok(());
        }
        self.put(item)
    }
}
