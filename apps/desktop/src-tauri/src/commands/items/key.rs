//! An item ID can occur in two vaults after a move failure or vault recreation.
//! The item routes and commands use `vault:item`. Older links must resolve uniquely.

use rs_pass_model::{DeviceId, Hlc, Item, ItemId, VaultId};
use rs_pass_vault::Vault;

use crate::error::{CommandResult, ErrorCode};
use crate::item_view::{parse_id, parse_vault_id};
use crate::state::{Account, Session};

#[derive(Clone, Copy)]
pub(crate) struct ItemKey {
    pub vault: Option<VaultId>,
    pub item: ItemId,
}

impl From<ItemId> for ItemKey {
    fn from(item: ItemId) -> Self {
        Self { vault: None, item }
    }
}

impl ItemKey {
    pub fn parse(key: &str) -> CommandResult<Self> {
        match key.split_once(':') {
            Some((vault, id)) => Ok(Self {
                vault: Some(parse_vault_id(vault)?),
                item: parse_id(id)?,
            }),
            None => Ok(parse_id(key)?.into()),
        }
    }

    pub fn resolve(self, account: &mut Account) -> CommandResult<&mut Vault> {
        match self.vault {
            Some(vault) => account.vault(vault).filter(|v| v.has_item(self.item)),
            None => account.holding(self.item),
        }
        .ok_or_else(|| ErrorCode::NotFound.into())
    }

    pub fn with<T>(
        self,
        s: &Session,
        f: impl FnOnce(&mut Vault, ItemId) -> CommandResult<T>,
    ) -> CommandResult<T> {
        s.with_account(|a| f(self.resolve(a)?, self.item))
    }
}

pub(crate) fn qualified(vault: VaultId, item: ItemId) -> String {
    format!("{vault}:{item}")
}

/// Include the writer as well as the clock. Two devices can produce the same HLC.
pub(crate) fn revision(item: &Item, hlc: Hlc, device: DeviceId) -> String {
    format!(
        "{}:{}@{device}",
        qualified(item.vault_id, item.id),
        super::version_id(hlc)
    )
}
