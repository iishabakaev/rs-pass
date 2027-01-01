//! Unlocked vaults of the account: one master password + Secret Key (one KEK) opens all
//! (`docs/tech/sharing.md` § Accounts and vault files).

use rs_pass_crypto::Kek;
use rs_pass_model::{ItemId, VaultId};
use rs_pass_vault::Vault;

pub struct Account {
    /// Personal vault first.
    vaults: Vec<Vault>,
    pub(super) travel: Vec<VaultId>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("vaults", &self.vaults.len())
            .finish_non_exhaustive()
    }
}

impl Account {
    pub fn new(personal: Vault) -> Self {
        Self {
            vaults: vec![personal],
            travel: Vec::new(),
        }
    }

    pub fn add(&mut self, vault: Vault) {
        self.vaults.push(vault);
    }

    pub(super) fn set_travel(&mut self, hidden: Vec<VaultId>) {
        let personal = self.personal_id();
        self.vaults
            .retain(|vault| vault.id() == personal || !hidden.contains(&vault.id()));
        self.travel = hidden;
    }

    /// Takes vault `id` out of the account; never the personal vault.
    pub fn remove(&mut self, id: VaultId) -> Option<Vault> {
        let i = self.vaults.iter().position(|v| v.id() == id)?;
        (i > 0).then(|| self.vaults.remove(i))
    }

    /// The account key every vault of the account opens with (held by the open vaults,
    /// zeroized on lock).
    /// Personal vault first.
    pub fn into_vaults(self) -> Vec<Vault> {
        self.vaults
    }

    pub fn kek(&self) -> &Kek {
        self.vaults[0].kek()
    }

    pub fn personal(&mut self) -> &mut Vault {
        &mut self.vaults[0]
    }

    pub fn personal_id(&self) -> VaultId {
        self.vaults[0].id()
    }

    pub fn anchor(&self) -> &Vault {
        &self.vaults[0]
    }

    fn hidden_anchor_offset(&self) -> usize {
        usize::from(self.travel.contains(&self.personal_id()))
    }

    pub fn vaults(&self) -> &[Vault] {
        &self.vaults[self.hidden_anchor_offset()..]
    }

    pub fn vaults_mut(&mut self) -> &mut [Vault] {
        let offset = self.hidden_anchor_offset();
        &mut self.vaults[offset..]
    }

    pub fn vault(&mut self, id: VaultId) -> Option<&mut Vault> {
        self.vaults_mut().iter_mut().find(|v| v.id() == id)
    }

    /// The account key with vault `id` (not the personal one), for work that needs both.
    pub fn with_kek(&mut self, id: VaultId) -> Option<(&Kek, &mut Vault)> {
        let i = self.vaults.iter().position(|v| v.id() == id)?;
        if i == 0 {
            return None;
        }
        let (head, tail) = self.vaults.split_at_mut(i);
        Some((head[0].kek(), &mut tail[0]))
    }

    /// The vaults at `from` and `to` (different ids) for moving items between them.
    pub fn pair(&mut self, from: VaultId, to: VaultId) -> Option<(&mut Vault, &mut Vault)> {
        let vaults = self.vaults_mut();
        let i = vaults.iter().position(|v| v.id() == from)?;
        let j = vaults.iter().position(|v| v.id() == to)?;
        if i == j {
            return None;
        }
        let (low, high) = vaults.split_at_mut(i.max(j));
        let (a, b) = (&mut low[i.min(j)], &mut high[0]);
        Some(if i < j { (a, b) } else { (b, a) })
    }

    /// Only vault holding `item` (active or trashed), from the in-memory index; nothing decrypted.
    pub fn holding(&mut self, item: ItemId) -> Option<&mut Vault> {
        let mut matches = self.vaults_mut().iter_mut().filter(|v| v.has_item(item));
        let only = matches.next()?;
        matches.next().is_none().then_some(only)
    }
}
