use minicbor::{CborLen, Decode, Encode};

use crate::{CustomFieldId, ItemId, ItemKind, PasswordHistoryEntry, SecretText, VaultId};

/// Old passwords a login keeps (`docs/product/item-types.md`).
pub const PASSWORD_HISTORY: usize = 20;

/// Unix time in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Encode, Decode, CborLen)]
#[cbor(transparent)]
pub struct Timestamp(#[n(0)] pub i64);

/// Decrypted item: common fields plus type-specific [`ItemKind`].
/// Revisions live in the vault (`rs_pass_vault::Revision`), not here.
#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Item {
    #[n(0)]
    pub id: ItemId,
    #[n(1)]
    pub vault_id: VaultId,
    #[n(2)]
    pub title: String,
    #[n(3)]
    pub tags: Vec<String>,
    #[n(4)]
    pub favorite: bool,
    #[n(5)]
    pub notes: Option<SecretText>,
    #[n(6)]
    pub custom: Vec<CustomField>,
    #[n(7)]
    pub created: Timestamp,
    #[n(8)]
    pub modified: Timestamp,
    #[n(9)]
    pub kind: ItemKind,
    /// In trash since; purged after 30 days.
    #[n(10)]
    pub deleted_at: Option<Timestamp>,
    #[n(11)]
    pub attachments: crate::Attachments,
}

impl Item {
    /// Gives every custom field without an id a fresh one.
    pub fn assign_custom_ids(&mut self) {
        for field in self.custom.iter_mut().filter(|f| f.id.is_none()) {
            field.id = Some(CustomFieldId::new_random());
        }
    }

    /// If this login replaced (or cleared) the password of `prev`, appends the old
    /// password to `password_history`, unless it is already the newest entry. Keeps the
    /// newest [`PASSWORD_HISTORY`] entries.
    pub fn record_password_change(&mut self, prev: &Self) {
        let (ItemKind::Login(login), ItemKind::Login(old)) = (&mut self.kind, &prev.kind) else {
            return;
        };
        let Some(old) = &old.password else { return };
        let same = |p: &SecretText| p.expose() == old.expose();
        if login.password.as_ref().is_some_and(same)
            || login
                .password_history
                .last()
                .is_some_and(|e| same(&e.password))
        {
            return;
        }
        login.password_history.push(PasswordHistoryEntry {
            password: old.clone(),
            replaced: self.modified,
        });
        let excess = login
            .password_history
            .len()
            .saturating_sub(PASSWORD_HISTORY);
        login.password_history.drain(..excess);
    }
}

#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct CustomField {
    #[n(0)]
    pub label: String,
    #[n(1)]
    pub kind: CustomKind,
    #[n(2)]
    pub value: SecretText,
    #[n(3)]
    pub section: Option<String>,
    /// `None` in records written before ids existed; [`Item::assign_custom_ids`] fills it.
    #[n(4)]
    pub id: Option<CustomFieldId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(index_only)]
pub enum CustomKind {
    #[n(0)]
    Text,
    #[n(1)]
    Hidden,
    #[n(2)]
    Url,
    #[n(3)]
    Email,
    #[n(4)]
    Phone,
    #[n(5)]
    Date,
    #[n(6)]
    Totp,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Login;

    fn login(password: Option<&str>, modified: i64) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::new_random(),
            title: "Mail".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(1),
            modified: Timestamp(modified),
            deleted_at: None,
            attachments: crate::Attachments::default(),
            kind: ItemKind::Login(Login {
                password: password.map(|p| SecretText::from(p.to_owned())),
                ..Login::default()
            }),
        }
    }

    fn history(item: &Item) -> Vec<(&str, i64)> {
        match &item.kind {
            ItemKind::Login(l) => l
                .password_history
                .iter()
                .map(|e| (e.password.expose(), e.replaced.0))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[test]
    fn changed_password_moves_old_one_to_history() {
        let mut next = login(Some("new"), 5);
        next.record_password_change(&login(Some("old"), 2));
        assert_eq!(history(&next), [("old", 5)]);
    }

    #[test]
    fn cleared_password_moves_old_one_to_history() {
        let mut next = login(None, 5);
        next.record_password_change(&login(Some("old"), 2));
        assert_eq!(history(&next), [("old", 5)]);
    }

    #[test]
    fn unchanged_or_already_recorded_password_adds_nothing() {
        let prev = login(Some("old"), 2);
        let mut same = login(Some("old"), 5);
        same.record_password_change(&prev);
        assert_eq!(history(&same), []);

        let mut recorded = login(Some("new"), 5);
        recorded.record_password_change(&prev);
        recorded.record_password_change(&prev);
        assert_eq!(history(&recorded), [("old", 5)]);
    }

    #[test]
    fn missing_custom_ids_are_filled_and_existing_kept() {
        let kept = CustomFieldId::new_random();
        let field = |id| CustomField {
            label: "PIN".into(),
            kind: CustomKind::Hidden,
            value: SecretText::from("1234".to_owned()),
            section: None,
            id,
        };
        let mut item = login(None, 1);
        item.custom = vec![field(Some(kept)), field(None)];
        item.assign_custom_ids();
        assert_eq!(item.custom[0].id, Some(kept));
        assert!(item.custom[1].id.is_some_and(|id| id != kept));
    }

    #[test]
    fn custom_field_without_id_decodes() -> crate::Result<()> {
        #[derive(Encode)]
        #[cbor(map)]
        struct Legacy {
            #[n(0)]
            label: String,
            #[n(1)]
            kind: CustomKind,
            #[n(2)]
            value: String,
        }
        let bytes = minicbor::to_vec(Legacy {
            label: "PIN".into(),
            kind: CustomKind::Hidden,
            value: "1234".into(),
        })
        .map_err(|_| crate::Error::Encode { what: "legacy" })?;
        let field: CustomField = minicbor::decode(&bytes).map_err(|e| crate::Error::Decode {
            what: "custom field",
            reason: e.to_string(),
        })?;
        assert!(field.id.is_none());
        assert_eq!(field.value.expose(), "1234");
        Ok(())
    }
}
