//! Explicit source selection for mobile counter-code requests.

use rs_pass_model::{CustomField, Item, ItemKind};
use rs_pass_vault::{CustomHotpField, Scope, SelectedHotpField};
use secrecy::ExposeSecret as _;

use crate::suggest::{self, CredentialKind, Suggestion, Target};
use crate::{CounterCode, FfiError, Result, UnlockedAccount};

/// Destination shown in the native confirmation. Paths, queries and fragments stay private.
#[uniffi::export]
#[must_use]
pub fn counter_code_destination(target: &Target) -> Option<String> {
    match target {
        Target::App { package } => package
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            })
            .then(|| package.clone()),
        Target::Web { url } => {
            let page = url::Url::parse(url).ok()?;
            (matches!(page.scheme(), "http" | "https")
                && page.host().is_some()
                && page.username().is_empty()
                && page.password().is_none())
            .then(|| page.origin().ascii_serialization())
        }
    }
}

/// Source chosen by a person in the unlocked provider. Labels never carry a code or seed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ProviderCounterField {
    Standalone,
    CustomId {
        id: String,
        label: String,
        from_login: bool,
    },
    CustomLabel {
        label: String,
        from_login: bool,
    },
}

impl ProviderCounterField {
    fn for_custom(item: &Item, field: &CustomField, from_login: bool) -> Option<Self> {
        Some(match CustomHotpField::for_field(item, field)? {
            CustomHotpField::Id(id) => {
                // Two stable IDs can legitimately share a label. Let the picker distinguish them.
                let ambiguous = item
                    .custom
                    .iter()
                    .filter(|other| other.label == field.label)
                    .nth(1)
                    .is_some();
                let label = if ambiguous {
                    format!("{} · {id}", field.label)
                } else {
                    field.label.clone()
                };
                Self::CustomId {
                    id: id.to_string(),
                    label,
                    from_login,
                }
            }
            CustomHotpField::Label(label) => Self::CustomLabel {
                label: label.to_owned(),
                from_login,
            },
        })
    }

    fn selection(&self) -> Result<SelectedHotpField<'_>> {
        let (field, from_login) = match self {
            Self::Standalone => return Ok(SelectedHotpField::Standalone),
            Self::CustomId { id, from_login, .. } => (
                CustomHotpField::Id(id.parse().map_err(|_| FfiError::NoMatch)?),
                from_login,
            ),
            Self::CustomLabel { label, from_login } if !label.is_empty() => {
                (CustomHotpField::Label(label), from_login)
            }
            Self::CustomLabel { .. } => return Err(FfiError::NoMatch),
        };
        Ok(if *from_login {
            SelectedHotpField::LoginCustom(field)
        } else {
            SelectedHotpField::OtherCustom(field)
        })
    }
}

#[uniffi::export]
impl UnlockedAccount {
    /// Unlocked manual chooser for standalone and custom HOTP. Login custom fields must
    /// match the destination. Unscoped items are disclosed only inside the provider picker.
    ///
    /// # Errors
    /// [`FfiError::Storage`] or [`FfiError::Invalid`] if the vault cannot be read.
    pub fn other_counter_codes(&self, target: &Target) -> Result<Vec<Suggestion>> {
        counter_code_destination(target).ok_or(FfiError::NoMatch)?;
        let mut choices = Vec::new();
        for vault in self.lock().iter().filter(|vault| vault.writable()) {
            let name = vault.name()?;
            for tier in vault.list(Scope::Active)? {
                let from_login = tier.item_type == rs_pass_model::ItemType::Login;
                if from_login && !suggest::matches(&tier, target) {
                    continue;
                }
                let item = vault.get(tier.id)?;
                if item.index_tier() != tier {
                    continue;
                }
                let mut add = |field: ProviderCounterField| -> Result<()> {
                    if !vault.can_generate_hotp(item.id, Some(field.selection()?))? {
                        return Ok(());
                    }
                    let mut row = suggest::password(vault.id(), &tier);
                    if let ItemKind::Totp(otp) = &item.kind {
                        row.username = otp.account.clone().unwrap_or_default();
                    }
                    row.kind = CredentialKind::CounterCode;
                    row.counter_field = Some(field);
                    row.describe(&name, &tier);
                    choices.push(row);
                    Ok(())
                };
                if let ItemKind::Totp(otp) = &item.kind
                    && rs_pass_otp::is_hotp(&otp.uri).unwrap_or(false)
                {
                    add(ProviderCounterField::Standalone)?;
                }
                for field in &item.custom {
                    if let Some(source) = ProviderCounterField::for_custom(&item, field, from_login)
                    {
                        add(source)?;
                    }
                }
            }
        }
        choices.sort_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.username.cmp(&b.username))
        });
        Ok(choices)
    }

    /// Consume exactly the displayed HOTP choice. Never retry after a lost response.
    ///
    /// # Errors
    /// An unavailable source, a changed identity or destination, or a failed commit.
    pub fn consume_counter_code(
        &self,
        choice: &Suggestion,
        target: &Target,
    ) -> Result<CounterCode> {
        if choice.kind != CredentialKind::CounterCode {
            return Err(FfiError::NoMatch);
        }
        self.consume(
            &choice.vault_id,
            &choice.item_id,
            target,
            choice.counter_field.as_ref(),
            Some(choice),
        )
    }
}

impl UnlockedAccount {
    /// Consume a login HOTP from the same unlocked picker.
    ///
    /// # Errors
    /// As for [`Self::consume_counter_code`].
    pub fn consume_login_hotp(
        &self,
        vault_id: &str,
        item_id: &str,
        target: &Target,
    ) -> Result<CounterCode> {
        self.consume(vault_id, item_id, target, None, None)
    }

    /// Consume a manual HOTP from the same unlocked picker.
    ///
    /// # Errors
    /// As for [`Self::consume_counter_code`].
    pub fn consume_selected_hotp(
        &self,
        vault_id: &str,
        item_id: &str,
        target: &Target,
        field: &ProviderCounterField,
    ) -> Result<CounterCode> {
        self.consume(vault_id, item_id, target, Some(field), None)
    }

    fn consume(
        &self,
        vault_id: &str,
        item_id: &str,
        target: &Target,
        field: Option<&ProviderCounterField>,
        choice: Option<&Suggestion>,
    ) -> Result<CounterCode> {
        counter_code_destination(target).ok_or(FfiError::NoMatch)?;
        let id = crate::item_id(item_id)?;
        let vault_id = crate::vault_id(vault_id)?;
        let mut vaults = self.lock();
        let vault = vaults
            .iter_mut()
            .find(|v| v.id() == vault_id)
            .ok_or(FfiError::NotFound)?;
        let tier = vault.tier(id).ok_or(FfiError::NotFound)?;
        let title = tier.title.clone();
        let username = tier.username.clone().unwrap_or_default();
        let source = field.map(ProviderCounterField::selection).transpose()?;
        let code = vault.consume_chosen_hotp(id, source, |item| {
            let name = match &item.kind {
                ItemKind::Login(login) => {
                    if !suggest::matches(&item.index_tier(), target) {
                        return false;
                    }
                    login.username.as_deref().unwrap_or_default()
                }
                ItemKind::Totp(otp) => otp.account.as_deref().unwrap_or_default(),
                _ => "",
            };
            let identity = match choice {
                Some(row) => item.title == row.title && name == row.username,
                None => {
                    item.title == title
                        && (!matches!(item.kind, ItemKind::Login(_)) || name == username)
                }
            };
            identity
                && field.is_none_or(|f| {
                    f == &ProviderCounterField::Standalone
                        || item.custom.iter().any(|c| {
                            ProviderCounterField::for_custom(
                                item,
                                c,
                                matches!(item.kind, ItemKind::Login(_)),
                            )
                            .as_ref()
                                == Some(f)
                        })
                })
        })?;
        crate::unlocked::filled(vault, id);
        Ok(CounterCode {
            code: code.value.expose_secret().to_owned(),
        })
    }
}
