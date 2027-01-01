//! Quick Access window and shortcut (`crate::quick`, desktop only; `docs/product/desktop.md`
//! § Quick Access).

use std::collections::BTreeMap;

use rs_pass_diagnostics::Step;
use rs_pass_model::{Item, ItemType};
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use tauri_specta::Event;

use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::{self, FieldValue, Kind};

/// Sent to the Quick Access window each time it is shown: clear and focus the search.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "quick://shown")]
pub struct QuickShown;

/// Sent to the main window when Quick Access hides while unlocked: an unlock there changed the
/// vault status, copies there changed "Recently used". Carries this device's last uses, so the
/// main window updates them without listing every item again.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[tauri_specta(event_name = "quick://hidden")]
pub struct QuickHidden {
    pub used: Vec<ItemUse>,
}

#[derive(Debug, Clone, Serialize, Type)]
pub struct ItemUse {
    pub id: String,
    /// Unix ms, as `ItemSummary::last_used`.
    #[specta(type = f64)]
    pub at: i64,
}

/// An item as the Quick Access details show it: index-tier values only
/// (`docs/product/item-types.md` § Field tiers). Secrets are copied by `item_copy`, never sent.
#[derive(Debug, Clone, Serialize, Type)]
pub struct QuickDetail {
    pub id: String,
    pub kind: Kind,
    pub title: String,
    /// By field key (`username`, `urls`, `brand`, `fingerprint`, ...). A card's `number` is
    /// `•••• ` and its last four digits; a login without username has its passkey's user name.
    pub fields: BTreeMap<String, FieldValue>,
    /// Keys of secret fields that hold a value (copy buttons). Values never sent here.
    pub secrets: Vec<String>,
}

#[tauri::command]
#[specta::specta]
pub async fn quick_detail(app: AppHandle, id: String) -> CommandResult<QuickDetail> {
    command(Step::Get, async {
        crate::commands::blocking(app, move |s| {
            super::ItemKey::parse(&id)?.with(s, |v, id| Ok(detail(&v.get(id)?)))
        })
        .await
    })
    .await
}

fn detail(item: &Item) -> QuickDetail {
    let tier = &item.index_tier();
    let text = |v: &Option<String>| v.clone().filter(|v| !v.is_empty()).map(FieldValue::Text);
    let list = |v: Vec<String>| (!v.is_empty()).then_some(FieldValue::List(v));
    let fields: Vec<(&str, Option<FieldValue>)> = match tier.item_type {
        ItemType::Login => vec![
            (
                "username",
                text(&tier.username)
                    .or_else(|| text(&tier.passkeys.first().map(|p| p.user_name.clone()))),
            ),
            (
                "urls",
                list(tier.urls.iter().map(|u| u.url.clone()).collect()),
            ),
        ],
        ItemType::Card => vec![
            ("brand", text(&tier.card_brand)),
            (
                "number",
                text(&tier.card_last4.as_ref().map(|d| format!("•••• {d}"))),
            ),
        ],
        ItemType::SshKey => vec![
            ("public_key", text(&tier.ssh_public_key)),
            ("fingerprint", text(&tier.ssh_fingerprint)),
            ("hosts", list(tier.ssh_hosts.clone())),
        ],
        ItemType::AgeKey => vec![("recipient", text(&tier.age_recipient))],
        ItemType::OpenbaoCredential => vec![
            ("address", text(&tier.openbao_address)),
            ("namespace", text(&tier.openbao_namespace)),
        ],
        ItemType::BankAccount
        | ItemType::SoftwareLicense
        | ItemType::CryptoWallet
        | ItemType::Wifi
        | ItemType::IdDocument
        | ItemType::ApiCredential
        | ItemType::Note
        | ItemType::Identity
        | ItemType::Totp => Vec::new(),
    };
    QuickDetail {
        id: super::qualified(item.vault_id, tier.id),
        kind: tier.item_type.into(),
        title: tier.title.clone(),
        fields: fields
            .into_iter()
            .filter_map(|(k, v)| Some((k.to_owned(), v?)))
            .collect(),
        secrets: item_view::secret_keys(item),
    }
}

/// Hides the Quick Access window (Escape, after a copy).
#[tauri::command]
#[specta::specta]
pub async fn quick_hide(app: AppHandle) {
    #[cfg(desktop)]
    crate::quick::hide(&app);
    #[cfg(mobile)]
    let _ = app;
}

/// Current presentation state when the Quick Access webview subscribes to window events.
#[tauri::command]
#[specta::specta]
pub async fn quick_is_presented(app: AppHandle) -> bool {
    #[cfg(desktop)]
    {
        crate::quick::is_presented(&app)
    }
    #[cfg(mobile)]
    {
        let _ = app;
        false
    }
}

/// Hides Quick Access and shows the main window (first-run setup, "Open in rs-pass").
#[tauri::command]
#[specta::specta]
pub async fn quick_open_main(app: AppHandle) {
    #[cfg(desktop)]
    {
        crate::quick::show_main(&app);
    }
    #[cfg(mobile)]
    let _ = app;
}

/// Quick Access shortcut as stored (e.g. `CmdOrCtrl+Shift+Backslash`); `None` = off.
#[tauri::command]
#[specta::specta]
pub async fn quick_shortcut(app: AppHandle) -> CommandResult<Option<String>> {
    command(Step::Settings, async {
        crate::commands::blocking(app, |s| {
            let stored = s.prefs.get().quick_shortcut;
            let stored = stored.unwrap_or_else(|| DEFAULT.to_owned());
            Ok(Some(stored).filter(|t| !t.is_empty()))
        })
        .await
    })
    .await
}

/// Sets the shortcut (`None` = off): accelerator text such as `CmdOrCtrl+Shift+K`.
/// [`ErrorCode::InvalidInput`] if it does not parse, [`ErrorCode::ShortcutUnavailable`] if
/// the OS refuses it (taken by another app; Wayland).
#[tauri::command]
#[specta::specta]
pub async fn quick_set_shortcut(app: AppHandle, shortcut: Option<String>) -> CommandResult<()> {
    command(Step::Settings, async {
        let handle = app.clone();
        crate::commands::blocking(app, move |s| {
            let text = shortcut
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty());
            register(&handle, text.as_deref())?;
            s.prefs
                .update(|p| p.quick_shortcut = Some(text.unwrap_or_default()))
        })
        .await
    })
    .await
}

#[cfg(desktop)]
const DEFAULT: &str = crate::quick::DEFAULT_SHORTCUT;
#[cfg(mobile)]
const DEFAULT: &str = "";

#[cfg(desktop)]
fn register(app: &AppHandle, text: Option<&str>) -> CommandResult<()> {
    let parsed = text
        .map(str::parse::<tauri_plugin_global_shortcut::Shortcut>)
        .transpose()
        .map_err(|_| ErrorCode::InvalidInput)?;
    crate::quick::replace(app, parsed)
}

#[cfg(mobile)]
fn register(_: &AppHandle, _: Option<&str>) -> CommandResult<()> {
    Err(ErrorCode::InvalidInput.into())
}

#[cfg(test)]
mod tests {
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};
    use crate::item_view::parse_id;

    /// The Quick Access window shows no secrets: its details hold index-tier values only.
    #[test]
    fn details_hold_no_secret() -> crate::error::CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &secrecy::SecretString::from(PASSWORD))?;
        let mut input = login(Some("hunter2-secret"));
        input.notes = "note-secret".to_owned();
        let id = parse_id(&items::create(&s, &input)?)?;
        let detail = s.with_item_vault(id, |v| Ok(super::detail(&v.get(id)?)))?;
        assert_eq!(detail.secrets, ["password", "totp"]);
        let json = serde_json::to_string(&detail).expect("json");
        assert!(json.contains("octo") && json.contains("https://github.com"));
        for secret in ["hunter2-secret", "note-secret", "GEZDGNBV"] {
            assert!(!json.contains(secret), "{secret} in {json}");
        }
        Ok(())
    }
}
