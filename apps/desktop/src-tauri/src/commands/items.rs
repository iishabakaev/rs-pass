pub mod attachments;
pub mod bulk;
pub mod duplicates;
mod key;
pub mod open;
pub mod quick;
pub mod search;

#[cfg(test)]
mod selection_tests;

use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_diagnostics::Step;
use rs_pass_model::{Hlc, ItemId};
use secrecy::ExposeSecret;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use zeroize::Zeroizing;

pub(crate) use key::{ItemKey, qualified, revision};

use super::blocking;
use crate::error::{CommandResult, ErrorCode, command};
use crate::item_view::{
    self, ItemDetail, ItemFilter, ItemInput, ItemSummary, Kind, TOTP_CODE_FIELD, USERNAME_FIELD,
    parse_vault_id,
};
use crate::state::Session;
use rs_pass_vault::guard::Verdict;
use rs_pass_vault::{ActivityAction, ActivitySource};

#[derive(Debug, Serialize, Type)]
pub struct ItemVersion {
    /// Opaque revision id for `item_history_restore`.
    pub version: String,
    pub modified: String,
    pub title: String,
}

/// Refresh the OS providers whose identities are derived from the changed items.
pub(crate) fn refresh_providers(app: &AppHandle) {
    crate::ssh_agent::refresh_keys(app);
    #[cfg(target_os = "ios")]
    crate::mobile::locked::refresh_later(app);
}

#[tauri::command]
#[specta::specta]
pub async fn item_list(app: AppHandle, filter: ItemFilter) -> CommandResult<Vec<ItemSummary>> {
    command(Step::List, async {
        blocking(app, move |s| list(s, &filter)).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_get(app: AppHandle, id: String) -> CommandResult<ItemDetail> {
    command(Step::Get, async {
        let handle = app.clone();
        ask_reauth_on_limit(&handle, blocking(app, move |s| get_shown(s, &id)).await)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_reveal(app: AppHandle, id: String, field: String) -> CommandResult<String> {
    command(Step::Get, async {
        guarded(app, id, move |s, id| {
            let value = reveal(s, id, &field)?.as_str().to_owned();
            let id = ItemKey::parse(id)?;
            record_use(s, id, ActivityAction::Read, ActivitySource::App);
            mark_used(s, id);
            Ok(value)
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_wifi_qr(app: AppHandle, id: String) -> CommandResult<String> {
    command(Step::Get, async {
        guarded(app, id, |s, id| {
            let id = ItemKey::parse(id)?;
            let image = id.with(s, |v, id| {
                let item = v.get(id)?;
                let rs_pass_model::ItemKind::Wifi(wifi) = item.kind else {
                    return Err(ErrorCode::InvalidInput.into());
                };
                if item.deleted_at.is_some() {
                    return Err(ErrorCode::InvalidInput.into());
                }
                let svg = wifi.join_qr_svg().map_err(|_| ErrorCode::InvalidInput)?;
                Ok(format!(
                    "data:image/svg+xml;base64,{}",
                    base64ct::Base64::encode_string(svg.as_bytes())
                ))
            })?;
            mark_used(s, id);
            Ok(image)
        })
        .await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_copy(app: AppHandle, id: String, field: String) -> CommandResult<()> {
    command(Step::Get, async {
        if field == USERNAME_FIELD {
            // Index-tier data: cleared like secrets, but not counted toward the secret limits.
            return blocking(app, move |s| {
                let value = username(s, &id)?;
                let delay = Duration::from_secs(s.settings().clipboard_clear_seconds.into());
                s.clipboard.copy(value, delay)?;
                let id = ItemKey::parse(&id)?;
                record_use(s, id, ActivityAction::Copied, ActivitySource::App);
                mark_used(s, id);
                Ok(())
            })
            .await;
        }
        guarded(app, id, move |s, id| {
            let value = reveal(s, id, &field)?;
            let delay = Duration::from_secs(s.settings().clipboard_clear_seconds.into());
            s.clipboard.copy(value, delay)?;
            let id = ItemKey::parse(id)?;
            record_use(s, id, ActivityAction::Copied, ActivitySource::App);
            mark_used(s, id);
            Ok(())
        })
        .await
    })
    .await
}

/// Counts a secret the webview shows without an explicit reveal (note body, TOTP code)
/// toward the session cap of [`rs_pass_vault::guard::SecretGuard`].
pub(crate) fn shown(s: &Session, id: ItemId) -> CommandResult<()> {
    match s.guard.check_session(id) {
        Verdict::Allow => Ok(()),
        Verdict::Reauth | Verdict::Lock => Err(ErrorCode::ReauthRequired.into()),
    }
}

/// Such values render inline, not through a toast: the event opens the password dialog.
pub(crate) fn ask_reauth_on_limit<T>(
    app: &AppHandle,
    result: CommandResult<T>,
) -> CommandResult<T> {
    if result
        .as_ref()
        .is_err_and(|e| e.code == ErrorCode::ReauthRequired)
    {
        let _ = tauri_specta::Event::emit(&crate::commands::vault::ReauthRequired, app);
    }
    result
}

/// Runs a secret read from the webview through [`rs_pass_vault::guard::SecretGuard`].
async fn guarded<T, F>(app: AppHandle, id: String, read: F) -> CommandResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Session, &str) -> CommandResult<T> + Send + 'static,
{
    let key = ItemKey::parse(&id)?.item;
    guarded_secret(app, key, move |s| read(s, &id)).await
}

/// [`guarded`] for any secret the guard counts under `key` (an item, a generator history
/// entry): over the limits it asks for the master password or locks.
pub(crate) async fn guarded_secret<T, F>(app: AppHandle, key: ItemId, read: F) -> CommandResult<T>
where
    T: Send + 'static,
    F: FnOnce(&Session) -> CommandResult<T> + Send + 'static,
{
    let handle = app.clone();
    let outcome = blocking(app, move |s| {
        match s.guard.check(key, std::time::Instant::now()) {
            Verdict::Allow => read(s).map(Some),
            Verdict::Reauth => Err(ErrorCode::ReauthRequired.into()),
            Verdict::Lock => Ok(None),
        }
    })
    .await?;
    outcome.ok_or_else(|| {
        crate::autolock::lock(&handle);
        ErrorCode::Locked.into()
    })
}

#[tauri::command]
#[specta::specta]
/// `vault`: target vault id; the personal vault when `null`.
pub async fn item_create(
    app: AppHandle,
    input: ItemInput,
    vault: Option<String>,
) -> CommandResult<String> {
    command(Step::Add, async {
        let result = blocking(app.clone(), move |s| create_in(s, &input, vault.as_deref())).await;
        refresh_providers(&app);
        result
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_update(
    app: AppHandle,
    id: String,
    input: ItemInput,
    revision: String,
) -> CommandResult<()> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| {
            update_revision(s, &id, &input, &revision)
        })
        .await;
        refresh_providers(&app);
        result
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_trash(app: AppHandle, id: String) -> CommandResult<()> {
    command(Step::Remove, async {
        let id = ItemKey::parse(&id)?;
        let result = blocking(app.clone(), move |s| {
            id.with(s, |v, id| {
                v.trash(id)?;
                v.record_activity(ActivityAction::Trashed, ActivitySource::App, id);
                Ok(())
            })
        })
        .await;
        refresh_providers(&app);
        result
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_restore(app: AppHandle, id: String) -> CommandResult<()> {
    command(Step::Restore, async {
        let id = ItemKey::parse(&id)?;
        let result = blocking(app.clone(), move |s| {
            id.with(s, |v, id| {
                v.restore(id)?;
                v.record_activity(ActivityAction::Restored, ActivitySource::App, id);
                Ok(())
            })
        })
        .await;
        refresh_providers(&app);
        result
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_purge(app: AppHandle, id: String) -> CommandResult<()> {
    command(Step::Purge, async {
        let id = ItemKey::parse(&id)?;
        let result = blocking(app.clone(), move |s| {
            id.with(s, |v, id| {
                v.purge(id)?;
                v.record_activity(ActivityAction::Deleted, ActivitySource::App, id);
                Ok(())
            })
        })
        .await;
        refresh_providers(&app);
        result
    })
    .await
}

/// Moves the item with its version history into vault `target`; returns its id there (a new
/// one only if `target` once purged the same id).
#[tauri::command]
#[specta::specta]
pub async fn item_move(app: AppHandle, id: String, target: String) -> CommandResult<String> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| move_to(s, &id, &target)).await;
        refresh_providers(&app);
        result
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_history(app: AppHandle, id: String) -> CommandResult<Vec<ItemVersion>> {
    command(Step::History, async {
        blocking(app, move |s| history(s, &id)).await
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn item_history_restore(
    app: AppHandle,
    id: String,
    version: String,
) -> CommandResult<()> {
    command(Step::Restore, async {
        let result = blocking(app.clone(), move |s| restore_version(s, &id, &version)).await;
        refresh_providers(&app);
        result
    })
    .await
}

/// Deletes passkey `credential_id` (`PasskeySummary::credential_id`) from login `id` as an
/// edit: the version before keeps it in history. The site still knows it until removed there.
#[tauri::command]
#[specta::specta]
pub async fn item_passkey_delete(
    app: AppHandle,
    id: String,
    credential_id: String,
) -> CommandResult<()> {
    command(Step::Edit, async {
        let result = blocking(app.clone(), move |s| delete_passkey(s, &id, &credential_id)).await;
        // Locked suggestions (mobile autofill) offer passkeys from the index sealed at unlock.
        #[cfg(mobile)]
        if result.is_ok() {
            crate::mobile::locked::refresh_later(&app);
        }
        result
    })
    .await
}

pub(crate) fn delete_passkey(s: &Session, id: &str, credential_id: &str) -> CommandResult<()> {
    let id = ItemKey::parse(id)?;
    let credential =
        Base64UrlUnpadded::decode_vec(credential_id).map_err(|_| ErrorCode::InvalidInput)?;
    id.with(s, |v, id| Ok(v.remove_passkey(id, &credential)?))
}

pub(crate) fn list(s: &Session, filter: &ItemFilter) -> CommandResult<Vec<ItemSummary>> {
    let scope = filter.scope();
    let only = filter.vault.as_deref().map(parse_vault_id).transpose()?;
    s.with_account(|a| {
        let mut out = Vec::new();
        let mut vaults = 0;
        for v in a
            .vaults_mut()
            .iter_mut()
            .filter(|v| only.is_none_or(|id| v.id() == id))
        {
            vaults += 1;
            let times = v.times()?;
            let used = v.last_used()?;
            let vault_id = v.id().to_string();
            out.extend(
                v.tiers(scope)
                    .filter(|t| item_view::matches(t, filter))
                    .map(|t| {
                        let mut summary = item_view::summary(t, &vault_id);
                        if let Some(times) = times.get(&t.id) {
                            summary.created = Some(times.created.0);
                            summary.modified = Some(times.modified.0);
                        }
                        summary.last_used = used.get(&t.id).map(|at| at.0);
                        summary
                    }),
            );
        }
        // Each vault lists in title order already; several are merged.
        if vaults > 1 {
            out.sort_by_cached_key(|i| i.title.to_lowercase());
        }
        Ok(out)
    })
}

/// Best effort: "Recently used" is a hint and must not fail the copy or reveal.
pub(crate) fn mark_used(s: &Session, id: impl Into<ItemKey>) {
    let marked = id
        .into()
        .with(s, |v, id| Ok(v.mark_used(id, item_view::now())?));
    if let Err(e) = marked {
        tracing::warn!("last use not recorded: {:?}", e.code);
    }
}

pub(crate) fn record_use(
    s: &Session,
    id: impl Into<ItemKey>,
    action: ActivityAction,
    source: ActivitySource,
) {
    let _ = id.into().with(s, |v, id| {
        v.record_activity(action, source, id);
        Ok(())
    });
}

pub(crate) fn get(s: &Session, id: &str) -> CommandResult<ItemDetail> {
    let id = ItemKey::parse(id)?;
    id.with(s, |v, id| {
        let current = v.current_revision(id)?;
        let version = revision(&current.item, current.hlc, current.device);
        Ok(item_view::detail(&current.item, version))
    })
}

/// [`get`] for the webview: a note's body is its secret, so opening a note counts like a reveal.
pub(crate) fn get_shown(s: &Session, id: &str) -> CommandResult<ItemDetail> {
    let detail = get(s, id)?;
    if detail.kind == Kind::Note && !detail.notes.is_empty() {
        let id = ItemKey::parse(id)?;
        shown(s, id.item)?;
        record_use(s, id, ActivityAction::Read, ActivitySource::App);
    }
    Ok(detail)
}

/// Secret field value, or the current one-time code for [`TOTP_CODE_FIELD`].
pub(crate) fn reveal(s: &Session, id: &str, field: &str) -> CommandResult<Zeroizing<String>> {
    let id = ItemKey::parse(id)?;
    id.with(s, |v, id| {
        let item = v.get(id)?;
        if field == TOTP_CODE_FIELD {
            let code = rs_pass_otp::code(item_view::totp_source(&item)?, unix_now())?;
            Ok(Zeroizing::new(code.value.expose_secret().to_owned()))
        } else {
            item_view::secret_value(&item, field)
        }
    })
}

/// A login's username (a passkey's user name when it has none).
fn username(s: &Session, id: &str) -> CommandResult<Zeroizing<String>> {
    let id = ItemKey::parse(id)?;
    // Index tier: nothing decrypted.
    id.with(s, |v, id| {
        v.tier(id)
            .filter(|t| t.item_type == rs_pass_model::ItemType::Login)
            .and_then(|t| {
                t.username
                    .clone()
                    .filter(|u| !u.is_empty())
                    .or_else(|| t.passkeys.first().map(|p| p.user_name.clone()))
            })
            .map(Zeroizing::new)
            .ok_or_else(|| ErrorCode::NotFound.into())
    })
}

#[cfg(test)]
pub(crate) fn create(s: &Session, input: &ItemInput) -> CommandResult<String> {
    create_in(s, input, None)
}

pub(crate) fn create_in(
    s: &Session,
    input: &ItemInput,
    vault: Option<&str>,
) -> CommandResult<String> {
    let put = |v: &mut rs_pass_vault::Vault| {
        let item = item_view::to_item(input, None, v.id(), v.default_url_rule()?)?;
        let id = item.id;
        v.put(item)?;
        v.record_activity(ActivityAction::Created, ActivitySource::App, id);
        Ok(id.to_string())
    };
    match vault {
        Some(id) => s.with_vault_id(parse_vault_id(id)?, put),
        None => s.with_vault(put),
    }
}

pub(crate) fn move_to(s: &Session, id: &str, target: &str) -> CommandResult<String> {
    let id = ItemKey::parse(id)?;
    let target = parse_vault_id(target)?;
    s.with_account(|a| {
        let source = id.resolve(a)?.id();
        let id = id.item;
        if source == target {
            return Ok(id.to_string());
        }
        let (from, to) = a.pair(source, target).ok_or(ErrorCode::NotFound)?;
        Ok(from.move_item(id, to)?.to_string())
    })
}

#[cfg(test)]
pub(crate) fn update(s: &Session, id: &str, input: &ItemInput) -> CommandResult<()> {
    update_revision(s, id, input, &get(s, id)?.revision)
}

fn update_revision(s: &Session, key: &str, input: &ItemInput, expected: &str) -> CommandResult<()> {
    ItemKey::parse(key)?.with(s, |v, id| {
        let current = v.current_revision(id)?;
        if revision(&current.item, current.hlc, current.device) != expected {
            return Err(ErrorCode::ItemChanged.into());
        }
        let next = item_view::to_item(input, Some(&current.item), v.id(), v.default_url_rule()?)?;
        v.edit_current(id, |item, hlc, device| {
            if revision(item, hlc, device) != expected {
                return Ok(None);
            }
            *item = next;
            Ok(Some(()))
        })?
        .ok_or(ErrorCode::ItemChanged)?;
        v.record_activity(ActivityAction::Edited, ActivitySource::App, id);
        Ok(())
    })
}

pub(crate) fn history(s: &Session, id: &str) -> CommandResult<Vec<ItemVersion>> {
    let id = ItemKey::parse(id)?;
    id.with(s, |v, id| {
        Ok(v.history_with_ids(id)?
            .into_iter()
            .map(|(version, r)| ItemVersion {
                version,
                modified: item_view::iso(r.item.modified),
                title: r.item.title,
            })
            .collect())
    })
}

pub(crate) fn restore_version(s: &Session, id: &str, version: &str) -> CommandResult<()> {
    let id = ItemKey::parse(id)?;
    id.with(s, |v, id| {
        let (_, revision) = v
            .history_with_ids(id)?
            .into_iter()
            .find(|(token, _)| token == version)
            .ok_or(ErrorCode::NotFound)?;
        v.restore_revision_from(id, revision.hlc, Some(revision.device))?;
        v.record_activity(ActivityAction::Restored, ActivitySource::App, id);
        Ok(())
    })
}

pub(crate) fn version_id(hlc: Hlc) -> String {
    format!("{}.{}", hlc.wall_ms(), hlc.counter())
}

pub fn unix_now() -> u64 {
    u64::try_from(jiff::Timestamp::now().as_second()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rs_pass_model::{ItemKind, Passkey, SecretBytes, Timestamp};
    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::vault;
    use crate::error::{CommandResult, ErrorCode};
    use crate::item_view::{ItemInput, Kind};

    fn note(body: &str) -> ItemInput {
        ItemInput {
            kind: Kind::Note,
            title: "Recovery codes".to_owned(),
            tags: vec![],
            favorite: false,
            notes: body.to_owned(),
            fields: BTreeMap::new(),
            secrets: BTreeMap::new(),
            custom: vec![],
            hide_while_locked: None,
        }
    }

    #[test]
    fn opening_many_notes_asks_for_the_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        vault::create(&s, &password)?;
        let cap = rs_pass_vault::guard::MAX_DISTINCT_PER_SESSION;
        let notes = (0..=cap)
            .map(|_| super::create(&s, &note("1111-2222")))
            .collect::<CommandResult<Vec<_>>>()?;
        let github = super::create(&s, &login(Some("s3cret")))?;
        for id in &notes[..cap] {
            assert_eq!(super::get_shown(&s, id)?.notes, "1111-2222");
        }
        super::get_shown(&s, &notes[0])?;
        super::get_shown(&s, &github)?;
        let over = super::get_shown(&s, &notes[cap]).unwrap_err();
        assert_eq!(over.code, ErrorCode::ReauthRequired);
        s.verify_password(&password)?;
        s.guard.reset();
        assert_eq!(super::get_shown(&s, &notes[cap])?.notes, "1111-2222");
        Ok(())
    }

    #[test]
    fn deleting_a_passkey_keeps_the_others_and_the_login() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let id = super::create(&s, &login(Some("s3cret")))?;
        let item = crate::item_view::parse_id(&id)?;
        s.with_item_vault(item, |v| {
            let mut stored = v.get(item)?;
            if let ItemKind::Login(l) = &mut stored.kind {
                l.passkeys = [1, 2]
                    .map(|c| Passkey {
                        rp_id: "github.com".into(),
                        user_handle: vec![c],
                        user_name: "octo".into(),
                        user_display_name: Some("Octo Cat".into()),
                        credential_id: vec![c; 16],
                        private_key: SecretBytes::from(vec![c; 32]),
                        sign_count: 0,
                        created: Timestamp(1_700_000_000_000),
                        discoverable: c == 1,
                    })
                    .into();
            }
            Ok(v.put(stored)?)
        })?;
        let shown = super::get(&s, &id)?.passkeys;
        assert_eq!(
            (shown[0].user_display_name.as_deref(), shown[1].discoverable),
            (Some("Octo Cat"), false)
        );

        super::delete_passkey(&s, &id, &shown[0].credential_id)?;
        let left = super::get(&s, &id)?;
        assert_eq!(left.passkeys.len(), 1);
        assert_eq!(left.passkeys[0].credential_id, shown[1].credential_id);
        assert_eq!(
            left.secrets,
            ["password", "totp"],
            "the login stays as it was"
        );
        let again = super::delete_passkey(&s, &id, &shown[0].credential_id).unwrap_err();
        assert_eq!(again.code, ErrorCode::NotFound);
        let garbled = super::delete_passkey(&s, &id, "not base64!").unwrap_err();
        assert_eq!(garbled.code, ErrorCode::InvalidInput);
        Ok(())
    }
}
