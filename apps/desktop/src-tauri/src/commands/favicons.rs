//! Website icons of logins (`docs/product/desktop.md` § Settings, opt-in).

use rs_pass_diagnostics::Step;
use rs_pass_favicon::{BLOB_PREFIX, Entry, Icon, Site};
use rs_pass_model::{IndexTier, UrlRule};
use rs_pass_vault::Vault;
use serde::Serialize;
use specta::Type;
use tauri::{AppHandle, Manager};

use super::blocking;
use super::items::ItemKey;
use crate::error::{CommandResult, ErrorCode, command};
use crate::favicons::{Known, Started};
use crate::item_view::now;
use crate::state::Session;

#[derive(Debug, Default, Serialize, Type)]
pub struct ItemIcon {
    pub id: String,
    /// `data:` URL; `null` when icons are off, the item has no `https` URL on a public
    /// domain, or the site has no usable icon.
    pub url: Option<String>,
    /// Being fetched or fetches are busy: ask again shortly.
    pub pending: bool,
}

/// Icons of `ids` (the rows on screen), in order. Answers come from memory or the vault's
/// store; missing sites start fetching in the background and answer `pending`.
#[tauri::command]
#[specta::specta]
pub async fn item_icons(app: AppHandle, ids: Vec<String>) -> CommandResult<Vec<ItemIcon>> {
    command(Step::Get, async {
        let handle = app.clone();
        blocking(app, move |s| {
            let (icons, started) = icons(s, &ids)?;
            for job in started {
                let app = handle.clone();
                tauri::async_runtime::spawn_blocking(move || fetch(&app.state::<Session>(), &job));
            }
            Ok(icons)
        })
        .await
    })
    .await
}

/// Answers for `ids` under one lock, plus the fetches the caller starts (at most
/// `MAX_IN_FLIGHT` running, one per site).
pub(crate) fn icons(s: &Session, ids: &[String]) -> CommandResult<(Vec<ItemIcon>, Vec<Started>)> {
    let unanswered = |id: &String| ItemIcon {
        id: id.clone(),
        ..ItemIcon::default()
    };
    if !s.prefs.get().favicons_enabled {
        return Ok((ids.iter().map(unanswered).collect(), Vec::new()));
    }
    let now = now().0;
    let mut started = Vec::new();
    let icons = s.with_account(|a| {
        if a.vaults().is_empty() {
            return Err(ErrorCode::Locked.into());
        }
        Ok(ids
            .iter()
            .map(|id| {
                let site = ItemKey::parse(id)
                    .ok()
                    .and_then(|key| key.resolve(a).ok()?.tier(key.item).and_then(site_of));
                let Some(site) = site else {
                    return unanswered(id);
                };
                let url = match s.favicons.known(&site) {
                    Known::Answer(url) => Some(url),
                    Known::NotYet => a
                        .vaults()
                        .first()
                        .and_then(|personal| stored(personal, &site))
                        .filter(|e| e.fresh(now))
                        .map(|entry| {
                            let url = entry.icon.as_ref().map(Icon::data_url);
                            s.favicons.remember(&site, url.clone());
                            url
                        }),
                };
                if url.is_none() {
                    started.extend(s.favicons.begin(&site));
                }
                ItemIcon {
                    id: id.clone(),
                    pending: url.is_none(),
                    url: url.flatten(),
                }
            })
            .collect())
    })?;
    Ok((icons, started))
}

/// Fetches without the lock, then keeps the answer in the vault and in memory unless the
/// session forgot its answers meanwhile.
pub(crate) fn fetch(s: &Session, started: &Started) {
    let entry = Entry {
        fetched_ms: now().0,
        icon: s.favicons.fetch(started),
    };
    let kept = s.with_vault(|v| {
        if !s.favicons.is_current(started) {
            return Ok(());
        }
        if let Err(e) = store(v, started.site(), &entry) {
            tracing::warn!("icon not cached ({:?})", e.code);
        }
        let url = entry.icon.as_ref().map(Icon::data_url);
        s.favicons.remember(started.site(), url);
        Ok(())
    });
    if let Err(e) = kept
        && e.code != ErrorCode::Locked
    {
        tracing::warn!("icon not kept ({:?})", e.code);
    }
}

/// Hosts with a stored entry, newline separated, to remove them all when icons are turned
/// off (blob names are stored only as keyed hashes, so they cannot be listed).
const INDEX: &str = "favicon-index";

fn stored(v: &Vault, site: &Site) -> Option<Entry> {
    let bytes = v
        .local_get(&format!("{BLOB_PREFIX}{}", site.host()))
        .ok()??;
    Entry::from_bytes(&bytes)
}

fn store(v: &mut Vault, site: &Site, entry: &Entry) -> CommandResult<()> {
    v.local_put(&format!("{BLOB_PREFIX}{}", site.host()), &entry.to_bytes())?;
    let index = v.local_get(INDEX)?.unwrap_or_default();
    let index = String::from_utf8(index).unwrap_or_default();
    if !index.lines().any(|h| h == site.host()) {
        let updated = format!("{index}{}\n", site.host());
        v.local_put(INDEX, updated.as_bytes())?;
    }
    Ok(())
}

/// Removes every stored icon of the personal vault (icons turned off).
pub(crate) fn forget_stored(v: &mut Vault) -> CommandResult<()> {
    let index = v.local_get(INDEX)?.unwrap_or_default();
    for host in String::from_utf8_lossy(&index).lines() {
        v.local_remove(&format!("{BLOB_PREFIX}{host}"))?;
    }
    Ok(v.local_remove(INDEX)?)
}

/// First URL of the item that is not a regex pattern, as a fetchable site.
fn site_of(tier: &IndexTier) -> Option<Site> {
    tier.urls
        .iter()
        .filter(|u| u.rule != UrlRule::Regex)
        .find_map(|u| Site::from_url(&u.url))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use rs_pass_favicon::{Fetch, Icon, Site};
    use secrecy::SecretString;

    use super::{ItemIcon, fetch, icons};
    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, settings, vault};
    use crate::error::CommandResult;
    use crate::favicons::Favicons;
    use crate::item_view::FieldValue;
    use crate::state::Session;

    struct Counting(Arc<AtomicUsize>);

    impl Fetch for Counting {
        fn icon(&self, site: &Site) -> Option<Icon> {
            self.0.fetch_add(1, Ordering::SeqCst);
            assert_eq!(site.host(), "github.com");
            Icon::sniff(vec![b'G', b'I', b'F', b'8', b'9', b'a', 1])
        }
    }

    /// One `item_icons` call for `id`, running the fetches it starts to completion.
    fn ask(s: &Session, id: &str) -> CommandResult<ItemIcon> {
        let (mut answers, started) = icons(s, &[id.to_owned()])?;
        for job in &started {
            fetch(s, job);
        }
        Ok(answers.remove(0))
    }

    #[test]
    fn icons_only_when_enabled_once_per_site_kept_in_the_vault_until_turned_off()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut s = session(&dir);
        let calls = Arc::new(AtomicUsize::new(0));
        s.favicons = Favicons::with_fetcher(Box::new(Counting(calls.clone())));
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let id = items::create(&s, &login(None))?;
        let mut pattern = login(None);
        pattern.fields.insert(
            "urls".into(),
            FieldValue::List(vec!["^https://.*\\.github\\.com".into()]),
        );
        let regex_only = items::create(&s, &pattern)?;

        let off = ask(&s, &id)?;
        assert!(off.url.is_none() && !off.pending, "off by default");
        s.prefs.update(|p| p.favicons_enabled = true)?;
        assert!(ask(&s, &id)?.pending, "fetch started in the background");
        let url = ask(&s, &id)?.url;
        assert!(url.is_some_and(|u| u.starts_with("data:image/gif;base64,")));
        let regex = ask(&s, &regex_only)?;
        assert!(regex.url.is_none() && !regex.pending);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "cached per site");

        s.lock();
        vault::unlock(&s, &pw, None)?;
        assert!(ask(&s, &id)?.url.is_some());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "kept encrypted in the vault"
        );

        let mut off = settings::current(&s);
        off.favicons_enabled = false;
        settings::save(&s, &off)?;
        off.favicons_enabled = true;
        settings::save(&s, &off)?;
        ask(&s, &id)?;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "turning icons off removed them"
        );
        Ok(())
    }

    #[test]
    fn one_fetch_per_site_while_asked_again_and_none_kept_after_lock() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut s = session(&dir);
        let calls = Arc::new(AtomicUsize::new(0));
        s.favicons = Favicons::with_fetcher(Box::new(Counting(calls.clone())));
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        s.prefs.update(|p| p.favicons_enabled = true)?;
        let ids = vec![
            items::create(&s, &login(None))?,
            items::create(&s, &login(None))?,
        ];

        let (first, started) = icons(&s, &ids)?;
        assert!(first.iter().all(|i| i.pending));
        assert_eq!(started.len(), 1, "two logins of one site: one fetch");
        let (_, again) = icons(&s, &ids)?;
        assert!(again.is_empty(), "still in flight: not started again");

        s.lock();
        vault::unlock(&s, &pw, None)?;
        fetch(&s, &started[0]);
        assert!(
            icons(&s, &ids)?.0.iter().all(|i| i.pending),
            "answer from before the lock dropped"
        );
        Ok(())
    }

    #[test]
    fn forty_cached_rows_in_one_call() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut s = session(&dir);
        s.favicons = Favicons::with_fetcher(Box::new(Counting(Arc::default())));
        vault::create(&s, &SecretString::from(PASSWORD))?;
        s.prefs.update(|p| p.favicons_enabled = true)?;
        let ids = (0..40)
            .map(|_| items::create(&s, &login(None)))
            .collect::<CommandResult<Vec<_>>>()?;
        ask(&s, &ids[0])?;
        let start = Instant::now();
        let (answers, started) = icons(&s, &ids)?;
        let took = start.elapsed();
        assert!(started.is_empty() && answers.iter().all(|i| i.url.is_some()));
        eprintln!("item_icons, 40 cached rows: {took:?}");
        Ok(())
    }
}
