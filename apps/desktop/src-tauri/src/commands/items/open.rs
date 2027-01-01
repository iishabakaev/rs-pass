//! Open a login's website, its change-password page or a note link in the system browser
//! (`docs/product/desktop.md` § Layout). The URL comes from the stored item, never from the
//! webview alone, so a page script cannot use the browser as a way out for secrets.

use rs_pass_diagnostics::Step;
use rs_pass_model::{ItemKind, UrlRule};
use serde::Deserialize;
use specta::Type;
use tauri::AppHandle;
use tauri_plugin_opener::OpenerExt;
use url::Url;

use super::super::blocking;
use super::ItemKey;
use crate::error::{CommandResult, ErrorCode, command};
use crate::state::Session;

#[derive(Debug, Clone, Copy, Deserialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum OpenTarget {
    /// The login's first web URL.
    Website,
    /// `https://<host>/.well-known/change-password` of that URL (W3C well-known URL).
    ChangePassword,
    /// The login URL at this position (`ItemDetail.fields.urls` order).
    Url(u32),
}

#[tauri::command]
#[specta::specta]
pub async fn item_open_url(app: AppHandle, id: String, target: OpenTarget) -> CommandResult<()> {
    command(Step::Get, async {
        let url = blocking(app.clone(), move |s| target_url(s, &id, target)).await?;
        open(&app, &url)
    })
    .await
}

/// `url`: a link in the item's notes (Markdown view); refused unless the notes contain it.
#[tauri::command]
#[specta::specta]
pub async fn item_open_link(app: AppHandle, id: String, url: String) -> CommandResult<()> {
    command(Step::Get, async {
        let url = blocking(app.clone(), move |s| note_link(s, &id, &url)).await?;
        open(&app, &url)
    })
    .await
}

fn open(app: &AppHandle, url: &Url) -> CommandResult<()> {
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|_| {
            // Not the error: it quotes the launcher command with the URL.
            tracing::warn!("link not opened by the system");
            ErrorCode::Internal.into()
        })
}

fn target_url(s: &Session, id: &str, target: OpenTarget) -> CommandResult<Url> {
    let id = ItemKey::parse(id)?;
    let urls = id.with(s, |v, id| match v.get(id)?.kind {
        ItemKind::Login(login) => Ok(login.urls),
        _ => Ok(Vec::new()),
    })?;
    let web = |u: &rs_pass_model::UrlMatch| {
        (!matches!(u.rule, UrlRule::Regex))
            .then(|| web_url(&u.url))
            .flatten()
    };
    let site = match target {
        OpenTarget::Url(index) => usize::try_from(index)
            .ok()
            .and_then(|i| urls.get(i))
            .and_then(web),
        OpenTarget::Website | OpenTarget::ChangePassword => urls.iter().find_map(web),
    };
    let site = site.ok_or(ErrorCode::NotFound)?;
    match target {
        OpenTarget::ChangePassword => change_password_url(&site).ok_or(ErrorCode::NotFound.into()),
        OpenTarget::Website | OpenTarget::Url(_) => Ok(site),
    }
}

fn note_link(s: &Session, id: &str, url: &str) -> CommandResult<Url> {
    let id = ItemKey::parse(id)?;
    let listed = id.with(s, |v, id| {
        let item = v.get(id)?;
        Ok(in_notes(crate::item_view::notes(&item), url))
    })?;
    if !listed {
        return Err(ErrorCode::InvalidInput.into());
    }
    link_url(url).ok_or(ErrorCode::InvalidInput.into())
}

/// `http(s)://` URL of a stored login URL; a bare host (`example.com`) gets `https://`.
/// App links (`androidapp://`) and other schemes: `None`.
pub(crate) fn web_url(stored: &str) -> Option<Url> {
    let stored = stored.trim();
    let parsed = match Url::parse(stored) {
        Ok(url) => url,
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            Url::parse(&format!("https://{stored}")).ok()?
        }
        Err(_) => return None,
    };
    (matches!(parsed.scheme(), "http" | "https") && parsed.host_str().is_some()).then_some(parsed)
}

pub(crate) fn change_password_url(site: &Url) -> Option<Url> {
    let host = site.host_str()?;
    let port = site.port().map(|p| format!(":{p}")).unwrap_or_default();
    Url::parse(&format!("https://{host}{port}/.well-known/change-password")).ok()
}

/// The note holds `url` as written, or as a GFM autolink (`www.…` gets `http://`, a bare
/// address `mailto:`).
fn in_notes(notes: &str, url: &str) -> bool {
    let bare = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("mailto:"))
        .unwrap_or(url);
    !bare.is_empty() && (notes.contains(url) || notes.contains(bare))
}

/// Links a note may open: web and mail only.
fn link_url(text: &str) -> Option<Url> {
    let url = Url::parse(text.trim()).ok()?;
    matches!(url.scheme(), "http" | "https" | "mailto").then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_url_accepts_http_and_bare_hosts_only() {
        let url = |s: &str| web_url(s).map(String::from);
        assert_eq!(
            url("https://example.com/login").as_deref(),
            Some("https://example.com/login")
        );
        assert_eq!(url("example.com").as_deref(), Some("https://example.com/"));
        assert_eq!(url("androidapp://com.example.app"), None);
        assert_eq!(url("javascript:alert(1)"), None);
        assert_eq!(url("file:///etc/passwd"), None);
    }

    #[test]
    fn change_password_url_is_https_well_known_on_the_same_host() {
        let site = Url::parse("http://accounts.example.com:8443/signin?next=1").unwrap();
        assert_eq!(
            change_password_url(&site).map(String::from).as_deref(),
            Some("https://accounts.example.com:8443/.well-known/change-password")
        );
    }

    #[test]
    fn note_links_must_be_in_the_note() {
        let notes = "See [docs](https://example.com/docs), www.example.org or me@example.com";
        assert!(in_notes(notes, "https://example.com/docs"));
        assert!(in_notes(notes, "http://www.example.org"));
        assert!(in_notes(notes, "mailto:me@example.com"));
        assert!(!in_notes(notes, "https://evil.example/?secret=1"));
        assert!(!in_notes(notes, "http://"));
    }

    #[test]
    fn note_links_allow_web_and_mail_only() {
        assert!(link_url("https://example.com/a").is_some());
        assert!(link_url("mailto:me@example.com").is_some());
        assert!(link_url("javascript:alert(1)").is_none());
        assert!(link_url("tel:+100").is_none());
        assert!(link_url("/relative").is_none());
    }
}
