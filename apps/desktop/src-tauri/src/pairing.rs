//! Pairing of a browser extension (`docs/tech/browser-extension.md` § Pairing): the bridge
//! thread waits on a native dialog; only the approved request gets a [`PairToken`].

use std::time::{Duration, Instant};

use rs_pass_bridge::PairToken;
use tauri::{AppHandle, Manager};

use crate::native_dialog::{self, Confirm};
use crate::native_text::{tr, trf};
use crate::prefs::PairedExtension;
use crate::state::Session;

/// How long the dialog waits for a click.
const TIMEOUT: Duration = Duration::from_secs(110);
/// The extension gives up after 130 s; a request that waited this long behind another dialog
/// is denied instead of being shown to nobody.
const MAX_QUEUED: Duration = Duration::from_secs(15);

/// Blocks the calling (bridge) thread until the user decides in a native dialog.
pub fn ask(app: &AppHandle, origin: &str, browser: &str, code: &str) -> Option<PairToken> {
    let queued = Instant::now();
    let message = trf(
        "The rs-pass extension in {} asks to use this app. Allow only if the extension shows \
         the same code:\n\n{}\n\n{}",
        "Расширение rs-pass в {} запрашивает доступ к приложению. Разрешайте, только если \
         расширение показывает тот же код:\n\n{}\n\n{}",
        &[browser, &spaced(code), origin],
    );
    let confirm = Confirm {
        title: tr("Allow browser extension?", "Разрешить расширение браузера?"),
        message,
        allow: tr("Allow", "Разрешить"),
        deny: tr("Deny", "Запретить"),
    };
    let approved =
        native_dialog::confirm_unless(app, confirm, TIMEOUT, || queued.elapsed() > MAX_QUEUED);
    if approved {
        remember(app, origin, browser)
    } else {
        None
    }
}

/// `123456` → `123 456`, easier to compare.
fn spaced(code: &str) -> String {
    let (a, b) = code.split_at(code.len() / 2);
    format!("{a} {b}")
}

/// Stores the new installation; the token itself is only returned, never stored.
pub(crate) fn remember(app: &AppHandle, origin: &str, browser: &str) -> Option<PairToken> {
    let token = PairToken::generate().ok()?;
    let entry = PairedExtension {
        origin: origin.to_owned(),
        browser: browser.to_owned(),
        paired_at: jiff::Timestamp::now().as_millisecond(),
        token_hash: token.hash(),
    };
    app.state::<Session>()
        .prefs
        .update(|p| {
            p.extension_origins.retain(PairedExtension::is_valid);
            p.extension_origins.push(entry);
        })
        .ok()?;
    Some(token)
}

/// The request comes from an installation the user approved: same origin and its token.
pub fn is_paired(session: &Session, origin: &str, token: Option<&PairToken>) -> bool {
    let Some(hash) = token.map(PairToken::hash) else {
        return false;
    };
    session
        .prefs
        .get()
        .extension_origins
        .iter()
        .any(|e| e.is_valid() && e.origin == origin && e.token_hash == hash)
}

#[cfg(test)]
mod tests {
    #[test]
    fn codes_are_split_for_reading() {
        assert_eq!(super::spaced("123456"), "123 456");
    }
}
