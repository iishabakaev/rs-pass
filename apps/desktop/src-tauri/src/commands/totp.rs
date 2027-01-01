use rs_pass_diagnostics::Step;
use secrecy::ExposeSecret;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use super::blocking;
use super::items::unix_now;
use crate::error::{CommandResult, command};
use crate::item_view;
use crate::state::Session;

pub mod camera;
pub mod hotp;
pub mod setup;

#[derive(Debug, Serialize, Type)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u32,
    pub period: u32,
}

#[tauri::command]
#[specta::specta]
pub async fn totp_code(app: AppHandle, id: String) -> CommandResult<TotpCode> {
    command(Step::Totp, async {
        let handle = app.clone();
        super::items::ask_reauth_on_limit(&handle, blocking(app, move |s| code(s, &id)).await)
    })
    .await
}

pub(crate) fn code(s: &Session, id: &str) -> CommandResult<TotpCode> {
    super::items::ItemKey::parse(id)?.with(s, |v, id| {
        let item = v.get(id)?;
        let uri = item_view::totp_source(&item)?;
        let now = unix_now();
        let code = rs_pass_otp::code(uri, now)?;
        // Period = distance between two code boundaries.
        let period = rs_pass_otp::code(uri, now + code.remaining_secs)?.remaining_secs;
        super::items::shown(s, id)?;
        Ok(TotpCode {
            code: code.value.expose_secret().to_owned(),
            remaining: u32::try_from(code.remaining_secs).unwrap_or(u32::MAX),
            period: u32::try_from(period).unwrap_or(u32::MAX),
        })
    })
}

/// Largest screenshot read for a QR code.
const MAX_QR_FILE: u64 = 64 * 1024 * 1024;

/// `otpauth://` URI from a QR code in a PNG the user picks (a screenshot of a site's 2FA setup
/// page); `None` if cancelled. Filled into the form's one-time password field.
#[tauri::command]
#[specta::specta]
pub async fn totp_scan_qr_image(app: AppHandle) -> CommandResult<Option<String>> {
    command(Step::Totp, async {
        use tauri_plugin_dialog::DialogExt as _;
        let generation = blocking(app.clone(), |s| s.with_account(|_| Ok(s.generation()))).await?;
        let picked = app
            .dialog()
            .file()
            .add_filter("PNG", &["png"])
            .blocking_pick_file();
        let handle = app.clone();
        blocking(app, move |s| {
            let png = super::transfer::picked::read_screenshot(&handle, picked, MAX_QR_FILE)?;
            scan_result(s, generation, png.as_deref().map(Vec::as_slice))
        })
        .await
    })
    .await
}

fn scan_result(s: &Session, generation: u64, png: Option<&[u8]>) -> CommandResult<Option<String>> {
    let Some(png) = png else {
        return Ok(None);
    };
    let uri = rs_pass_otp::uri_from_qr_png(png)?;
    s.with_account(|_| {
        s.ensure_generation(generation)?;
        Ok(Some(uri.expose().to_owned()))
    })
}

#[cfg(test)]
mod screenshot_tests;

#[cfg(test)]
mod tests {

    use secrecy::SecretString;

    use crate::commands::tests::{PASSWORD, login, session};
    use crate::commands::{items, vault};
    use crate::error::{CommandResult, ErrorCode};

    #[test]
    fn many_totp_codes_ask_for_the_password() -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        vault::create(&s, &SecretString::from(PASSWORD))?;
        let cap = rs_pass_vault::guard::MAX_DISTINCT_PER_SESSION;
        let ids = (0..=cap)
            .map(|_| items::create(&s, &login(None)))
            .collect::<CommandResult<Vec<_>>>()?;
        for id in &ids[..cap] {
            super::code(&s, id)?;
        }
        super::code(&s, &ids[0])?;
        let over = super::code(&s, &ids[cap]).unwrap_err();
        assert_eq!(over.code, ErrorCode::ReauthRequired);
        Ok(())
    }
}
