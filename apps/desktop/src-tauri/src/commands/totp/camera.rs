//! OTP setup in the mobile item editor. The scanner returns only to the session that opened it.

use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use crate::error::CommandResult;

#[derive(Serialize, Type)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(
    desktop,
    expect(dead_code, reason = "the mobile result is exported on desktop")
)]
pub enum OtpScan {
    Cancelled,
    Unavailable,
    Invalid,
    Setup { uri: String },
}

#[tauri::command]
#[specta::specta]
pub async fn totp_scan_qr_camera(app: AppHandle, scan_id: u32) -> CommandResult<OtpScan> {
    #[cfg(desktop)]
    {
        let _ = (app, scan_id);
        Ok(OtpScan::Unavailable)
    }
    #[cfg(mobile)]
    {
        use rs_pass_diagnostics::Step;
        use rs_pass_model::SecretText;
        use rs_pass_tauri_plugin::MobileExt as _;
        use tauri::Manager as _;

        use crate::error::{ErrorCode, command};
        use crate::native_text::tr;
        use crate::state::Session;

        command(Step::Totp, async {
            let session = app.state::<Session>();
            let generation = session.with_account(|_| Ok(session.generation()))?;
            let result = app
                .rs_pass()
                .scan_qr(
                    scan_id,
                    tr(
                        "Scan OTP setup QR code",
                        "Сканировать QR-код одноразового пароля",
                    ),
                    tr("Cancel", "Отмена"),
                )
                .await
                .map(|text| text.map(SecretText::from));
            session.with_account(|_| {
                if session.generation() != generation {
                    return Err(ErrorCode::Locked.into());
                }
                Ok(match result {
                    Ok(Some(text)) if text.expose().len() <= 4096 => {
                        match rs_pass_otp::uri_from_qr_text(&text) {
                            Ok(uri) => OtpScan::Setup {
                                uri: uri.expose().to_owned(),
                            },
                            Err(_) => OtpScan::Invalid,
                        }
                    }
                    Ok(Some(_)) => OtpScan::Invalid,
                    Ok(None) => OtpScan::Cancelled,
                    Err(_) => OtpScan::Unavailable,
                })
            })
        })
        .await
    }
}

#[tauri::command]
#[specta::specta]
pub async fn totp_cancel_qr_camera(app: AppHandle, scan_id: u32) -> CommandResult<()> {
    #[cfg(mobile)]
    {
        use rs_pass_tauri_plugin::MobileExt as _;
        app.rs_pass()
            .cancel_qr_scan(scan_id)
            .await
            .map_err(|e| crate::error::internal(&e))?;
    }
    #[cfg(desktop)]
    let _ = (app, scan_id);
    Ok(())
}
