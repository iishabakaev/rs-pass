use serde::Serialize;
use specta::Type;
use tauri::AppHandle;

use crate::error::CommandResult;

#[derive(Serialize, Type)]
#[serde(tag = "status", rename_all = "snake_case")]
#[cfg_attr(
    desktop,
    expect(
        dead_code,
        reason = "desktop exports the mobile command contract to TypeScript"
    )
)]
pub enum PairingScan {
    Cancelled,
    Unavailable,
    Invalid,
    Offer { text: String },
}

/// Scans one QR code in the mobile app. The form still requires explicit connection.
#[tauri::command]
#[specta::specta]
pub async fn p2p_scan_offer(
    app: AppHandle,
    scan_id: u32,
    requires_account: bool,
) -> CommandResult<PairingScan> {
    #[cfg(mobile)]
    {
        scan_offer(app, scan_id, requires_account).await
    }

    #[cfg(desktop)]
    {
        let _ = (app, scan_id, requires_account);
        Ok(PairingScan::Unavailable)
    }
}

/// Closes a matching scanner when its form goes away, including on lock.
#[tauri::command]
#[specta::specta]
pub async fn p2p_scan_cancel(app: AppHandle, scan_id: u32) -> CommandResult<()> {
    #[cfg(mobile)]
    {
        use rs_pass_tauri_plugin::MobileExt;
        app.rs_pass()
            .cancel_qr_scan(scan_id)
            .await
            .map_err(|error| crate::error::internal(&error))?;
    }
    #[cfg(desktop)]
    let _ = (app, scan_id);
    Ok(())
}

#[cfg(mobile)]
async fn scan_offer(
    app: AppHandle,
    scan_id: u32,
    requires_account: bool,
) -> CommandResult<PairingScan> {
    use rs_pass_tauri_plugin::MobileExt;
    use tauri::Manager;
    use zeroize::Zeroizing;

    use crate::error::ErrorCode;
    use crate::native_text::tr;
    use crate::state::Session;

    let session = app.state::<Session>();
    let generation = if requires_account {
        session.with_account(|_| Ok(session.generation()))?
    } else {
        session.generation()
    };
    let result = app
        .rs_pass()
        .scan_qr(
            scan_id,
            tr("Scan pairing QR code", "Сканировать QR-код сопряжения"),
            tr("Cancel", "Отмена"),
        )
        .await
        .map(|text| text.map(Zeroizing::new));
    if session.generation() != generation {
        return Err(ErrorCode::Locked.into());
    }
    Ok(match result {
        Ok(Some(mut text))
            if text.len() <= 4096
                && (rs_pass_sync_p2p::validate_offer(&text).is_ok()
                    || requires_account
                        && rs_pass_sync_p2p::validate_invitation(&text).is_ok()) =>
        {
            PairingScan::Offer {
                text: std::mem::take(&mut *text),
            }
        }
        Ok(Some(_)) => PairingScan::Invalid,
        Ok(None) => PairingScan::Cancelled,
        Err(_) => PairingScan::Unavailable,
    })
}
