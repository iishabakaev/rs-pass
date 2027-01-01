//! Direct (P2P) sync (`docs/product/desktop.md` § Sync): attach, peers, pairing a new device
//! (offer with QR code on the existing device; join on the new one).

mod endpoint;
pub(crate) mod scan;

use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use secrecy::SecretString;
use serde::Serialize;
use specta::Type;
use tauri::AppHandle;
use tauri_specta::Event;

use crate::commands::blocking;
use crate::commands::sharing::MemberRole;
use crate::commands::sharing::VaultsJoined;
use crate::commands::vaults::VaultSummary;
use crate::error::{CommandError, CommandResult, ErrorCode, command};
use crate::item_view::parse_vault_id;
use crate::state::Session;

#[derive(Debug, Serialize, Type)]
pub struct P2pPeer {
    /// Endpoint id (device key), hex.
    pub id: String,
    pub addrs: Vec<String>,
}

#[derive(Clone, Serialize, Type)]
pub struct P2pOffer {
    /// Public correlation id; unrelated to the one-time pairing secret.
    pub offer_id: String,
    /// `rspair1-…`: contains a one-time secret; shown, never logged.
    pub text: String,
    /// A one-use typed code, including a public endpoint locator.
    pub typed_code: String,
    /// Public endpoint details for a joining device without local discovery.
    pub peer_contact: String,
    /// The same text as a QR code (`data:image/svg+xml` URL).
    pub qr: String,
    /// When the offer stops working (ISO 8601).
    pub expires_at: String,
}

impl Drop for P2pOffer {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.text.zeroize();
        self.qr.zeroize();
        self.typed_code.zeroize();
    }
}

impl std::fmt::Debug for P2pOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P2pOffer(..)")
    }
}

/// Pairing progress on the existing device.
#[derive(Debug, Clone, Serialize, Type, Event)]
#[serde(tag = "state", rename_all = "snake_case")]
#[tauri_specta(event_name = "p2p://pairing")]
pub enum P2pPairing {
    /// A new device connected: compare this code with its screen, then answer.
    Code {
        offer_id: String,
        code: String,
    },
    Paired {
        offer_id: String,
    },
    Failed {
        offer_id: String,
        error: ErrorCode,
        diagnostic: Option<String>,
    },
}

impl P2pPairing {
    fn failed(offer_id: String, error: CommandError) -> Self {
        let error = if error.code == ErrorCode::Locked {
            error
        } else {
            error.at(Step::Sync)
        };
        Self::Failed {
            offer_id,
            error: error.code,
            diagnostic: error.diagnostic,
        }
    }
}

/// Direct sync for `vault` with these settings (also to change them). `relay`: `null` (none),
/// `"n0"` (public n0 relays) or an `https://` self-hosted relay URL.
pub(crate) fn attach(
    s: &Session,
    vault: VaultId,
    relay: Option<String>,
    mdns: bool,
) -> CommandResult<()> {
    let relay = relay.map(|r| r.trim().to_owned()).filter(|r| !r.is_empty());
    if relay
        .as_deref()
        .is_some_and(|r| r != "n0" && !r.starts_with("https://"))
    {
        return Err(ErrorCode::InvalidServerUrl.into());
    }
    endpoint::attach(s, vault, relay, mdns)
}

#[tauri::command]
#[specta::specta]
pub async fn p2p_peers(app: AppHandle, vault: String) -> CommandResult<Vec<P2pPeer>> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        blocking(app, move |s| endpoint::peers(s, vault)).await
    })
    .await
}

/// Opens a 5-minute offer for a new device. Progress arrives as `p2p://pairing` events.
#[tauri::command]
#[specta::specta]
pub async fn p2p_offer(app: AppHandle, vault: String) -> CommandResult<P2pOffer> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let handle = app.clone();
        blocking(app, move |s| endpoint::offer(s, &handle, vault)).await
    })
    .await
}

/// Offer the account's eligible Direct vaults in one native code comparison.
#[tauri::command]
#[specta::specta]
pub async fn p2p_account_offer(app: AppHandle, vault: String) -> CommandResult<P2pOffer> {
    command(Step::Sync, async {
        let id = parse_vault_id(&vault)?;
        let handle = app.clone();
        blocking(app, move |s| endpoint::account_offer(s, &handle, id)).await
    })
    .await
}

/// Opens a member-only offer. It sends no account Secret Key and does not invite anyone.
#[tauri::command]
#[specta::specta]
pub async fn p2p_member_offer(app: AppHandle, vault: String) -> CommandResult<P2pOffer> {
    command(Step::Sync, async {
        let vault = parse_vault_id(&vault)?;
        let handle = app.clone();
        blocking(app, move |s| endpoint::member_offer(s, &handle, vault)).await
    })
    .await
}

/// Owner reauthentication before opening a QR/link membership invitation.
#[tauri::command]
#[specta::specta]
pub async fn p2p_invitation_offer(
    app: AppHandle,
    vault: String,
    role: MemberRole,
    master_password: String,
) -> CommandResult<P2pOffer> {
    command(Step::Sync, async {
        let id = parse_vault_id(&vault)?;
        let master = SecretString::from(master_password);
        let handle = app.clone();
        blocking(app, move |s| {
            endpoint::invitation::offer(s, &handle, id, role, &master)
        })
        .await
    })
    .await
}

/// Authenticate the invitation code using the recipient's unlocked account.
#[tauri::command]
#[specta::specta]
pub async fn p2p_invitation_join_start(
    app: AppHandle,
    link: String,
    code: String,
) -> CommandResult<String> {
    command(Step::Sync, async {
        let code = zeroize::Zeroizing::new(code);
        blocking(app, move |s| {
            endpoint::invitation::join_start(s, &link, &code)
        })
        .await
    })
    .await
}

/// Unlocked recipient account: starts a separate, session-bound member join.
#[tauri::command]
#[specta::specta]
pub async fn p2p_member_join_start(app: AppHandle, offer: String) -> CommandResult<String> {
    command(Step::Sync, async {
        blocking(app, move |s| endpoint::member_join_start(s, &offer)).await
    })
    .await
}

/// Codes confirmed: installs only a secret-free member package and starts ordinary sync.
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_member(app: AppHandle) -> CommandResult<VaultSummary> {
    command(Step::Sync, async {
        let handle = app.clone();
        let joined = blocking(app, endpoint::join_member).await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Connect to the offer (new device, or a further vault for this account); returns the code
/// to compare.
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_start(app: AppHandle, offer: String) -> CommandResult<String> {
    command(Step::Sync, async {
        blocking(app, move |s| endpoint::join_start(s, &offer)).await
    })
    .await
}

/// Codes match: wait until the other device approves too (up to the offer's lifetime).
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_confirm(app: AppHandle) -> CommandResult<()> {
    command(Step::Sync, async {
        blocking(app, endpoint::join_confirm).await
    })
    .await
}

/// Creates this device's vault from the pairing with the master password; unlocks and syncs.
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_finish(app: AppHandle, password: String) -> CommandResult<VaultsJoined> {
    command(Step::Sync, async {
        let password = SecretString::from(password);
        let handle = app.clone();
        let joined = blocking(app, move |s| endpoint::join_finish(s, &password)).await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Join or resume eligible Direct vaults into the unlocked account, reporting each outcome.
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_vaults(app: AppHandle) -> CommandResult<VaultsJoined> {
    command(Step::Sync, async {
        let handle = app.clone();
        let joined = blocking(app, endpoint::join_vaults).await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

/// Unlocked account, codes confirmed: adds the paired vault to this account (it opens with the
/// account key, no password), then syncs. Another account's vault: `not_member`.
#[tauri::command]
#[specta::specta]
pub async fn p2p_join_vault(app: AppHandle) -> CommandResult<VaultSummary> {
    command(Step::Sync, async {
        let handle = app.clone();
        let joined = blocking(app, endpoint::join_vault).await?;
        crate::sync::after_unlock(&handle);
        Ok(joined)
    })
    .await
}

#[tauri::command]
#[specta::specta]
pub async fn p2p_join_cancel(app: AppHandle) -> CommandResult<()> {
    command(Step::Sync, async {
        blocking(app, |s| {
            endpoint::join_cancel(s);
            Ok(())
        })
        .await
    })
    .await
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}
