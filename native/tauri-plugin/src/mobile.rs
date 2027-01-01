//! Calls into the Kotlin (`RsPassPlugin`) / Swift (`RsPassPlugin`) class. Key bytes travel as
//! base64 in the plugin IPC JSON; decoded copies are zeroized (`docs/tech/crypto.md` § Mobile
//! device keys).

#[cfg(target_os = "ios")]
mod credential_exchange;
#[cfg(target_os = "android")]
mod sync_folder;

use std::time::Duration;

use crate::key_error::KeyError;
use base64ct::{Base64, Encoding};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tauri::plugin::{PluginApi, PluginHandle};
use tauri::{Manager, Runtime};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_rs_pass);

/// Failure reported by the OS glue. Messages never contain key material.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The user dismissed the system prompt.
    #[error("cancelled")]
    Cancelled,
    /// Key gone or unusable (biometrics changed, key store reset).
    #[error("key invalidated")]
    Invalidated,
    /// Biometry not recognized or locked out.
    #[error("not recognized")]
    NotRecognized,
    #[error("native key store failed")]
    KeyStore(KeyError),
    #[error("{0}")]
    Failed(String),
}

impl From<tauri::plugin::mobile::PluginInvokeError> for Error {
    fn from(e: tauri::plugin::mobile::PluginInvokeError) -> Self {
        if let tauri::plugin::mobile::PluginInvokeError::InvokeRejected(error) = e {
            if let Some(key) = error.code.as_deref().and_then(KeyError::parse) {
                return Self::KeyStore(key);
            }
            match error.message.as_deref() {
                Some("cancelled") => return Self::Cancelled,
                Some("invalidated") => return Self::Invalidated,
                Some("not recognized") => return Self::NotRecognized,
                _ => {}
            }
        }
        Self::Failed("native operation failed".to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BiometricStatus {
    /// Strong biometrics enrolled and a device passcode set.
    pub available: bool,
    /// iOS: Face ID (else Touch ID); Android: always false.
    pub face: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillStatus {
    pub supported: bool,
    /// rs-pass is the selected autofill service / credential provider.
    pub enabled: bool,
}

/// Password, passkey or time-code identity above the iOS keyboard.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Identity {
    /// Web domain of a login URL, or the relying party of a passkey.
    pub service: String,
    pub username: String,
    pub time_code: bool,
    pub credential_id: Option<Vec<u8>>,
    pub user_handle: Vec<u8>,
    /// `<vault id>/<item id>`, handed back to the extension on selection.
    pub record: String,
}

/// Original cold-launch receipt. Its URL contains a verification-code seed.
#[cfg(target_os = "ios")]
pub struct LaunchUrl {
    pub url: Zeroizing<String>,
    pub id: String,
    pub received_ms: i64,
}

#[cfg(target_os = "ios")]
impl std::fmt::Debug for LaunchUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchUrl").finish_non_exhaustive()
    }
}

/// Handle to the platform class; managed state of the app.
pub struct Mobile<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> Clone for Mobile<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R: Runtime> std::fmt::Debug for Mobile<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mobile")
    }
}

pub(crate) fn register<R: Runtime, C: DeserializeOwned>(
    api: &PluginApi<R, C>,
) -> Result<Mobile<R>, Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin("dev.rs_pass.autofill", "RsPassPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_rs_pass)?;
    Ok(Mobile(handle))
}

pub trait MobileExt<R: Runtime> {
    fn rs_pass(&self) -> Mobile<R>;
}

impl<R: Runtime, T: Manager<R>> MobileExt<R> for T {
    fn rs_pass(&self) -> Mobile<R> {
        self.state::<Mobile<R>>().inner().clone()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Copy<'a> {
    text: &'a str,
    clear_after_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyId<'a> {
    id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StoreKey<'a> {
    id: &'a str,
    key: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoadKey<'a> {
    id: &'a str,
    title: &'a str,
}

#[derive(Deserialize)]
struct KeyBytes {
    key: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PairingScan<'a> {
    scan_id: u32,
    title: &'a str,
    cancel: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PairingScanId {
    scan_id: u32,
}

#[derive(Deserialize)]
struct PairingScanReply {
    text: Option<String>,
}

#[derive(Deserialize)]
struct Empty {}

#[cfg(target_os = "ios")]
pub struct AttachmentFolder<R: Runtime> {
    pub path: std::path::PathBuf,
    token: String,
    plugin: PluginHandle<R>,
}

#[cfg(target_os = "ios")]
impl<R: Runtime> std::fmt::Debug for AttachmentFolder<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AttachmentFolder")
    }
}

#[cfg(target_os = "ios")]
impl<R: Runtime> Drop for AttachmentFolder<R> {
    fn drop(&mut self) {
        let _: Result<Empty, _> = self
            .plugin
            .run_mobile_plugin("attachmentFolderClose", KeyId { id: &self.token });
    }
}

impl<R: Runtime> Mobile<R> {
    /// Receives the data-free Generator widget shortcut from the native app.
    ///
    /// # Errors
    /// The native plugin could not attach the listener.
    pub async fn widget_shortcut_listen(&self, channel: tauri::ipc::Channel) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Listener {
            channel: tauri::ipc::Channel,
        }

        let _: Empty = self
            .0
            .run_mobile_plugin_async("widgetShortcutListen", Listener { channel })
            .await?;
        Ok(())
    }

    /// iOS device build signed with the optional multicast entitlement.
    #[cfg(target_os = "ios")]
    #[must_use]
    pub fn ios_multicast_enabled(&self) -> bool {
        #[derive(Deserialize)]
        struct Capability {
            enabled: bool,
        }
        self.call::<Capability>("multicastCapability", ())
            .is_ok_and(|reply| reply.enabled)
    }

    /// Reads the optional server suggested by the mobile device administrator.
    ///
    /// # Errors
    /// The native managed configuration could not be read.
    pub async fn managed_sync_server(&self) -> Result<Option<String>, Error> {
        #[derive(Deserialize)]
        struct ManagedServer {
            url: Option<String>,
        }
        let reply: ManagedServer = self
            .0
            .run_mobile_plugin_async("managedSyncServer", ())
            .await?;
        Ok(reply.url)
    }

    fn call<T: DeserializeOwned>(&self, method: &str, args: impl Serialize) -> Result<T, Error> {
        Ok(self.0.run_mobile_plugin(method, args)?)
    }

    /// Returns the first decoded QR text, or `None` after cancellation.
    ///
    /// # Errors
    /// Camera permission was denied or the scanner could not open.
    pub async fn scan_qr(
        &self,
        scan_id: u32,
        title: &str,
        cancel: &str,
    ) -> Result<Option<String>, Error> {
        let args = PairingScan {
            scan_id,
            title,
            cancel,
        };
        let reply: PairingScanReply = self.0.run_mobile_plugin_async("pairingScan", args).await?;
        Ok(reply.text)
    }

    /// Closes the matching native scanner if it is still open.
    ///
    /// # Errors
    /// The native cancellation call could not be made.
    pub async fn cancel_qr_scan(&self, scan_id: u32) -> Result<(), Error> {
        let _: Empty = self
            .0
            .run_mobile_plugin_async("pairingScanCancel", PairingScanId { scan_id })
            .await?;
        Ok(())
    }

    /// Open an iOS directory picker. Dropping its result releases the scoped grant.
    ///
    /// # Errors
    /// The picker or document provider refused access.
    #[cfg(target_os = "ios")]
    pub fn attachment_folder(&self) -> Result<Option<AttachmentFolder<R>>, Error> {
        #[derive(Deserialize)]
        struct Choice {
            path: Option<std::path::PathBuf>,
            token: Option<String>,
        }
        let choice: Choice = self.call("attachmentFolderPick", ())?;
        Ok(choice
            .path
            .zip(choice.token)
            .map(|(path, token)| AttachmentFolder {
                path,
                token,
                plugin: self.0.clone(),
            }))
    }

    /// Android: read-only document and display name selected by the native import picker.
    ///
    /// # Errors
    /// [`Error::Failed`] if the document cannot be opened as a complete file or stream.
    #[cfg(target_os = "android")]
    pub fn import_file(&self, uri: &str) -> Result<(String, std::fs::File), Error> {
        self.open_document(uri, false)
    }

    /// Open the document selected in the Android save picker for replacement.
    ///
    /// # Errors
    /// The provider refused access to the selected document.
    #[cfg(target_os = "android")]
    pub fn attachment_output(&self, uri: &str) -> Result<std::fs::File, Error> {
        self.open_document(uri, true).map(|(_, file)| file)
    }

    #[cfg(target_os = "android")]
    fn open_document(&self, uri: &str, write: bool) -> Result<(String, std::fs::File), Error> {
        #[derive(Serialize)]
        struct Args<'a> {
            uri: &'a str,
        }
        #[derive(Deserialize)]
        struct Opened {
            name: String,
            fd: i32,
        }
        let method = if write {
            "attachmentOpenOutput"
        } else {
            "importOpenFile"
        };
        let opened = self.call::<Opened>(method, Args { uri })?;
        let file = adopt_document_fd(opened.fd)
            .map_err(|_| Error::Failed("import document failed".to_owned()))?;
        Ok((opened.name, file))
    }

    /// Writes `text` marked sensitive; the OS glue clears it after `clear_after` if unchanged
    /// (zero = never).
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn clipboard_copy(&self, text: &str, clear_after: Duration) -> Result<(), Error> {
        let clear_after_ms = u64::try_from(clear_after.as_millis()).unwrap_or(u64::MAX);
        self.call::<Empty>(
            "clipboardCopy",
            Copy {
                text,
                clear_after_ms,
            },
        )
        .map(drop)
    }

    /// Clears the clipboard if it still holds the last value we wrote.
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn clipboard_clear_own(&self) -> Result<(), Error> {
        self.call::<Empty>("clipboardClearOwn", ()).map(drop)
    }

    /// Presents the OS share sheet with the reviewed report as a temporary text or ZIP file.
    /// Completion means the sheet was presented, not that the user sent the report.
    ///
    /// # Errors
    /// [`Error::Failed`] if the file cannot be prepared or the sheet cannot be presented.
    pub fn diagnostic_share(&self, report: &str, archive: bool) -> Result<(), Error> {
        let payload = crate::diagnostic::Share::new(report, archive)
            .map_err(|_| Error::Failed("diagnostic archive failed".to_owned()))?;
        self.call::<Empty>("diagnosticShare", payload).map(drop)
    }

    /// Device suggest key (32 bytes), created on first use; no user presence.
    ///
    /// # Errors
    /// [`Error::Invalidated`] if the Keystore key is gone; [`Error::Failed`].
    pub fn suggest_key(&self) -> Result<Zeroizing<[u8; 32]>, Error> {
        decode_key(self.call("suggestKey", ())?)
    }

    /// # Errors
    /// [`Error::Failed`].
    pub fn suggest_key_delete(&self) -> Result<(), Error> {
        self.call::<Empty>("suggestKeyDelete", ()).map(drop)
    }

    /// # Errors
    /// [`Error::Failed`].
    pub fn biometric_status(&self) -> Result<BiometricStatus, Error> {
        self.call("biometricStatus", ())
    }

    /// Seals `key` under a biometric-bound key named after `id`. Android prompts once here (the
    /// Keystore key needs biometrics for every use); iOS does not.
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn biometric_store(&self, id: &str, key: &[u8; 32]) -> Result<(), Error> {
        let mut key = Base64::encode_string(key);
        let result = self.call::<Empty>("biometricStore", StoreKey { id, key: &key });
        key.zeroize();
        result.map(drop)
    }

    /// Prompts for biometrics, then opens the key stored under `id`.
    ///
    /// # Errors
    /// [`Error::Cancelled`], [`Error::Invalidated`], [`Error::Failed`].
    pub fn biometric_load(&self, id: &str, title: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
        decode_key(self.call("biometricLoad", LoadKey { id, title })?)
    }

    /// No error if absent.
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn biometric_delete(&self, id: &str) -> Result<(), Error> {
        self.call::<Empty>("biometricDelete", KeyId { id })
            .map(drop)
    }

    /// # Errors
    /// [`Error::Failed`].
    pub fn autofill_status(&self) -> Result<AutofillStatus, Error> {
        self.call("autofillStatus", ())
    }

    /// Opens the OS screen that selects the autofill provider.
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn autofill_open_settings(&self) -> Result<(), Error> {
        self.call::<Empty>("autofillOpenSettings", ()).map(drop)
    }

    /// iOS: replaces the keyboard suggestions (`ASCredentialIdentityStore`).
    ///
    /// # Errors
    /// [`Error::Failed`].
    pub fn identities_replace(&self, identities: &[Identity]) -> Result<(), Error> {
        #[derive(Serialize)]
        struct Args<'a> {
            identities: &'a [Identity],
        }
        self.call::<Empty>("identitiesReplace", Args { identities })
            .map(drop)
    }

    /// # Errors
    /// [`Error::Failed`].
    pub fn identities_clear(&self) -> Result<(), Error> {
        self.call::<Empty>("identitiesClear", ()).map(drop)
    }

    /// iOS: the `otpauth://` URL the app was launched with, once; later links arrive as
    /// `RunEvent::Opened`. Holds a one-time password seed.
    ///
    /// # Errors
    /// [`Error::Failed`].
    #[cfg(target_os = "ios")]
    pub fn launch_url_take(&self) -> Result<Option<LaunchUrl>, Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Launch {
            url: Option<String>,
            id: Option<String>,
            received_ms: Option<i64>,
        }
        let receipt: Launch = self.call("launchUrlTake", ())?;
        Ok(
            match (
                receipt.url.map(Zeroizing::new),
                receipt.id,
                receipt.received_ms,
            ) {
                (Some(url), Some(id), Some(received_ms)) => Some(LaunchUrl {
                    url,
                    id,
                    received_ms,
                }),
                _ => None,
            },
        )
    }

    /// Discard incoming setup links and credential exchanges before changing the profile.
    ///
    /// # Errors
    /// The native queue could not be cleared.
    #[cfg(target_os = "ios")]
    pub fn pending_clear(&self) -> Result<(), Error> {
        self.call::<Empty>("pendingClear", ()).map(drop)
    }

    /// iOS: the app group container shared with the autofill extension.
    ///
    /// # Errors
    /// [`Error::Failed`] without the App Group entitlement.
    pub fn app_group_dir(&self) -> Result<std::path::PathBuf, Error> {
        #[derive(Deserialize)]
        struct Dir {
            path: std::path::PathBuf,
        }
        self.call::<Dir>("appGroupDir", ()).map(|d| d.path)
    }
}

#[cfg(target_os = "android")]
#[expect(
    unsafe_code,
    reason = "adopt the sole-owned descriptor detached by the Android plugin"
)]
fn adopt_document_fd(fd: i32) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd as _;

    if fd < 0 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    // SAFETY: File::from_raw_fd requires an open, owned descriptor (std::os::fd::FromRawFd).
    // RsPassPlugin.openDocument and SyncDocumentTree.descriptor each open a fresh PFD in
    // this app process and detach it exactly once before sending it to the Rust-only plugin.
    // Android detachFd transfers ownership. Neither native caller retains or closes the fd.
    // File becomes its sole owner and closes it on every return path.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

fn decode_key(mut bytes: KeyBytes) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    let decoded = Base64::decode(bytes.key.as_bytes(), out.as_mut_slice()).map(<[u8]>::len);
    bytes.key.zeroize();
    match decoded {
        Ok(32) => Ok(out),
        _ => Err(Error::Invalidated),
    }
}
