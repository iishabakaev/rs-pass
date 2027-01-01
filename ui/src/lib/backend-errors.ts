import { i18n, type MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import { toast } from "sonner";
import { BackendError, type BackendErrorCode } from "./backend";
import { useReauth } from "./reauth";

const MESSAGES: Record<BackendErrorCode, MessageDescriptor> = {
  locked: msg`Vault is locked.`,
  wrong_password: msg`Wrong password or Secret Key.`,
  secret_key_required: msg`Enter your Secret Key to unlock on this device.`,
  not_found: msg`Not found.`,
  item_changed: msg`This item changed. Review the latest version before trying again.`,
  invalid_input: msg`Invalid input.`,
  travel_active: msg`End travel mode before making this change.`,
  already_initialized: msg`A vault already exists.`,
  password_required: msg`This file needs its password.`,
  kdf_limit: msg`The file's key derivation cost is above the import limit. Lower it in the source app and export again.`,
  unsupported_file: msg`Cannot read this file in the chosen format.`,
  secret_file_failed: msg`Could not process the secret file. Check the format, recipient vault and file integrity.`,
  attachment_limit: msg`An item can hold up to 16 files totaling 8 MiB.`,
  file_exists: msg`A file with this name already exists. Choose another name.`,
  breach_check_disabled: msg`Turn on the breach check first.`,
  breach_service_unavailable: msg`The breach check service is unreachable. Nothing was checked; try again later.`,
  not_attached: msg`Sync is not set up.`,
  share_server_required: msg`Attach this vault to a sync server to issue and manage snapshot shares.`,
  share_unavailable: msg`This share is unavailable or the waiting period has not elapsed.`,
  share_passphrase: msg`Enter this link's passphrase.`,
  share_unsupported_item: msg`This item cannot be shared as a snapshot.`,
  share_size: msg`The snapshot is too large. Select fewer or smaller items.`,
  folder_mismatch: msg`This folder or server holds another vault.`,
  icloud_unavailable: msg`iCloud Drive is not available. Turn it on for this Apple ID in Settings. A Mac app built from source finds the rs-pass folder only after your iPhone used it.`,
  folder_no_vault: msg`Vault not found. Choose the folder set up on your other device, or check the server address and vault ID.`,
  sync_failed: msg`Sync failed. The folder or server may be unavailable, rolled back or damaged; nothing was merged.`,
  vault_name_taken: msg`Another vault already has this name.`,
  not_member: msg`You are not a member of this vault (never added, or removed).`,
  not_owner: msg`Only owners of this vault can do this.`,
  read_only: msg`This vault is read-only for you: you are a viewer.`,
  hotp_unavailable: msg`This device cannot generate HOTP for this item. Check HOTP authority in the item details.`,
  cannot_leave: msg`You created this vault, so you cannot leave it.`,
  no_qr_code: msg`No QR code with a one-time password setup found in this image. Use a PNG screenshot of the QR code.`,
  newer_format: msg`This vault was made by a newer rs-pass. Update the app to open it.`,
  rekeyed: msg`Your account got a new Secret Key on another device. Join again with the new Secret Key.`,
  not_synced: msg`To join again, the personal vault must sync through a folder or server.`,
  peer_unreachable: msg`None of the vault's other devices answered. Check that one is unlocked with direct sync on, and on the same network or relay.`,
  peer_contact_required: msg`Enter the public peer contact shown on the offering device, then connect again.`,
  pairing_failed: msg`Pairing failed: the offer expired, was used or declined, or the codes did not match. Start a new offer.`,
  already_attached: msg`This vault already syncs through another folder or server. Stop syncing first.`,
  invalid_server_url: msg`Enter an https:// server address. Plain http:// works only for a server on this computer.`,
  server_unreachable: msg`The sync server is unreachable. Check the address and your connection.`,
  registration_required: msg`This server needs a valid registration token to store a new vault.`,
  device_revoked: msg`This device was removed from the vault on another device. It keeps its local copy but no longer syncs.`,
  host_missing: msg`The browser bridge (rs-pass-native-host) is not installed next to the app.`,
  reauth_required: msg`Too many secrets opened in a short time. Enter your master password to continue.`,
  ssh_agent_unavailable: msg`The SSH agent could not start: its socket is in use or cannot be created.`,
  biometric_unavailable: msg`Biometric unlock is not available on this device.`,
  biometric_password_required: msg`Enter your master password this time.`,
  biometric_cancelled: msg`Biometric unlock was cancelled.`,
  biometric_invalidated: msg`The biometrics or Windows Hello set up on this device changed, so biometric unlock was turned off. Unlock with your master password and turn it on again in Settings.`,
  biometric_failed: msg`Biometric check failed. Try again or use your master password.`,
  hardware_key_unavailable: msg`This vault has no YubiKey enrollment.`,
  hardware_key_manager_missing: msg`Install the YubiKey Manager CLI and make ykman available to rs-pass.`,
  hardware_key_device: msg`The YubiKey did not answer. Connect one configured YubiKey and touch it when it flashes.`,
  hardware_key_stale: msg`The YubiKey enrollment needs replacement. Use your master password and Secret Key to unlock.`,
  hardware_key_already_enrolled: msg`Remove the current YubiKey enrollment before adding another.`,
  hardware_key_unlock: msg`Wrong master password or YubiKey.`,
  autofill_unavailable: msg`Autofill is not available on this device.`,
  shortcut_unavailable: msg`This shortcut is taken by another app or not allowed by the system. Choose another one.`,
  internal: msg`Something went wrong.`,
};

export function errorMessage(error: unknown): MessageDescriptor {
  return error instanceof BackendError ? MESSAGES[error.code] : msg`Something went wrong.`;
}

/** Error code for support (`DESK-SYNC-SYNC-HTTP`), shown next to the message. */
export function diagnosticOf(error: unknown): string | null {
  return error instanceof BackendError ? error.diagnostic : null;
}

export function toastError(error: unknown): void {
  if (error instanceof BackendError && error.code === "reauth_required") {
    useReauth.getState().request();
    return;
  }
  const diagnostic = diagnosticOf(error);
  toast.error(i18n._(errorMessage(error)), diagnostic ? { description: diagnostic } : undefined);
}
