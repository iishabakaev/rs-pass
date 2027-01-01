# A lost or stolen device

1. On a trusted device, list every vault and its sync methods. For **each personal vault**, open Settings → Sync → Devices or run `rs-pass --vault <vault> sync devices`. Revoke the lost device wherever listed (`rs-pass --vault <vault> sync revoke <device>`). A lost device can keep its local copy.
2. Sync each affected vault. Check the device shows as revoked on another trusted device after it syncs. If a folder, server or Direct peer was unavailable, restore contact, retry and verify delivery there too. A local change alone does not confirm delivery.
3. For **each shared vault**, contact its owner separately. Ask the owner to remove the affected membership, sync the rotation and confirm it reached the other members. Verify the new member key and safety number together before accepting a new invitation.
4. If the device could have been unlocked or someone may know both credentials, change important passwords. Sync the trusted devices, then on **one device only** use Settings → Account → **Change Secret Key…**. Save the new Emergency Kit offline before confirming. Concurrent changes can freeze shared vaults.
5. Check every file in the result. A skipped or pending file still needs the old kit. Restore connectivity and **resume the same change** with both kits. Resolve rotation and sync warnings, then verify access to the original items with the new kit and check delivery on each sync method. Rejoin other trusted devices with the new key. Keep both kits protected separately from the vaults for as long as old files or backups need the previous key.

See [Account](../desktop.md#account) and [sharing](../sharing.md).
