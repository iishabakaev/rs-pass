# Sync

## Local V2 vaults

A new [local V2 file](../tech/sync.md#local-v2-header) has one owner and one device. Keep its Emergency Kit offline, separately from the file. Every open requires the master password, Secret Key and Root Pin from that kit. Check that creation succeeded before relying on the kit. The pin identifies the vault. An older copy of that vault has the same pin and can omit later changes. Keep independent backups. This mode has no account group, sync, automatic migration or fallback to V1.

The [local V2 recovery API](../tech/sync.md#local-v2-recovery) saves an encrypted copy with every available revision and attachment. If you lose the original, use the same password and kit to recover into another unused file. Keep the backup intact while checking the recovered items. Both files carry the same device identity. Continue editing only one copy. If a journal or an unfinished creation blocks the operation, keep those files with their database for inspection.

## Modes

A vault can use a shared folder, a server and Direct together. A device attached to multiple destinations copies verified log frames between them with their original authors and signatures. A destination that was offline catches up on a later sync.

| Mode | Transport | Use |
|---|---|---|
| P2P | LAN discovery + direct/relayed encrypted connection | nearby or own devices, no server |
| Server | [self-hosted sync server](server.md) | always-on rendezvous, devices rarely online together |
| iCloud | iCloud Drive app container, one log file per device | Apple devices, zero setup; same layout works in any synced folder (Syncthing, Dropbox) |

Server and shared-folder providers, including iCloud, store encrypted item contents and readable signed synchronization metadata ([privacy](privacy.md#your-vault)). Losing the sync copy does not erase the full vaults kept on devices.

## Several vaults

- Each vault of an account can use one folder, one server and Direct. Its other devices can use different subsets. In Settings → Sync, open the vault’s details and choose **Add sync method…**. Disconnecting one method keeps the others active. In the CLI, run `sync attach` again to add a method, or `sync detach --transport folder|server|p2p` to remove one.
- Setup applies one transport to several vaults at once (desktop: checkboxes in Settings → Sync, default every vault that syncs nowhere; CLI `sync attach … --all`). If the first vault fails (bad address, server refuses the token), nothing else is tried; after that, failures are listed per vault and the others stay set up.
  - Folder: one folder for all; each vault writes only inside its own `<vault id>` subfolder, so vaults never collide.
  - Server: every vault is stored and joined on its own (vault ID per vault); a registration token, if the server asks for one, is sent for each new vault.
  - Direct keeps an endpoint and device certificate for each vault. In Settings → Sync → “Add a device…”, choose one vault or “Pair all my Direct vaults…”. A group includes active Direct vaults this account created. On the other device, use Join → Direct on first run, or Settings → Sync → “Get vaults from another device…” → Direct in an unlocked account. One code comparison approves the whole offer. First run asks for the master password once. If some files could not be created, retry with a fresh group offer. Vaults already joined keep their device identities. An invited member uses a separate offer ([sharing.md](sharing.md#p2p-member-pairing)).
- Sync runs for every vault with a transport (unlock, timer, folder change, "Sync now", CLI `sync --all`), up to four vaults at a time: a server that does not answer (it can take up to two minutes to give up) delays no other vault. A vault that fails does not stop the others; results and errors are reported per vault.
- Locked: the vaults of an account unlock together (one master password + Secret Key), so there is no per-vault locked state. Nothing syncs while locked; a vault file that fails to open is left out (not listed, not synced) until it opens again.
- New device: first-run Join → Folder with a folder holding several vaults joins every vault there this account may open: one of its own with the master password and Secret Key, the rest (its own and those shared with it) with the account key. Other people's vaults in the folder are skipped; if some vault fails, a notice says how many (retry in Settings → Sync → "Get vaults from another device…") and the others stay joined (CLI `sync join --all <folder>`: named per vault). Server: first-run Join brings the vault whose ID is entered.
- Later, more vaults join the unlocked account: the account's own in Settings → Sync → "Get vaults from another device…" (a folder: every vault there not yet on this device; a server with one or several vault IDs, one per line; or Direct, pairing above), vaults shared with it in Settings → Vaults → "Join a vault shared with you" (shared folder, server or a separate Direct member offer); CLI `vault join` also supports explicitly invited members through `--p2p`, `sync join --all <folder>`. "Add a device…" in Settings → Sync on a device that has the vaults lists what to enter: folders, server addresses with every vault ID, pairing offers.
- A server cannot list an account's vaults: it knows no accounts, only vaults and their devices, and signs devices in per vault. Listing them would need a new account-wide sign-in and would show the operator which vaults belong together, so each vault joins by its ID (copy them from Settings → Sync → "Add a device…" on the other device).

## Data model

- Never sync one monolithic file (KDBX + Syncthing problem: whole-file conflicts, `sync-conflict` copies).
- Unit: encrypted per-item operation/record, content-addressed and signed by device key.
- Merge: per-field last-writer-wins by hybrid logical clock, device ID tiebreak; deletions as tombstones.
- Losing value goes to item history; nothing silently lost. Prompt user only for same-field concurrent edits on secret fields.
- Anti-rollback: per-device monotonic counters / signed heads; reject replays from server or iCloud.

## Checkpoints

Vault owners can run `rs-pass sync compact` to publish an authenticated snapshot after syncing. A new device can open the current item state from the checkpoint, then sync changes written after it. The snapshot carries the latest signed item records, including permanent deletion markers.

Existing devices keep their cursors and local item history. A device joining from a checkpoint gets item history from changes it receives after the snapshot. A retained proof lets new and returning devices authenticate the remaining log after history has been reclaimed.

Upgrade all devices and the sync server before publishing a checkpoint. Older builds refuse logs containing the new frame kind.

Ordinary sync publishes a device-signed receipt after applying a checkpoint's covered history. Run `rs-pass sync prune` on a device to reclaim the covered prefix of its own log. An offline or older enrolled device keeps the original history available until it acknowledges the checkpoint. A relay also counts enrolled devices that have yet to publish a log. A device that mirrors several destinations verifies the covered cursor and its delivery at each target before reclaiming history.

## Devices

Target design; what ships today: § M4, § M7, § M9; desktop and mobile: per vault list and "Revoke…" (`desktop.md` § Sync).

- Pairing: the new device scans or pastes the offer (device public key and one-time secret). Both screens show a short confirmation code. The existing device certifies the new device key with the user signing key. The offering device can also display a short pairing code. Enter it instead of scanning the QR. Local discovery finds the offering device when it advertises on the LAN. On iOS or networks without discovery, enter the public peer contact from the offer as well. The one-time entry code and the subsequent six-digit comparison serve separate steps.
- Device list: name, platform, last change (this device: its last successful sync; others: their newest change received here, "no changes from it yet" until they edit something), sync modes.
- Revoke: tombstone the device certificate, rotate the user keyset and vault keys, and wrap new keys for remaining devices and members. The revoked device keeps what it already has. Other devices refuse its later changes.

## Backup

Keep an independent backup before an import, cleanup or restore. Sync can apply a published mistake again, including a permanent deletion. Only changes that reached another device or a sync destination can come back through sync. Keep the replaced file until you have checked for unpublished changes.

- `rs-pass backup create <file>` makes a consistent encrypted copy (mode 0600) without asking for a password, even while the app runs. If an older file contains a readable server address, first run `rs-pass sync status` to protect it, then retry the backup. The copy opens with the original master password and Secret Key. Store the Emergency Kit separately.
- `rs-pass backup restore <file>` replaces the selected vault with a copy of the same vault. It keeps an existing file as `<vault>.before-restore` and refuses to overwrite an earlier archive. The CLI reports the local result before opening the restored vault and attempting sync.
- Before publishing edits, the restored device checks its own signed history against the backup on each pending method. A shorter or conflicting history is refused. Direct can wait for a paired device. Other devices’ logs can still fail after this check. An incomplete exchange after `backup restore` or a partial first sync during `sync join` or `vault join` exits with code 1. Keep the installed file, restore access and run `rs-pass sync` again. Previously accepted records are not duplicated.
- Native export (`export`) is the portable alternative: it opens on any install with an export password, without history and devices.

## M4: folder sync

- Pick a folder already synced by iCloud Drive, Syncthing or Dropbox; rs-pass writes only its own device log there.
- Second device joins with master password + Secret Key (no pairing yet); it appears in the device list once its log syncs.
- Edits on different devices merge per field; for concurrent edits of the same secret field the later one wins and the other value is kept in item history (and offered for review).
- Viewers keep merged fields locally across restarts. While read-only, devices continue pulling updates and withhold all local item revisions, including older merges and unsent edits made before demotion. Those edits remain available locally for review.
- Purged items stay purged everywhere. Trash and restore sync like any edit.
- A folder that goes back in time (restored backup, tampered log) is refused, not merged.
- Revoke a lost or retired device (`rs-pass sync revoke <device>`): its changes after the revocation are ignored by every other device, it can no longer sync, and the vault keys are rotated so it cannot read anything written afterwards. It keeps its own local copy. This protects against a device lost while locked. For a compromised device (unlocked, or the master password and Secret Key may be known), also change your Secret Key with `rs-pass account rekey` (`cli.md`); until then such a device can join again. CLI and desktop show this warning on revoke.
- Not in M4: QR pairing, P2P sync. Server: § M7; Secret Key change (rekey) and shared vaults: `sharing.md`.
- Usage (CLI, `cli.md`): device A `rs-pass sync attach ~/iCloud/rs-pass`; device B `rs-pass sync join ~/iCloud/rs-pass`; then `rs-pass sync` on either. Sync runs on demand.
- Desktop (`desktop.md` § Sync): Settings → Sync → choose folder; other device: "Join existing vault" on first run. Syncs on unlock, on folder change and every minute; errors as toast and in the status panel.
- Android uses the system folder picker to attach and join shared folders, and polls while the app runs. See [mobile sync](mobile.md#sync).
- iCloud Drive (macOS, iOS): **Use iCloud Drive** syncs through rs-pass's own folder there (`iCloud Drive/rs-pass`, container `iCloud.dev.rs-pass`), the same on every device of the Apple ID; nothing to pick. The iPhone and the signed Mac app use their iCloud entitlement; an unsigned Mac build (from source) finds the folder only once a signed device used it, and answers "iCloud Drive is not available" before. Files not downloaded yet are fetched before reading. Own Apple ID only (`sharing.md`).

## M7: sync server

- A self-hosted sync server ([server](server.md)) stays available when devices use different networks. A device can add it alongside an existing folder. Copying another device’s history to a server requires a relay version that supports the mirror endpoint.
- Native server sync requires [hybrid TLS and a compatible server](server.md#tls). A handshake failure leaves local access available. Use the final server address, since sync refuses redirects.
- The complete server address, including any deployment prefix, is protected in the local vault and its backups. Status and automatic join hints omit the path. On a trusted terminal, `rs-pass sync server-url` explicitly prints the full address. Treat it as a secret. Only publish [snapshot links](guide/sharing.md#send-an-item-once) on a server with a public prefix.
- Disconnecting the last method starts new device logs. Writers republish current items and permanent deletion markers, including those received from other devices. Local history stays on the device. Revoked devices stay refused. Follow [Moving to another server](guide/sync.md#moving-to-another-server) for shared vaults and for a change of address.
- Usage (CLI, `cli.md`): device A `rs-pass sync attach --server https://sync.example.org` prints the join command for other devices; device B `rs-pass sync join --server https://sync.example.org --vault-id <id>`, asking master password + Secret Key; then `rs-pass sync` on either. Plain `http://` only for a server on the same machine.
- A server may require a registration token before it stores a new vault; only the first `attach` needs it, joining devices do not.
- Server usage is an explicit, read-only request: `rs-pass sync usage` reports the attached server's stored bytes, quota bytes, device count and device limit for this vault. It authenticates as this device without pushing or pulling records or changing local sync state. An older server without the endpoint reports usage as unavailable; authentication, network and other server failures remain errors. Usage is available whenever this vault has a server. Local `sync status` and ordinary sync never request usage.
- Desktop (`desktop.md` § Sync): Settings → Sync → server address (+ token); shows the vault ID to join with; other device: "Join existing vault" → Server on first run. "Stop syncing…" detaches. No change feed from the server: syncs on unlock, every minute and on "Sync now".
- Merge, history, refusal of a server that goes back in time and revoke work as with folders (§ M4); a revoked device can no longer sign in to the server.
- The server operator cannot read items or slip in changes. They see device names, platforms, sizes and timing, can stop delivering new changes without devices noticing, and can delete the data (devices keep full copies). Details: `docs/tech/sync.md` § Server transport.

## M9: P2P

- Direct requires a [hybrid key exchange](../tech/post-quantum.md#direct-quic) between devices, including when a relay forwards the connection. This protects sync, QR and typed pairing, and invitations. Device signatures and typed-code authentication remain classical. An incompatible device appears unreachable or fails to pair. Direct never retries with classical key exchange.
- Devices sync directly, without a folder or server: on the same network (found automatically with `--mdns`), or across networks through a relay you host (`iroh-relay`) or, if you opt in, public relays. Each peer checks requests for sync data against its local list of certified devices. Revocations and member removals take effect there when the peer refreshes this list.
- Add Direct with `rs-pass sync attach --p2p`. It can exchange the same signed records as the attached folder and server.
- Both devices must be online at the same time. A device syncs when it runs `rs-pass sync` (pull from reachable peers) or keeps `rs-pass sync p2p listen` running (serves its copy and syncs every 30 s). A device can relay others' changes: every device holds and serves every log it has.
- New device: on an existing device, run `rs-pass sync p2p pair` or add `--all` to include all eligible Direct vaults. The offer lasts five minutes by default. Use `--typed` to display a short pairing code. If the offering device has local discovery off or the new device cannot use it, add `--show-contact` and give the new device the public contact as well.
- On the new device, run `rs-pass --vault <file> sync p2p join` and enter the offer or typed code at the hidden prompt. For a typed code with a public contact, pass `--peer <contact>` or enter `CODE@CONTACT` at the prompt. The latter also works for [invited member pairing](sharing.md#p2p-member-pairing). In the app, enter the offer or typed code and any required public contact, or [scan the QR code on mobile](mobile.md#sync). The joining device can dial the relay included in an offer or public contact. Keep the offer and typed code secret. After five typed attempts, generate a new offer or use the still-valid QR or offer text if available. Compare the separate six-digit confirmation code on both devices. Start a new offer if either person declines. If the offer expires or is replaced during confirmation, connect with a current offer. For a new device on your account, type the master password locally after both devices approve.
- Without LAN discovery or a relay, paired devices still find each other: each remembers the address the other last connected from (or reported when pairing).
- What peers and relays see: device endpoint ids (public keys), IP addresses, timing and size. Content stays encrypted and signed. Details: `docs/tech/sync.md` § P2P transport.
- Desktop (`desktop.md` § Sync): Settings → Sync → Direct → "Use direct sync" (relay and local discovery opt-in), "Add a device…" → “Pairing offer…” for one vault or “Pair all my Direct vaults…” for the account, with QR code and countdown; first-run Join → Direct on the new device. While unlocked the desktop serves its copy and syncs every minute.
- Mobile: as desktop. [Local discovery on iOS](mobile.md#sync) requires an entitled build and Local Network access.

### Upgrading Direct

1. Keep each device’s vault and make a [backup](#backup), including on devices with unsynced edits. If you use an HTTPS relay, verify that it supports TLS 1.3 with `X25519MLKEM768` before relying on it. If a public relay is incompatible, use a direct network path or a compatible relay.
2. Update and restart the app or CLI listener on each device. Keep Direct attached. Existing vaults, device identities and log history need no conversion or new pairing. During a mixed-version rollout, keep editing locally and leave any pending changes in place.
3. Bring the updated devices online together, sync from both sides and check the latest changes from each device. If a join already created a vault, keep it and retry sync. For interrupted [invitations](sharing.md#invite-by-qr-or-link), check membership before retrying. Start any remaining pairings with a fresh offer and compare the codes again.

