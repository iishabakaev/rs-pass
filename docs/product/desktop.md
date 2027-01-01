# Desktop app

Tauri v2 shell (`apps/desktop/src-tauri`) with the React UI (`ui/`). Same vault file as the CLI: default path in the app data dir, `RS_PASS_VAULT` overrides ([cli.md](cli.md)). Single instance: a second launch focuses the open window (not with a custom `RS_PASS_DATA_DIR`: each profile runs on its own). System dialogs (pairing, SSH approval) follow the app language.

## Layout

- Left rail: Items, Generator, Password health (findings and duplicate items, [health.md](health.md)), Import & export, Settings, Lock.
- Items view: sidebar (vaults, All, Favorites, one entry per item type that has items or is the current filter, after Logins also Passkeys: the logins holding a passkey, while there are any or it is the current filter; tags, Trash; one line each, a cut label shows in full on hover), list, detail. The current item filter stays highlighted when searching or opening an item; the vault scope has its own highlight. Window width: from 1024 px all three panes; 768–1023 px list and detail, the sidebar opens from a filter button above the list; below 768 px the phone layout ([mobile.md](mobile.md) § Layout).
- Search: fuzzy over index fields only (title, username, URLs, tags, passkey sites and user names, card brand and last 4 digits, OpenBao address; every word must match, as `rs-pass search`), across all vaults or the selected one. SSH fingerprints and age recipients are not searched.
- Create/edit per item type ([item-types.md](item-types.md)), with custom fields. Cancel and Save stay at the bottom of the pane while the form scrolls (phones: in the top bar, [mobile.md](mobile.md) § Layout).
- Login websites: one row per URL with its match rule (Base domain, Host, Starts with, Exact URL, Regular expression with a warning, Never), remove, "Add website"; the first is the primary one ("make primary" moves a row up). New rows get the default rule from Settings → Security → "Match new websites by" (this device, all vaults). The item view lists each website with its rule and an open button (web addresses only, opened from the stored item).
- List sort (this device): Title (default), Recently used, Modified, Created (newest first); a search ranks by match instead, within each vault; with several vaults the personal vault's matches come first, then each other vault's in account order. All items starts with "Recently used" (the 5 items last copied, revealed or filled on this device; toggle in the sort menu). Last use is kept on this device only, never synced ([sync.md](../tech/sync.md) § Local store).
- List rows: on hover or focus, copy username, password and one-time code (shortcuts in § Keyboard); the row's "…" menu has the same plus favorite and "Open website". A login without that field says so instead of copying. Copies as § Secrets.
- Multi-select: Ctrl/Cmd-click toggles a row, Shift-click selects a range, or the "Select" button next to sort (icon and text, never only an icon) shows checkboxes. Selected items (across vaults in All vaults), one row of icon buttons: favorite (unfavorite when all are favorites), add or remove a tag, move to another vault (with history, as § Vaults), move to trash; in Trash: restore, delete permanently (confirmed with the count). Each vault's share is one transaction (all or nothing); items of read-only vaults stay unchanged and are counted.
- Item header: Edit, favorite, History, Move to vault (with several vaults) and the "…" menu.
- The favorite star changes only the favorite flag. If the item changes while you edit it, Save reports a conflict and leaves your draft open. Review the latest version before reapplying your edits.
- Item "…" menu: logins with a web URL: "Open website" (the first web URL) and "Change password on website" (`https://<host>/.well-known/change-password`, which the site redirects to its own page). Both open the system browser; the URL is taken from the stored item, not from the window. "Duplicate": a new item "Copy of …" in the same vault with every field, without earlier versions, password history or passkeys (a passkey's credential id must stay unique; the dialog says so). "Move to trash" is the last entry (§ Keyboard).
- Secure notes show their Markdown rendered ([item-types.md](item-types.md) § note); links open in the system browser.
- "Get started" card above All items until dismissed or done: import (rail Import & export), browser extension (Settings → Browser extension), biometric unlock (Settings → Security, where available). Dismissal is kept on this device.
- History: list earlier versions, restore one.
- Trash: move to trash (single or bulk: no confirmation, a toast offers Undo for 8 s), restore, delete permanently (confirmed; single, the selection, or "Empty trash…" above the Trash list for every trashed item of the shown vaults that the user may edit); auto-purge after 30 days per [item-types.md](item-types.md) (desktop and mobile: on unlock for vaults that sync nowhere, after each sync round that reached the other side for the others; open views refresh).

## First run and unlock

- Create vault: master password, at least 12 characters, with strength meter.
- Emergency Kit shows the Secret Key (`RP1-…`) and its creation date in the app language; continue only after confirming it is saved. The vault exists by then, so "Join existing vault" is no longer offered.
- Then, where Touch ID / Windows Hello is set up: "Unlock with Touch ID?" with "Turn on" (no master password again; once, within 10 minutes of creating the vault) or "Not now" (§ Biometric unlock).
- Unlock: master password; opens every vault of the account (§ Vaults). The Secret Key is remembered on the device (OS keychain on macOS/Windows, owner-only file otherwise). A new device asks for the Secret Key once.
- A USB YubiKey with your master password can unlock through an optional local enrollment in Settings → Security. [YubiKey setup and recovery](hardware-key.md)
- Forgot the master password (unlock screen, also on phones): nobody can recover it. "Start over" (confirmed) moves the account's files (the main vault, the other vaults, locked suggestion indexes) into `reset-<time>/` in the app's data folder, still encrypted, and opens first run: create a new vault or join one. Remembering the password later: quit the app and move the files back. Settings, browser pairing and stored Secret Keys stay; copies on other devices, sync folders and servers are not touched. Phones also clear the keyboard and autofill suggestions of the old account.
- Join existing vault (instead of create): pick the sync folder set up on another device (one holding several vaults: every vault there this account may open, [sync.md](sync.md) § Several vaults), or enter the complete sync server address and the vault ID from Settings → Sync → "Add a device…" on that device (see [how to get a hidden path](guide/sync.md#set-up)); enter master password and Secret Key; the vault is copied and unlocked. Or "Direct": paste the pairing offer or enter the typed code and any required public peer contact (§ Sync), compare the 6-digit code shown on both, confirm on both, then enter the master password (the Secret Key comes from the other device).

## Biometric unlock

Touch ID (macOS) or Windows Hello unlocks the vault instead of the master password; Linux: not available. Opt-in per vault and device; key handling: [crypto.md](../tech/crypto.md#biometric-unlock).

- Turn on: in the first-run step after the Emergency Kit, or Settings → Security while unlocked (asks for the master password). Off by default. Unavailable (switch disabled, reason shown) without enrolled biometrics / Windows Hello, or in a macOS build that is not signed with the app's keychain entitlement.
- Unlock screen when allowed: the Touch ID / Windows Hello prompt opens at once (as soon as the window is in front), with "Unlock with …" to ask again and "Use master password" for the password form. Allowed also for the first unlock after an app start (as 1Password and Bitwarden). The master password is required instead when the vault was not unlocked at all (password or biometrics) for 14 days, after 5 failed biometric checks in a row (counted across app starts), after enrolled biometrics change (below) and after a rekey (Settings → Account). Cancelling the prompt or an OS error does not count as a failed biometric check. Operational OS failures retain their numeric status in the visible diagnostic code and app log ([error-codes.md](error-codes.md) § App biometrics).
- "Ask for master password periodically" (Settings → Security, below the switch; off by default): every 7, 30 or 90 days since the password was last typed, to help remember it. Device-wide; phone autofill unlock screens apply it too.
- Enrolled fingerprints or Windows Hello changed, or the item is gone: biometric unlock turns itself off, the unlock screen says so; unlock with the password and turn it on again.
- Turn off: removes the key from the keychain / Windows Hello. Nothing about it syncs to other devices.

## Secrets

- Masked by default. Reveal is temporary: hidden after 30 s, on window blur, tab hide, lock.
- Limits against a misbehaving page script: more than 20 reveals/copies in a minute ask for the master password again; secrets of 8 different items within a minute lock the vault. Secrets of more than 30 different items since unlock (reveals, copies, browser-extension fills and AI agent uses together) ask for the master password. Each item an AI agent's request reads counts as a reveal ([ai-agents.md](ai-agents.md)). Every export asks for the master password.
- Copying a username (list rows) does not count toward these limits; passwords and one-time codes do.
- Copy runs in the core, not the webview: the clipboard value is concealed from clipboard history and cleared after the configured delay if still unchanged, and on lock.
- Time-based one-time codes: live code with countdown; copy code. HOTP item details instead offer “Generate and copy next code”: each click saves the next counter before copying, with no code sent to the webview. Custom HOTP fields on any item have the same explicit action, selected by their stable UUID or, for legacy fields, a unique exact label. Ambiguous fields have no consume control. Generation requires an active item, a writable vault, local authority and a counter that can still advance. After transfer, the old device stops immediately and the destination must sync before generating. Only the authorized device can start another transfer. Opening details, list copy shortcuts and Quick Access never consume HOTP. A clipboard failure can skip a counter; retry is explicit and advances again. Item details show the authorized device and let it [transfer HOTP authority](item-types.md#hotp).

## Auto-lock

- Locks after OS-wide idle time (setting: 1, 5, 15 (default), 30, 60 min or never) and on system sleep. Where the OS gives no idle time (some Wayland desktops): time since the last unlock, key, pointer or touch input in an app window; work the app does by itself (icon fetches, one-time codes, sync) never postpones the lock.
- Manual: Lock button or Ctrl/Cmd+Shift+L.
- Lock drops all cached vault data in the UI.
- Locks within 5 s of the OS screen lock (macOS, Windows; Linux with systemd-logind where the desktop sets the session's `LockedHint`: GNOME, KDE and most lock screens).

## Generator

- Random: length 8–128, character classes, avoid ambiguous characters.
- Passphrase (EFF word list): 3–12 words, separator, capitalize.
- Strength estimate (zxcvbn). Copy, or use the value in an item form.
- "Recently used": the last 50 generated values that were copied or put into an item, newest first, masked with time, length and strength; reveal and copy one at a time under the same limits and hiding rules as item secrets (§ Secrets); this device only (personal vault, not synced); "Clear history" empties it.
  Updating or clearing the list hides the revealed value. A pending reveal is discarded when the list changes, the window loses focus, the tab becomes hidden or another reveal starts.
  Adding or clearing entries hides the rows until the list refreshes. Reveal and Copy follow the selected entry when its position changes. If it is gone, the list refreshes without revealing or copying a replacement.
- Use and Copy are available only for the current successful result. The last settings that produced a value become this device's defaults for "Generate strong password" in the [browser extension](browser-extension.md). Use, Copy and leaving the generator save pending changes. Use waits for the save to finish before closing the dialog.

## Settings

Sections: Security, Appearance, Account, Vaults, Sync, Browser extension, SSH agent, AI agents, Dev secret files (phones: [mobile.md](mobile.md) § Layout). From 1024 px the section list sits on the left and the open section on the right (Security first); narrower windows show the list as its own screen and each section as a sub-screen with Back. Links into Settings open their section: the "Get started" card (Browser extension, Security), the "Show" action of the Sync now toast (Sync) and the "Settings → Sync" link in the Vaults description (Sync).

| Setting | Options | Default |
|---|---|---|
| Lock after inactivity | 1, 5, 15, 30, 60 min, never | 15 min |
| Clear clipboard after | 10, 30, 60, 90 s, never | 30 s |
| Suggest only when unlocked ([browser extension](browser-extension.md) § Privacy and security) | on, off (this device); per-vault exclusions when off | off |
| Theme | system, light, dark | system |
| Item list (row density, this device) | comfortable, compact | comfortable |
| Language | English, Russian | — |
| Website icons (login icons fetched from each site itself, [favicons.md](../tech/favicons.md)) | on, off (this device) | off |
| SSH agent | on, off (this device) | off |
| AI agents ([ai-agents.md](ai-agents.md)) | on, off; vaults agents may use; "Allow this command" 5, 15, 30, 60 min (this device) | off, no vault, 15 min |
| Quick Access shortcut | on, off; recorded key combination (this device) | `Ctrl/Cmd+Shift+\` |
| Unlock with Touch ID / Windows Hello | on, off (this device and vault) | off |

Auto-lock and clipboard settings are per vault, shared with the CLI ([cli.md](cli.md)).

## Vaults

An account can hold several vaults, e.g. personal and work ([sharing.md](sharing.md); files: `docs/tech/sharing.md` § Accounts and vault files). One master password + Secret Key opens all of them; biometric unlock too.

Two Settings sections, one job each, every action in one place: Vaults is which vaults the account has and who else may use them (create, rename, delete from this device, back up, share, join a vault someone shared with you, leave); Sync is where each vault syncs and which of your devices have it (§ Sync: folder, server or direct per vault, add a device, get your vaults from another device, devices and revoke, Sync now). Texts say "your other devices" for sync and "people you share with" for sharing.

- Settings → Vaults: list with item counts, create, rename, delete. Names are local to the device (not synced), 1–64 characters, unique ignoring case. The first vault is the personal one. A shared vault (other members, current or removed) shows a "Shared" badge and this account's role ("you are an editor").
- "Create a family vault…" starts the [family preset](sharing.md#family-preset): an editable local name, a separate empty vault, then Sharing to invite people individually. Available on phones too.
- Delete from this device (trash icon; every vault but the personal one, which holds the account: there is always one vault, so the app never falls back to first run): a warning, then the master password. The vault, its items and everything this device keeps for it go (file, copies kept by restore or rekey, locked suggestions, stored Secret Key); it stops syncing here. Its sync folder or server, other devices and members keep it, so Settings → Sync → "Get vaults from another device…" (own vault) or "Join a vault shared with you" brings it back; changes not synced yet are lost. Membership stays: leave a shared vault first to stop being a member. Phones too.
- With several vaults the items sidebar shows "All vaults" and one entry per vault, a shared vault with the people icon (screen readers: "shared"); the filter applies to every other sidebar entry and to search. In "All vaults" each item shows its vault. Vault pickers (new item, move, import, export) name a shared vault "… (shared)".
- New item: vault picker, preselected with the vault being viewed (personal otherwise).
- One-time password fields have "Scan QR code from image": a PNG screenshot of a site's 2FA setup QR code fills the `otpauth://` URI ([camera input on mobile](mobile.md#otp-setup)).
- Logins: "Hide while locked" in the edit form keeps the login out of phone autofill and browser-extension suggestions before unlock (synced; [mobile.md](mobile.md) § Autofill).
- Move to another vault (item toolbar): the item moves with all earlier versions and leaves the source vault (same id unless the target once purged it). Moving into a shared vault warns that earlier versions, including old passwords, become visible to all members.
- If a move stops after saving the destination, both vaults may show the same item. Leave both copies unchanged and retry the move from the original vault to the same destination. After recreating a vault, choose the new vault to edit its copy. The archive stays read-only.
- Import goes into a chosen vault, export covers one chosen vault (personal by default); password health and browser autofill and passkeys cover all vaults (a new passkey without a chosen login goes to the personal vault); the SSH agent offers keys from all vaults.
- A vault file that does not open with the account's key is skipped (logged), not a lockout.
- Another own device gets the personal vault through first-run Join; further own vaults under Settings → Sync → "Get vaults from another device…" (§ Sync), vaults shared with the account under Settings → Vaults → "Join a vault shared with you" (§ Sharing); a folder holding several vaults brings all of them at once, on first run too.
- The personal vault's default name is shown translated until renamed.

## Account

Settings → Account ([sharing.md](sharing.md)):

- Member key (`rsmk1-…`, shortened, with a copy button) and its safety number, shown large: what an owner needs to invite this account, and what both compare out of band.
- "Show Emergency Kit…": master password, then the kit with the Secret Key this device stores, to print again (no creation date: it is not stored). A device that does not store the Secret Key (typed at each unlock) says so.
- "Change Secret Key…" (rekey): sync the other trusted devices first and change the key on just one device. Enter the master password to check the vaults and obtain a proposed Emergency Kit. Save it offline. Cancelling before confirmation leaves the keys unchanged. Confirm with the saved key and master password. Other devices join again after delivery. A concurrent change can freeze shared vaults. If a previous change arrived from another device, join again instead.
- Check every vault in the result. Files marked skipped, saved locally, unconfirmed or published with a pending local switch open with the old kit. Switched files require the new kit even if rotation, sync, local key storage or reopening failed. Biometric unlock is disabled after a switch. A mixed account shows only files that open with Personal's current key. Keep both kits and use **Resume key change** on the same device with the original and new keys after fixing errors. Retry sync for delivery warnings. Keep the old kit for old backups.
- On another device, the next sync reports the rekey: a banner "Your Secret Key was changed on another device" with "Join again…" (master password + new Secret Key). Own vaults that sync are copied again from their folder or server; all versions and trash from never-synced vaults are copied as a batch into a new vault of the same name; shared vaults open again once their owner's device has synced, so the result lists them with folder or server and vault ID for "Join a vault shared with you". The old files stay next to them as `*.pre-rekey`. Failed joins and local recovery steps show diagnostic codes ([diagnostics.md](diagnostics.md)); a failed local rescue keeps its complete source file in place for retry. Direct-only vaults keep their identity and require separate pairing.

## Sharing

Settings → Vaults → the people icon of a vault ("Sharing for …"):

- Members with roles (owner: members and items; editor: items; viewer: reads). Owners change roles and remove members. Inviting, changing a role and removing take the master password again (like export), so a script in the app window can't hand the vault to someone.
- Invite (owners): paste the person's member key, compare the shown safety number with the one in their Settings → Account by a different channel (in person, phone), confirm "The safety numbers match", pick a role, enter the master password. The member key wraps inside the dialog. Published on the next sync; the vault must sync through a folder or server the member can reach.
- Remove: warns that the member keeps what already synced to their devices (change those passwords); keys rotate, so they get nothing new.
- Leave a vault shared with you: the local copy stays, read-only, until deleted from this device (§ Vaults). The creator cannot leave and is not offered to.
- Recreate (an owner frozen out by two Secret Key changes at once, with no other owner to re-admit it): explanation and "Recreate vault…" with the master password. A new vault of the same name gets every item (history, trash); the other members are invited again with their roles (their safety numbers are listed; they join it like any shared vault). It syncs through the old vault's server, else needs a folder or server in Settings → Sync. The old vault is renamed "… (archived)", marked read-only and stops syncing (`docs/tech/sharing.md` § Rekey).
- "Join a vault shared with you" (below the vault list): a vault someone shared with this account's member key. "Shared folder" (desktop picker: every vault there this account may open joins at once; already present: "Every vault there is already on this device"; others' vaults counted, not joined) or server address + one or several vault IDs (one per line) from the owner. Direct accepts a separate member offer from Settings → Sync → the shared vault’s Details → “Pair an invited member…” on an existing member’s device. The recipient account must be unlocked; compare the code on both devices, with no owner credentials requested ([sharing.md](sharing.md#p2p-member-pairing)). No iCloud (one Apple ID only, [sharing.md](sharing.md) § Transports). Phones can join from a server or a member offer. Result: joined vaults by name, failures per vault with the reason. The account's own vaults from its other devices: § Sync.
- Service accounts and access log (owners, vault on a sync server): create (token shown once), add an existing one, remove, and who read which items when and from where, with CSV export ([machine-secrets.md](machine-secrets.md)). Create, add and remove take the master password.
- Backup (desktop): each vault row has "Back up …": an encrypted copy of the vault file (still needs the master password and Secret Key) to a file picked in the app. "Restore from backup…": warning, master password, then the file; it replaces the vault it came from, the current file is kept as `….before-restore` (path shown), the app relocks and unlocks around the swap. Check the [restore result](guide/backup.md) before discarding the replaced file. Sync can be incomplete or bring back later deletions. Unpublished changes may exist only in the replaced file.
- Viewer vaults are read-only: the item view says so; edit, favorite, trash, move and history restore are disabled; they are not offered as targets for new, imported or moved items.

## Sync

- "Sync now" in the header (rail above Lock; top bar in narrow windows), Ctrl/Cmd+Shift+S: syncs every vault that has a folder, server or direct sync, up to four at a time off the UI thread; spinner while it runs; a toast with what was received and sent (and how many vaults synced, when several), or the vaults that failed, each named with its error (e.g. Secret Key changed on another device, newer app version), plus "Show" when edits on two devices collided (Settings → Sync lists them). Greyed out with an explanation while no vault syncs.

Each vault syncs on its own ([sync.md](sync.md) § Several vaults). With several vaults Settings → Sync lists each vault’s configured folder, server and Direct methods and last sync or error; "Details" opens a synced vault's panel below, "Set up" picks only that vault for setup. The setup part below the list has a checkbox per vault that syncs nowhere (all checked at first, "Select all"), then tabs Folder | Server | Direct as on first-run Join (iOS: iCloud instead of Folder), one pane each with its one button; it applies the chosen folder, server or direct sync to every checked vault in one go; the vaults just set up open their panels. In the vault panel, “Add sync method…” offers the remaining methods. Each connected method can be disconnected separately. Phone width: the list stacks, nothing scrolls sideways. Direct sync (P2P, [sync.md](sync.md) § M9): "Use direct sync" with a relay (none by default; public n0 relays or an own `https://` relay, with what a relay sees) and local discovery (mDNS, off by default; see [iOS availability](mobile.md#sync)). The panel then shows this device's id and known addresses of other devices. Pairing under "Add a device…" creates a 5-minute single-use offer for the chosen vault or all eligible Direct vaults shown as a QR code, copyable text, and typed code, with a countdown; when the new device connects, both show a 6-digit code; this device confirms it in a system dialog (no script in the app window can approve releasing the Secret Key), the new device in the app. The QR code uses uppercase text and low error correction so it stays small. While the vault is unlocked the desktop keeps its endpoint running, so other devices can pull from it; peers are dialled outside the vault lock. Or choose a folder synced by iCloud Drive, Syncthing or Dropbox ([sync.md](sync.md) § M4), or connect to a sync server by address, with a registration token if the server requires one for a new vault (§ M7). Shows the folder or server label (a private path appears as `/…`) with the vault ID (copyable for other devices to join; for a folder it is also the name of the vault's subfolder there), last sync time (updated after every background round), device list (below) and "Sync now". Sync runs for every attached vault in the background on unlock and every 60 s while unlocked, for a folder also when it changes; changed data, and logins or passkeys saved by the browser extension, refresh the open views. Failures show a toast and stay in the panel; nothing is merged from a bad folder or server. "Stop syncing…" detaches after a warning (other devices stop receiving this device's changes; nothing is deleted there; for a [server move](guide/sync.md#moving-to-another-server), start with the creator’s device); the folder/server choice then reappears, which is how to switch. Owners of a server-synced vault also get "Delete from server…": a warning, then the master password; the server deletes the vault and its history (other devices and members can no longer sync it there), the device disconnects that server. Local copies and any other sync methods stay available. Concurrent edits of one field list the item; the losing value is in its history.

Server-attached vaults also show their server's stored bytes against the storage quota and registered device count against the device limit in Settings → Sync, on desktop and phones. Registered devices include revoked registrations, as the server's device limit does. Usage loads independently of sync; loading, an error with Retry, or an older server that does not report usage leaves "Sync now" and the other sync actions available. The usage panel appears whenever the vault has a server. Usage refreshes after sync and device changes; the server remains authoritative about its limits.

Devices (in each synced vault's panel; [sync.md](sync.md) § Devices): this device, the vault's other devices with their last change, and revoked ones ("Revoked"). "Revoke…" on another device, after a warning and the master password: every device refuses its later changes and the vault gets new keys, so it receives nothing new; it keeps what already synced. Lost unlocked, or the master password and Secret Key may be known: also change the Secret Key (§ Account). The attached folder or server must answer first (else nothing changes and the error shows); the revocation is published right after, or by the next sync if that fails. Not offered, and refused by the app, in shared vaults: their list also holds other members' devices and their keys rotate through membership changes (remove the member instead, § Sharing).

"Your other devices" (below the vaults), one entry per direction:

- "Add a device…": what another own device enters to get every vault, grouped by where each syncs. Each folder: its path; choose it on the new device (first-run Join → Folder or iCloud) and every own vault in it joins at once. Each server: the address (copy), every vault's name and ID, "Copy vault IDs" (one per line); the new device enters the address and one ID on first run, the others at once under "Get vaults from another device…" → Server. For Direct vaults the account created, “Pair all my Direct vaults…” creates one offer. Each also has its own “Pairing offer…” for individual pairing. Both devices need [compatible Direct versions](sync.md#upgrading-direct). Vaults that sync nowhere are named: set up their sync first.
- "Get vaults from another device…": vaults of this account that another own device has and this one lacks (also how to retry the vaults a first-run folder join missed). Folder (iCloud on iOS): every vault in it this account may open, so also vaults shared with it (already present: "Every vault there is already on this device"; others' vaults counted, not joined); Server: address + one or several vault IDs (one per line); Direct: enter an offer or typed code from the source device, compare the confirmation code (no password: the account is unlocked; only this account's vaults, another account's offer is refused). Result: joined vaults by name, failures per vault with the reason.

## Dev secret files

Settings → Dev secret files encrypts, decrypts, rotates a file key, replaces its complete recipient list, edits through an explicitly approved external editor, imports Ansible Vault or runs an approved command with a file's top-level scalars in its environment, its full plaintext in a private temporary file on macOS/Windows/Linux, or a one-read FIFO on macOS/Linux. Native dialogs pick files and the command's working directory. Encryption can also include explicitly pasted user or service-account public keys. Recipient replacement requires native confirmation of the selected vault and complete user-key list, then creates a new file identity and key without retaining the source roster. Decryption and all command execution modes optionally resolve references from that vault's local snapshot; a separate permission allows explicit references to other open local vaults of the same account. Command approval repeats the exact executable, arguments, working directory and reference scope; waiting releases the account lock, and lock or timeout stops the direct child. File and FIFO execution substitute each exact `{}` in argument templates and report success only after checked staging-directory removal. FIFO is default-off, requires one sequential read without reopening, and unlinks its name before plaintext delivery; incomplete delivery fails. Format choices, password-file import, exact reference lookup, output protection and the remaining CLI workflows: [dev-secrets.md](dev-secrets.md#desktop-files).

## SSH agent

Settings → SSH agent: turn on to serve Ed25519/ECDSA `ssh_key` items to `ssh` and `git`; shows the socket, a copyable `SSH_AUTH_SOCK` line and the served keys. Each signature asks in a native dialog; while locked, signing brings up the unlock screen. Details: [ssh.md](ssh.md) § Desktop app.

## AI agents

Settings → AI agents: turn on, pick the vaults agents may use, how long "Allow this command" lasts, the MCP config line to copy, and "Recent use" (each approved or denied use). Secret use needs a native dialog or a matching unexpired command approval; details: [ai-agents.md](ai-agents.md).

## Quick Access

Quick Access waits for the current search results before enabling a copy shortcut. During text composition, Enter confirms the input method's candidate. Arrow-key navigation keeps the selected result in view.

- Global shortcut (default `Ctrl+Shift+\`, `Cmd+Shift+\` on macOS; not Cmd+Shift+Space, which macOS 27 gives to Siri; this device; Settings, below) or the tray menu opens a small window above all others, centred: search box, items recently used first, fuzzy search as the item list.
- macOS: a click on the menu bar icon opens the same window as a panel right under the icon (kept on that screen), as Apple Passwords' menu bar item; a click on the icon again closes it. The panel opens on the current Space, including over a full-screen app. The shortcut centres it on the display containing the pointer. It takes keyboard input while the previous app stays active. Closing the panel returns input there.
- ↑ / ↓ pick; Enter copies the password (a one-time password item: its code) and closes the window, so focus returns to the previous app for pasting; Ctrl/Cmd+C, +Shift, +Alt copy username, password, code as in the list; Esc or the shortcut again closes it. Copies count as § Secrets.
- Details: a click on an item, or → with the cursor at the end of the search, shows the item in place of the list: title, the fields the list may know (index tier, [item-types.md](item-types.md) § Field tiers: username, websites, card brand and last four digits, SSH public key, fingerprint and hosts, age recipient, OpenBao address and namespace), and each secret that holds a value as dots, all with a copy button (a one-time password copies its current code); the window stays open after a copy. ← or Esc goes back to the list (focus on the search, query kept); "Open rs-pass" for the rest (notes, identity fields, custom fields).
- Locked: the unlock screen (biometrics first, as the main window). No vault yet: "Open rs-pass".
- The window shows no secrets and cannot change items (its own capability).
- Unlocked, the window also closes when another app or window takes the focus (not while it asks to unlock: the Touch ID prompt takes it).
- Tray icon (menu): Quick Access, Open rs-pass (closes Quick Access), Lock (closes Quick Access first), Quit; macOS: on a right click (a left click opens the panel, above); on Windows a left click opens the main window. Linux: needs `libayatana-appindicator3` (else no tray, shortcut only). Closing the main window still quits the app.
- Settings: switch on/off (on restores the default), the shortcut as the OS writes it (`⌘⇧\` on macOS, `Ctrl+Shift+\` elsewhere), "Record" (press the new combination with at least one modifier; it is saved on release; Esc cancels; the app's own shortcuts do not fire meanwhile), "Reset to default". ⌘ on macOS and Ctrl elsewhere are stored as one primary modifier, so the shortcut carries over between systems.
- A shortcut taken by another app is refused (error in Settings; at start Quick Access stays tray-only). Linux Wayland sessions do not allow global shortcuts: tray only.

## Keyboard

Ctrl/Cmd = ⌘ on macOS, Ctrl elsewhere. Tooltips and hints show the keys as the OS does (`⌘⇧L` on macOS, `Ctrl+Shift+L` elsewhere).

| Key | Action |
|---|---|
| `/` or Ctrl/Cmd+F | Focus search |
| Esc in search | Clear the search (the × button does the same) |
| Ctrl/Cmd+N | New item menu (from Trash or another screen: All items first) |
| Ctrl/Cmd+1 … 5 | Rail screens in order: Items, Generator, Password health, Import & export, Settings |
| Ctrl/Cmd+, | Settings |
| ↑ / ↓ / Home / End | Move in the item list |
| Enter | Open item |
| Ctrl/Cmd+C on a row | Copy username |
| Ctrl/Cmd+Shift+C on a row | Copy password |
| Ctrl/Cmd+Alt+C on a row | Copy one-time code |
| Ctrl/Cmd-click / Shift-click | Select a row / a range |
| Esc in the list | End selection |
| Ctrl/Cmd+Backspace | Move the open item to trash (not while typing in a field) |
| Esc | Cancel edit form |
| Ctrl/Cmd+Enter | Save the item form |
| Ctrl/Cmd+Shift+L | Lock |
| Ctrl/Cmd+Shift+S | Sync now |
| `Ctrl/Cmd+Shift+\` (any app, changeable) | Quick Access |

## Accessibility

Target WCAG 2.2 AA, light and dark themes.

- Every action works by keyboard alone: Tab order follows the layout, focus is always visible, dialogs keep focus inside until closed and return it to the control that opened them; Esc closes dialogs and menus.
- Landmarks: main navigation, one main region, one level-1 heading per screen; field groups are labelled lists of name and value.
- Every control has a screen-reader name in the current language, including icon-only buttons.
- Errors are announced immediately; toasts, generator output and strength politely. The one-time code and its countdown are not announced as they change.
- Text and controls meet AA contrast in both themes.
- With the system "reduce motion" setting, animations and transitions are off.
- Checked by `ui/e2e` (axe on every screen, keyboard-only walkthrough; `docs/tech/tooling.md` § End-to-end tests).

## Password health

Counts and lists of weak, reused, old and missing-2FA logins, each linking to the item; rules in [health.md](health.md). Breach check: off until enabled per device on the same page, then runs on "Check for breaches"; failures show an error, never an empty result.

## Passkeys

Logins show their passkeys: site, account (display name and user name when they differ), created, and "needs the username first" for one that is not discoverable; private keys never leave the core. Passkeys are created and used from websites through the browser extension ([browser-extension.md](browser-extension.md)); the desktop must be unlocked. Editing a login keeps its passkeys; the form cannot change them.

- Delete: the trash button of a passkey (live items in vaults you may edit; phones too), confirmed: you can no longer sign in to the site with it; to use a passkey there again, create a new one on the site through the browser extension, and remove the old one in the site's account settings (the site is not told). The deletion is an edit of the login ([item-types.md](item-types.md) § passkey): History keeps the version before, restoring it brings the passkey back. Phones then refresh the locked suggestions, so autofill stops offering it.

## Import and export

Rail entry "Import & export". Formats and mapping: [import-export.md](import-export.md).

- Target: with several vaults, import into and export from a chosen vault (§ Vaults).
- Import: OS file dialog (opened by the core; the UI never sees file paths), read when picked and kept in memory until the import runs or the vault locks (a new pick also drops the chosen key file; a file dropped on the window while locked is ignored); format detected and changeable; file password for rs-pass encrypted (required) and KeePass (optional, plus optional key file). Shows added and in-trash counts and per-item warnings; with "Skip duplicates" also the skipped duplicates and their passkeys added to the logins they match ([import-export.md](import-export.md) § Preview and duplicates). All items or none.
- Export: encrypted native (export password, repeat, strength meter), CSV or CXF (plaintext: warning, acknowledgement checkbox, confirmation dialog; CXF lists per-item warnings for what it cannot hold). OS save dialog; existing files are never replaced.

## Errors and logs

- Operational failures returned by app commands show an error code in small print under the message or in the toast, e.g. `DESK-SYNC-SYNC-HTTP` (phones: `MOB-…`); catalogue: [error-codes.md](error-codes.md). Includes item actions, sharing, settings, biometric unlock and SSH agent setup; cancelling a biometric prompt has no failure code. Background sync, refused device logs and per-vault batch failures preserve their codes too ([diagnostics.md](diagnostics.md)).
- Logs: `logs/rs-pass-app.<date>.log` in the data folder (and `rs-pass-host.<date>.log` of the browser bridge), last 3 days; failures with their codes, never secrets, names, contents or paths ([diagnostics.md](diagnostics.md)). `RS_PASS_LOG=debug` in the app's environment for more.
- Settings → About shows the app version and "Save diagnostic report…": review the text, then save text or a ZIP through the system dialog. The ZIP contains exactly that preview in `report.txt`, including its collected logs and paired extension snapshots. Contents and privacy: [diagnostics.md](diagnostics.md#desktop-diagnostic-archive).
