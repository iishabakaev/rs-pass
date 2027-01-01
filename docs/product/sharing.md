# Sharing

Unit: vault. Item is shared by moving it to a shared vault; no per-item ACL. Family vault = shared vault preset. Personal vault is never shared.

## Vaults of an account

One master password + Secret Key opens every vault of the account: the personal vault plus any created with `rs-pass vault create` (`cli.md`). Each vault has a local name, seen only on this device. The CLI selects vaults by name, so `vault create` / `vault rename` refuse a name another vault in the data dir has (case-insensitive). Each vault syncs on its own (attach per vault).

Move an item to another vault (`rs-pass vault move <item> --to <vault>`): it arrives with its history and is purged from the source (as a purge, on every device of that vault). It keeps its id unless the target vault once purged that id (e.g. moving it back), then it gets a new one.

Deleting an account vault removes its local file, SQLite journals and recognized backup copies of that vault. Other files with the same name prefix stay in place, including unreadable copies and [separate V2 vaults](sync.md#local-v2-vaults). Check for any remaining copies if you need to remove the data from this device.

Starting over moves the personal vault and its recognized companion files aside. It also moves the entire `vaults/` directory. Keep [local V2 files](cli.md#local-v2) outside that directory.

## Family preset

Desktop and mobile Settings → Vaults offer "Create a family vault…". The preset proposes the local name "Family" in the app language; the user may change it before creating. The usual 1–64-character, case-insensitive unique-name rule applies. A name collision asks for another name; it never reuses an existing vault.

Creating makes an empty additional vault with its own identity and keys, with this account as owner, then opens its Sharing dialog. The personal vault and its items stay private. Invite each person through the existing member-key, safety-number comparison and master-password flow; editor is the initial role, with viewer and owner available. No member gains access merely by creating the vault.

The setup explains that a shared folder or server must be configured in Settings → Sync and reachable by each member. It does not choose or attach a transport. Cancelling before creation makes no vault; closing Sharing afterwards keeps the new vault so setup can resume from its Sharing button. This is a creation shortcut for an ordinary shared vault, with no separate family account, automatic membership or special permissions.

## Members

- Member = user (user keyset, `docs/tech/crypto.md`), not device. Member's new devices get access through own user key, no owner action.
- Roles: owner (members, roles, delete vault), editor (write items), viewer (read). Enforced by clients: records signed by non-writers rejected (`docs/tech/sync.md`). Server enforces too when used.
- Service account: non-human member (`machine-secrets.md`).

## Invite

- To verify a member key directly, the member sends the `rsmk1-…` member key (CLI `rs-pass account key`, desktop Settings → Account); both compare its safety number (six groups of five digits) by phone or in person; the owner invites (CLI `vault share --member <key>`, desktop Sharing dialog after re-entering the master password, `desktop.md` § Sharing); the member joins (CLI `vault join <folder>` or `vault join --server … --vault-id …`, desktop Settings → Vaults → "Join a vault shared with you"). Works over a shared folder (both people need write access), a sync server, and the explicit P2P member-pairing flows below.
- With a compatible configured sync server, **Find member by email** in Sharing looks up an exact email. The CLI equivalent is `vault share --email <address>`. The configured directory receives the address only when you request a lookup. Compare the returned safety number directly with the recipient before inviting. If the server does not advertise discovery, use the verified member-key flow. The self-hosted device-only sync server has no account directory.
- The owner wraps the vault key to the verified member account and signs the membership change.
- Inviting or removing a member commits the membership change and the new key epoch together on this device. If the local save fails, retry the change. Earlier items and edits made after the failure still open with the last saved keys.

### Invite by QR or link

For a vault using Direct sync, open its Sharing dialog and choose **Invite by QR or link**. Choose a role and re-enter your master password. Show the QR in person, or copy the invitation link and send it remotely. Give the recipient the one-time code separately. The QR and link both carry the same public connection information. The invitation expires after five minutes. Both devices must stay online and be able to reach each other, using a configured Direct relay if needed.

The recipient unlocks their own account and opens Settings → Vaults → **Join a vault shared with you** → **Direct**. They paste the link or scan the QR on mobile, then enter the one-time code. Compare the six-digit confirmation code over a trusted channel, in person or on a call. The owner approves in a system dialog. The recipient confirms on their device. Only then does the owner add their account in the selected role and send the signed membership and encrypted access to the vault. The recipient uses their own credentials.

CLI: the owner runs `rs-pass --vault <shared> sync p2p invite --role editor` and shares the printed link and separate code. The recipient runs `rs-pass --vault <account vault> vault join --p2p` and enters the link, one-time code and confirmation code at the prompts.

A successful code exchange uses up the invitation. Closing the owner’s QR dialog leaves the invitation active until expiry. After a failure, check Sharing to see whether membership was added before retrying. If the account is already a member, use **Pair an invited member…** or retry sync on the recipient's existing vault.

## Transports

Shared vault syncs like any vault (`sync.md`); every member device holds full vault and can seed others.

| Mode | Shared vault |
|---|---|
| P2P | yes; member device IDs come from membership record; needs devices online together or relay |
| Server | yes; best for members rarely online together; also delivers invites offline |
| Folder | yes, if folder shared between users (Syncthing, Dropbox) |
| iCloud | own Apple ID only; cross-account via CloudKit sharing later |

## P2P member pairing

After the owner invites the member by the verified member key, a device holding this shared vault can run `rs-pass sync p2p pair --member`. The vault must already use P2P. The one-use, five-minute offer and comparison of the six-digit code on both devices use the existing pairing channel. The package carries the signed join file only: it never carries the offering account's Secret Key, password or unwrapped user private keys. An active owner, editor or viewer can offer the current signed join file; offering does not add a member or change a role.

The joining person must already have a local vault of their own account. They select it with `--vault` and run `rs-pass vault join --p2p [--name <name>]`, then paste the offer at the hidden prompt. Account unlock happens before pairing; with `--password-stdin`, provide the ordinary account credentials, offer, then the code shown by the other device as successive input lines. Both users confirm the same code before transfer. The joiner verifies the owner's signed membership, requires their own account to be an active member, and unwraps only their own vault-key wrap. A removed or uninvited account, an invalid join signature, a mismatched vault or an existing destination is refused before creating a vault file. The new file keeps the joining account's password and Secret Key, starts a new certified device and uses the offering peer for its first sync.

An offer does not replace the member-key safety-number check or deliver a missing invitation. The latest invitation must already be in the offered join file. Pairing can finish before initial sync fails; a created local file and admitted certificate may remain, so retry ordinary sync rather than automatically repeating pairing. Removal after the offered snapshot still relies on subsequent membership sync. Both devices must be online. The joined vault uses P2P exclusively. Ordinary first-device pairing carries the creator's Secret Key and is for that account's own devices.

Desktop and mobile: after the invitation, an active member opens Settings → Sync → the shared vault’s Details → “Pair an invited member…”. The five-minute single-use offer is shown as QR and copyable text. The system approval names member pairing and explains that it sends the signed membership and encrypted vault access, without the offering account’s Secret Key. Compare the six-digit code on both devices before approving. This action is separate from “Add a device…” and never creates an invitation. One offering endpoint permits only one pending offer at a time, across own-device and member pairing. A second offer is refused until the outstanding pairing ends, including any approval timeout; closing its QR dialog does not revoke the issued offer.

The invited member can scan the offer using **Scan pairing QR code** in the mobile join form or paste its text. Tap **Connect** after entering the offer.

The recipient unlocks their own account, then opens Settings → Vaults → “Join a vault shared with you” → Direct and pastes the member offer. After code confirmation, the new vault opens with that account’s credentials; no owner password or Secret Key is requested. Ordinary own-device offers are refused by this route; first-run and “Get vaults from another device…” retain their own-device behavior. Locking, cancelling or replacing a pending member join invalidates it, including a confirmation still waiting for the other device. A completed local join starts ordinary background sync; “Joined” confirms local installation, not remote convergence. If a local vault remains after an error, open its Sync panel and use “Sync now”; do not automatically repeat pairing. The same cached-membership and partial-sync limits apply as to the CLI.

## Remove member

Same mechanics as device revoke (`sync.md`): the removed member's later changes are refused, the vault keys rotate, so new items and changes are unreadable to them. They keep their local copy of what already synced; change passwords they could see (CLI and desktop say so; listing them: later). Concurrent conflicting membership changes: removal wins. The vault's creator cannot be removed.

To leave, a member removes themselves with `vault leave`. The command syncs first. The leave notice carries no unsent item changes, including local merges made as a viewer. The creator's next sync rotates the keys. The local copy stays until deleted from the device (`vault delete`, desktop.md § Vaults). Deleting alone does not leave.

A member whose Secret Key was changed twice at once (a thief with the old key, or two own devices) is frozen: nobody can tell which new key is real. Another owner compares the member's safety number and shares the vault again; a creator who is the only owner runs `rs-pass vault recreate` (desktop: Sharing dialog → "Recreate vault…"): a new vault with the same items, members invited again (they join it), the old one kept read-only. Rekey refuses when the account was already rekeyed on another device, and the CLI and desktop warn to rekey from one device only, so this needs two rekeys at the same moment.

Roles change with `vault set-role`. Viewers keep receiving changes. After an editor becomes a viewer, offline edits and local merges stay on that device. Restoring write access lets the same installation publish new edits without automatically sending those drafts, even when a later incoming change merges with a draft. Review a draft and explicitly edit it to share it. A device whose old log was capped starts a new certified log when it resumes writing or needs to leave. This uses a device slot on a sync server and preserves the old log's limit.
Viewers can preview imports. Adding items or updating existing logins through import requires write access, including when skipping duplicates.

## Share a single item by link

From a server-attached vault, an owner can create a link to an encrypted snapshot of one active item. Select an expiry and how many times the link can be opened. The default is one opening. Set an optional passphrase and send it separately. Send the complete link privately. Its fragment holds the decryption secret.

Open the link in a browser and select **Open item**. The browser decrypts locally and displays the item without requiring an account. Self-hosted servers need the packaged browser assets for this view. Recipients can also paste the link into an unlocked rs-pass vault to save a copy without joining the source vault. Use this option if you do not trust the server to serve the browser app.

The relay counts each successful delivery. A lost response or failed local save can use an opening. A missing or incorrect passphrase does not use one. An owner can revoke a link before expiry. Revocation, expiry and opening limits stop future deliveries. They cannot erase copies already received.

## Emergency access

A vault owner can set up time-delayed escrow for a trusted contact. Compare the contact's member-key safety number out of band. Choose **Emergency access to the whole vault** or **Emergency access to selected items**, then send the invitation directly. The contact uses their own unlocked rs-pass account to request access and, after the chosen wait, claim copies into their vault. They do not join the source vault or receive its account, device or vault keys.

Whole-vault escrow recovers the supported contents from the issuing device's last successful server sync. Changes and new items reach escrow after this device syncs. The encrypted refresh plan lives on that device. Keep it syncing and review sync warnings. If the device goes offline or is lost, the last uploaded copy is available until expiry or revocation. If needed, another owner can revoke it and issue a new invitation. Selected-item grants freeze the state at issue time. Reissue one when the selected data changes.

Review the share list to see requested grants and their ready times. The contact should notify the owner outside rs-pass so the owner can review the request. Revoke a grant to cancel, before or after the wait. Refreshing an escrow keeps the original request time and expiry. A grant expires even if nobody requests it. Rekeying the contact requires a replacement grant. If the issuing account rekeys, its next successful server sync revokes its previous whole-vault grants. Revoke stale grants manually if that device cannot sync. Selected-item grants remain until explicitly revoked or expired.

Whole-vault escrow includes active items and their attachments, passkeys and saved password history. Counter-based one-time codes and trash are excluded. Single-item links and selected-item grants also exclude attachments, passkeys and password history. Each selected snapshot supports up to 25 items and 256 KiB. A whole-vault grant supports up to 2,048 active items and 8 MiB.

The relay enforces the delay, expiry and opening counts. The relay cannot decrypt a copy on its own. An operator who colludes with the contact can release escrow early. Database restoration can restore older delivery state or a stale copy. Revocation cannot take back anything already delivered.
