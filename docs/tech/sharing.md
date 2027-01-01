# Accounts, shared vaults, rekey

Implementation of `docs/product/sharing.md` and the full rekey (threat model residual of device revocation, `sync.md` § Folder transport). Transport mechanics: `sync.md`; primitives and labels: `crypto.md`.

Delivered in three steps: accounts and several vaults (A), membership and sharing (B), rekey (C).

## Accounts and vault files (A)

- Account = `user_id` (16 random bytes), KDF salt and parameters, KEK-wrapped user keyset (X-Wing + Ed25519), Secret Key. One per person; never shared.
- One vault per SQLite file, as before. Every vault file carries a copy of the account block in its header, so one master password + Secret Key opens every vault of the account. A new vault of an existing account copies the block from an unlocked vault of that account (`Vault::create_vault`), with a fresh vault id, vault key (HPKE to the own user key), index key, device id and device key.
- Files: personal vault `<data dir>/vault.rspass` (default, unchanged); further vaults `<data dir>/vaults/<vault_id>.rspass`. A vault file outside the data dir works with `--vault <path>`.
- `Vault::delete_local` closes the additional vault without saving its head again. It checks the V1 format and vault ID at `vaults/<vault_id>.rspass` before removing the file. [Account cleanup](../../crates/vault/src/account.rs) recognizes SQLite sidecars and checks each `.before-restore`, `.pre-rekey` or numbered `.pre-rekey.N` copy against the same format and ID without migrating it. It skips unrelated names, symbolic links and unrecognized copies. See [reset behavior](../product/sharing.md#vaults-of-an-account).
- Deletion also removes `locked/<vault_id>.index`, the Secret Key and the rollback head for that vault ID (OS credential store or key directory). The personal vault, sync folder, server, membership and other devices stay unchanged. Desktop also stops the folder watch and P2P endpoint. On iOS the app replaces the AutoFill identities.
- Local vault name: meta `vault.name` (default `Personal` for the default file, else the first 8 characters of the id). Not synced (never seen by the server or other members); each member names a shared vault themselves.
- Secret Key store keys stay per vault id; creating or joining a vault of the account stores the same Secret Key under the new id.
- An unlocked vault keeps the account KEK in memory (`Vault::kek`, zeroized on drop) so creating, joining or opening another vault of the account needs no second Argon2id run. Everything it unwraps is already unlocked in the same process.
- Move (`Vault::move_item`): every revision re-sealed under the target's keys as records of the target's device with their original HLC; the source purges the item (tombstone). Purges are final per vault, so a target that purged the id earlier gets the item under a new id.
- Format stays 3: `vault.name` is an optional meta key; the `membership` table (`hash`, `entry` CBOR, `pushed`) is created on unlock when missing (additive, no data change).

## Membership (B)

Shared vault = vault with a membership log. A vault gets one when first shared (`Vault::share`: genesis by this account, then its current epoch as `Rotate`); until then it is a single-user vault as in `sync.md`, certified by the one user key.

### Member identity and invites

- Member key text: `rsmk1-` + base32 (lowercase, unpadded) of `user_id(16) || X-Wing public key || Ed25519 public key`. `rs-pass account key` prints it.
- Safety number: `h = SHA-256("rs-pass/v1/member-fingerprint" || user_id || X-Wing pk || Ed25519 pk)`; six groups of five digits, group i = big-endian `h[5i..5i+5]` mod 100000 (about 100 bits). Both people compare it out of band; `vault share` shows it and asks for confirmation (or `--fingerprint <digits>` non-interactively). A member key is never fetched from the server.

### Entries

Membership entry, CBOR map, signed by a user signing key (purpose `membership`, message = entry CBOR without field 5):

```
{0: vault_id, 1: parents [hash], 2: signer user_id, 3: op, 4: created (Unix ms), 5: signature}
hash = SHA-256(full entry CBOR)
op:
  [0, {0: user_id, 1: xwing, 2: ed25519}]                       Genesis: creator, owner
  [1, {0: user_id, 1: xwing, 2: ed25519, 3: role}]              Add
  [2, {0: user_id, 1: role, 2: bounds}]                         SetRole
  [3, {0: user_id, 1: bounds}]                                  Remove (signer = owner, or the user itself: leave)
  [4, {0: epoch, 1: [[user_id, HPKE vault key]], 2: index key wrapped under vault key, 3: retired keys}]   Rotate
  [5, {0: user_id, 1: xwing, 2: ed25519, 3: new-key signature, 4: bounds}]   Succession (rekey, C)
role: 0 owner, 1 editor, 2 viewer
bounds: [[device_id, accepted_until]]   frames of these devices after accepted_until are refused
```

- Genesis has no parents; every other entry names the heads (entries without children) the signer knew. The log is a DAG, kept as a set by hash.
- HPKE vault key wraps use the existing construction (`crypto.md` § HPKE, `aad = vault_id || recipient user_id`). `Add` carries no key: the adding owner follows it with a `Rotate` to all members (new epoch, earlier epochs in the retired list, items not re-sealed); every member's wrap for the current epoch lives in the newest `Rotate`. Genesis is followed by `Rotate` epoch 1.
- The creator cannot be removed and cannot leave (vault deletion: later). Join fields 6, 7, 10, 11 mirror the newest `Rotate` for the creator, so the creator's own devices still join with password + Secret Key (`sync.md` § Folder transport).
- Who may sign: Genesis by the creator; Add, SetRole, Remove (of others), Rotate by an owner; Remove of oneself (leave) by any member; Succession by the user it concerns, with both old and new key (§ Rekey).

### Fold

State = members (user_id → public keys, role, removed flag, bounds per device), current epoch keys. Computed from the entry set:

0. Anchor: the creator's key at genesis. Only the genesis signed by it counts, so nobody can plant a second genesis. Stored locally at creation (meta `membership.anchor`); a device or server that first sees the vault through a join file takes the genesis whose fold makes the join file's creator key (fields 0, 4/5, which also sign the file or name its owner signer) the creator's current key (`Membership::anchor_for`).
1. Order: topological (parents first), ties by hash ascending. Deterministic on every device and on the server.
2. An entry is valid if its signature verifies under the signer's key in the state of its causal past, the signer had the needed role there, and the signer is not removed by an entry that is not in the entry's causal past (removal wins over anything concurrent with it, including the removed owner's own concurrent entries). A key that any succession replaced signs validly only in that succession's causal past: whoever kept the old key cannot backdate entries, a second genesis or a concurrent succession. Two concurrent successions from one key invalidate each other and leave the member treated as removed (nobody holding that key is trusted). No tiebreak: whoever holds the stolen key could grind any order rule to win.
3. Remove sets `removed`; a later Add of that user counts only if the Remove is in the Add's causal past. An owner's Add of a removed or frozen member re-admits it; a different key replaces the old one (kept as old key: its devices count only within bounds; owners rotate), the same frozen key stays frozen. An active member's key never changes by Add. Bounds keep the highest `accepted_until` per device. An owner's bounds (Remove or SetRole of another user) apply to any device; a member's own (leave, succession) apply only to certificates of that member, never override an owner's bound on the device, and admit records only if the member wrote (owner, editor) when setting them.
4. New entries name as parents only heads whose ancestors are all present, so an entry with a missing parent cannot pull later entries out of the fold.
5. Invalid entries are ignored, never fatal (logged in `SyncReport::errors` once).
6. Current keys: the valid `Rotate` with the highest epoch; two different valid `Rotate` with the same epoch = `KeyEpochConflict` (rotate from one owner at a time, as for revocation).

### Where entries live

- In the device log of the signing owner device: frame payload `[3, entry]`, cursor-protected against a folder or server rolling back.
- In the join file: field 12 = all known entries (the set), so a new device folds the whole state before reading any log. Join file signature: by the creator's current key (field 5) or by any current owner (field 13 = signer user_id).
- Every device, before pushing, unions entries from the join file and from logs, and republishes the join file if it misses an entry it holds (same rule as revocations). A server accepts a join replace only if its entry set is a superset of the stored one and its epoch is not lower.

### Verification with several members

- Device certificates verify under the key of the member named by the certificate's user id (field 6, new; absent = creator). Certificates of removed users are refused unless the device has bounds, then only frames up to them.
- `sync-proto` takes a `Members` view (fold result) instead of one user key: `read_log`, `continue_log`, server push checks. A single `VerifyingKey` still implements it (tests, tools).
- Records: accepted when the signing device's user is owner or editor, or within that device's bounds. Viewers' devices push logs (certificate, membership entries none) but their record frames are refused. Item keys are opened with the current or a retired epoch key, as before.

### Joining a shared vault (member)

`Vault::join_shared(account: &Vault, transport, local_path)`: read the join file, fold, find the own `user_id` as a non-removed member, open the vault key from the newest `Rotate` with the own keyset (taken from the unlocked `account` vault), write a new vault file with the account block, a new device key certified by the own user key, then sync. Own further devices join a shared vault the same way once they have any vault of the account.

### Direct invitations

The owner opens a five-minute offer on the Direct endpoint after local reauthentication. The invitation QR and `rs-pass://invite/rspeer1-…` link encode only the public endpoint ID and dial addresses. The independent eight-digit PIN uses the existing OPAQUE suite and is shared separately. The invitation ALPN `rs-pass/invite-pake/1` keeps ordinary typed pairing and new-member admission distinct. The QUIC exporter binds PAKE to the connection. The same five-attempt ceiling applies, and successful PAKE consumes the PIN and reserves the authenticated peer. Neither QR nor link enables bearer-secret pairing.

Only that peer can submit one member key. Both users compare the channel's confirmation code over a trusted channel. The owner's role and account session are checked again before storing the membership. A batch commits the signed membership update and key rotation together, or rolls both back. The encrypted reply carries the signed join file; the invited member opens their own key wrap with their existing user keys. Issuance commits before the recipient saves a local vault. If delivery or sync fails after issuance, the owner can pair the already invited member. The device certificate goes back through the existing member-pairing protocol.

### Optional account discovery

The directory serves the same origin and path prefix as the selected vault's configured sync server. `GET /v1/vaults/{vault_id}/account-discovery` advertises support with HTTP 200 and CBOR `{0: 1}` (version 1). The probe carries no credentials or email. A missing route (404, 405 or 501) or unsupported version disables discovery; the normal member-key flow remains available.

On an explicit lookup action the client checks that capability again, completes the existing signed device challenge, and sends `POST` to the same fixed route with that vault's bearer session and CBOR `{0: "<exact email>"}`. The server must check current owner authority and map the authenticated device to an eligible provisioned account. The lookup returns HTTP 200 with CBOR `{0: "rsmk1-…"}` for a discoverable account or 404 for no match. Deployments must scope and rate-limit lookups, honor account discovery consent, and omit email, keys and bearer tokens from request logs. The client refuses all redirects on the directory probe, device sign-in and lookup, and uses HTTPS except for loopback tests.

A returned key is a candidate. The owner still compares the safety number with the recipient before signing membership. The self-hosted device-only sync server omits the capability route. Account provisioning and directory data belong to the account-aware deployment.

### Removing a member

Owner: `Remove {user, bounds = per known device of that user, accepted_until = seq merged here}`, then `Rotate` to the remaining members (as device revocation; items are not re-sealed). The removed member keeps what already synced; new items and changes are unreadable to them. Residual: the logs keep every pre-removal frame (re-sealing never removed them), so a removed member who keeps access to the transport (a shared folder, a copied server database) can still decrypt pre-removal records it had not synced yet: the exposure it had before removal, nothing written afterwards. `leave`: self-removal, bounding the own device at the frames it still pushes (so the entry reaches the others through its log); receivers accept nothing of that device after the frame carrying the leave, whatever bound it set, so clients sync before leaving; the creator's next sync sees keys that still reach a non-member and rotates (only the creator, so one device does). Both the frame count and the outgoing log include records only for an active owner or editor. After leaving, the control frame still goes out and unsent edits remain local. Until the rotation the leaver could still read new items. A device of a removed member stops after pushing: `Error::NotMember` once the pull is folded.

### Server ACL

The server folds the stored join file's entries (at most 1024, else `413 too_large`) from an anchor kept per vault, once per join version (cached in memory for logins, pushes and audit checks).

- Anchor: at create, a self-signed genesis of field 0 whose fold makes fields 4/5 the creator's current key, as `Membership::anchor_for`, but at most 4 distinct genesis keys are tried (the one of fields 4/5 first; each try is a fold, the route is unauthenticated); none → `409 join_conflict`; the file must also pass the replace signature rule below. A join file without entries has no anchor: the creator key alone certifies, as before sharing. Its first entries, on a replace, are anchored at the stored creator key (one fold, no search).
- Login: the device certificate must pass `Roster::certify`. Any device of a removed member is refused with `403 forbidden` (not `401`, which makes clients log in again), bounds or not.
- Push: the login certificate must still pass `certify` (`403` otherwise, also for an open session). Frames beyond the device's bound and record frames of devices whose member is not owner or editor (viewer, removed) → `403 forbidden`. Revocations: as before (`sync.md` § Server transport).
- Join replace: creator `user_id` unchanged, entry and revocation sets supersets, epoch not lower. Signed by the creator's current key (field 13 absent) or by the current owner named in field 13, folded from the new entries; fields 4/5 must be the creator's current key (`409` otherwise). Revocations new in the file must be signed by a current member; stored ones are kept unchecked. Without an anchor: the replace rules of `sync.md` § Server transport.

## Rekey (C)

A revoked device with an unlocked keyset or both credentials could open new vault keys. Use `rs-pass account rekey` on one trusted device. Check each local file and destination separately.

1. Open all files of the account and check the credentials. Sync every attached vault over every configured method, including Direct. Another device's succession stops the operation with `Error::Rekeyed`. Other sync failures leave the affected files on the old key.
2. Generate one new Secret Key, salt and user keyset. The password stays the same. The CLI requires successful kit delivery before publication. Desktop asks the user to enter the saved key and verifies that it opens the proposal before signing.
3. For each eligible vault, sign `Succession {user_id, new keys, new-key signature, bounds}` with the old key. The new-key signature (purpose `succession`) covers the same body. Bounds cover devices certified by the old key up to the accepted log positions. Entries signed with the old key outside this succession's causal past are invalid (§ Fold 2). Commit the signed entry, its hash, the salt and the KEK-wrapped keyset together before publishing.
4. Once published, write the local key wrap, account header, device, HOTP state and cursors together and remove the pending decision in that transaction. The new device id gets a new certificate and log. Other own devices get `Error::Rekeyed` on sync and join again with the new Secret Key. Their old logs remain readable up to the bounds.
5. Owners rotate the epoch for the new member key and the other members without resealing old items. The join file carries the newly wrapped keyset and signature. Other members' clients accept the succession. For a non-owner, an owner rotates on the next sync. Report rotation failures **after** the header commit as new-key files. Sync switched files again and report per-transport and per-device errors. A local switch does not establish delivery.
6. A concurrent second succession from the old key (a thief, or two own devices rekeying at once) freezes the member (§ Fold 2). Recovery: another owner compares the safety number of the real new key and shares the vault to it again (§ Fold 3); sharing first bounds the old key's devices at what that owner merged (`SetRole` with bounds; the creator cannot be removed), so their logs stay readable up to there. A re-admitted creator's join file still names the old key until the creator's device with the real key syncs; devices joining meanwhile are refused. A creator who is the only owner cannot be re-admitted: `Vault::recreate` copies every item (all revisions, trash) into a new vault of the account, invites the other current members with their roles, then detaches the old one, marks it read-only (meta `archived.to` = new id) and renames it `<name> (archived)`. Copy, not move: the frozen member cannot write the old vault. Prevention: `rekey_account` syncs every attached vault first and stops with `Error::Rekeyed` (nothing changed) if another own device's succession arrived; only rekeys started before either device synced still conflict.

**Resuming a partial change.** A missing reply or failed cursor write leaves a signed decision pending. Ordinary sync, including Direct preparation, must not append it. Resume with both keys. Compare the authenticated own log to the intended append and send only the missing suffix. Never sign a second succession for a pending file. A switched sibling or pending decision supplies the same new identity, verified against the other files. If all headers switched, resume using the switched identity to finish rotation.

Only after the rotation has reached the relevant devices can you rely on the new epoch for subsequent edits. Retain the old kit for skipped files and earlier backups.

## Server snapshot shares and emergency escrow

The owner signs in with a normal vault device session. The relay checks current ownership and scopes creation, listing, escrow updates and removal to that vault. The owner produces bounded CBOR and seals it with committing AEAD, using the share id in its AAD. The payload grants no ongoing access to vault logs and contains no vault, account or device keys.

An item link carries a random seed and passphrase flag in its fragment. Separate HKDF-SHA256 labels derive the AEAD key and an Ed25519 seed. A passphrase, when present, uses the v1 Argon2id parameters and public share id as salt. The relay receives the verification key and a purpose-separated signature over the source vault id, share id and operation. Redemption atomically decrements the count and returns ciphertext only while the expiry and count allow it.

Emergency grants use the verified contact's X-Wing and Ed25519 keys. HPKE wraps a fresh capsule key with a dedicated label and AAD that binds the share id and recipient. For a selected snapshot, the invitation commits to the ciphertext and key wrap. For whole-vault escrow, the invitation pins the owner's verification key. Each refreshed capsule carries the owner's purpose-separated signature over the vault and share ids, ciphertext and wrap. Native clients verify the signature before import. The encrypted, device-local plan is rewrapped by ordinary account rekey, and its issuer-key mismatch causes the next successful sync to revoke the old grant.

The relay uses its clock to set the ready time once. A request is idempotent, and claim requires the contact's distinct signature after that time and before expiry. Refresh replaces only the encrypted parcel. It preserves the grant identifier, expiry and waiting state, and cannot restore a revoked or expired grant. Server administrators control time, storage and delivery, so they can bypass policy or replay stored ciphertext. They cannot decrypt an emergency parcel without the contact's key.

The browser opens an item link using same-origin packaged Wasm. Its page sends only an authorization signature in the POST body and reads the fragment locally. Use the native client when the relay cannot be trusted to serve the browser code. Native clients parse links locally and disable redirects. Embedded relays apply member policy to owners and the vault policy to signed recipient operations. Vault deletion purges its shares. API routes log templates and status codes, rate-limit requests and return `Cache-Control: no-store`. Each source vault can hold at most 32 unexpired shares, including at most four whole-vault escrows. Issuance prunes expired shares of that vault.
