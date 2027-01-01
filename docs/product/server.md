# Self-hosting the sync server

`rs-pass-server` (`apps/server`) relays the vault's signed, encrypted device logs between your devices. It never sees passwords, the Secret Key or item contents; protocol and what it can see: `docs/tech/sync.md` § Server transport. Device usage: `sync.md` § M7, `cli.md`.

## Modes

- Relay (default) passes signed, encrypted device logs between devices.
- Vault database adds read-only browser access to the encrypted vaults already stored in the same database. Native clients use the same sync commands and keep their local vaults. Switching modes uses the existing database and needs no re-registration.

Both modes are [free to self-host](monetization.md). You run the server and control storage, access and backups.

Both modes accept [snapshot shares and emergency grants](sharing.md#share-a-single-item-by-link). Set `web_vault_assets` to enable one-off link viewing in a browser. The repository Docker image includes these assets. Relay mode leaves the full browser vault disabled.

A server that accepts snapshot creation must serve recipient links under a public prefix. Clients preserve the configured path prefix in links. Never put credentials or other secrets in that prefix.

The relay accepts original signed device logs forwarded by an authenticated vault writer through the mirror endpoint. The server checks the original author, every signature, membership and revocation bounds, local device blocks and quotas. Other devices see the original author and history. Existing clients that meet the [TLS requirements](#tls) can keep reading and pushing their own logs.

### Open a vault in the browser

Set `mode = "vault-database"` and point `web_vault_assets` at the matching browser build. The server refuses to start in this mode if those assets are unavailable. The repository Docker image includes them. Set `RS_PASS_SERVER_MODE=vault-database` when starting Compose to enable the browser. For a source checkout, run `mise run build:server:web` and set `web_vault_assets` to the resulting `target/web-vault` directory.

Attach and sync a vault to the server from a trusted device. Copy the vault ID shown by `rs-pass sync status` and open `/vault/` on that server. Use HTTPS or a loopback address. Enter the vault ID and your own master password and Secret Key. For a vault someone shared with you, also enter the ID of a vault you created and synced to this server. Owners, editors and viewers can all view current items, reveal selected secret fields and download files. Once a device syncs new changes, lock and unlock again to see them.

The browser signs a server challenge with the locally unlocked account key, then downloads encrypted shared records and verifies them before display. The master password, Secret Key and plaintext stay in the browser. Once the server receives a signed membership removal or account rekey, subsequent requests with the affected session are refused. Material already downloaded stays available in the unlocked tab until it locks. Locking, reloading, leaving the page or five minutes of inactivity clears the tab. The server provides the code that runs on this page, so only enter credentials on a server and origin you trust.

SQLite and PostgreSQL store the same signed join metadata, encrypted logs and retained checkpoints used for native sync. The browser keeps a view in memory and needs no local device database or device registration. A vault-database backup still uses the existing database backup procedure.

The browser shows fixed diagnostic codes for asset and data loading (`WEB-LOAD-*`), account unlock (`WEB-UNLOCK-*`), vault verification (`WEB-DECRYPT-INTEGRITY`) and attachment downloads (`WEB-SAVE-ATTACHMENT`). The codes and messages omit credentials, item values and raw exception details.

## Run

Docker (from the repository root):

```sh
docker compose -f apps/server/compose.yaml up -d                                    # SQLite in volume `data`
docker compose -f apps/server/compose.yaml --profile postgres up -d server-postgres postgres
```

The distroless image runs as `nonroot` and listens on `0.0.0.0:8080`. Outside Compose, set `RS_PASS_SERVER_TLS_CERT` and `RS_PASS_SERVER_TLS_KEY` to mounted files or configure an [isolated proxy backend](#tls) before starting the container. The database defaults to `/data/rs-pass-server.sqlite3`. The image runs `rs-pass-server healthcheck`. Postgres support is a build option (`--build-arg FEATURES=postgres`).

The [standalone release archive](install.md#sync-server) includes the SQLite server. To build from source, run `cargo install --locked --path apps/server` (add `--features postgres` for Postgres), then `rs-pass-server` (same as `rs-pass-server serve`).

## TLS

Native clients and the built-in HTTPS listener require TLS 1.3 with the hybrid group `X25519MLKEM768` ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html)). Use the final HTTPS URL including any path prefix. Clients verify the server name and certificate against platform trust, refuse redirects and never retry over classical TLS or HTTP. Only an explicitly configured loopback URL can use HTTP. A local process with access to that connection can see credentials.

- Set `tls_cert` and `tls_key` to a PEM chain and private key for direct HTTPS. Browsers and other clients must also support this group.
- With a reverse proxy, require the same group and version on the public listener, disable early data and session resumption, and verify any upstream HTTPS hop under the same policy. A client cannot check the next hop. Keep a plaintext backend on loopback or inside an isolated local proxy boundary. Use `allow_proxy_http = true` only for such a backend bound off loopback. Restrict its port to the proxy. The Compose example publishes only on host loopback. Set `trust_forwarded_for = true` only if the proxy appends `X-Forwarded-For`.
- Postgres connections, including diagnostics, require the same TLS profile and a trusted certificate for the database host. Omitted `sslmode` and `prefer` are upgraded to `require`. Explicit `sslmode=disable` is limited to Unix sockets and numeric loopback addresses. Compose uses a shared socket. Protect access to that directory.

**Upgrade order.** Prepare the database and every TLS terminator first. Test a new client against a separate listener before switching traffic. Schedule a coordinated cutover for direct HTTPS, since old classical-only clients cannot connect to the new listener and new clients cannot connect to the old one. Drain old connections, clear proxy tickets and upgrade server, devices, service clients and health probes. Keep native vaults and pending edits in place. Offline access, backups, join files and signatures use the same formats. On handshake failure, fix the endpoint or trust chain and retry sync.

## Configuration

TOML file via `--config <path>` or `RS_PASS_SERVER_CONFIG`; each field can be overridden with `RS_PASS_SERVER_<FIELD>` (upper case), e.g. `RS_PASS_SERVER_REGISTRATION_TOKEN`.

| Field | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8080` | address and port |
| `mode` | `relay` | `relay` or `vault-database` |
| `web_vault_assets` | none | matching browser build directory for item links, required in vault database mode |
| `database_url` | `sqlite://rs-pass-server.sqlite3` | SQLite path (`sqlite://…` or plain path) or `postgres://…` |
| `tls_cert`, `tls_key` | none | serve HTTPS directly |
| `allow_proxy_http` | false | permit an isolated HTTP backend outside loopback, only when TLS files are absent |
| `registration_token` | none | initial registration policy; if set, storing a new vault needs this token (`rs-pass sync attach --server … --registration-token`, or env `RS_PASS_REGISTRATION_TOKEN`); joining devices never need it |
| `admin_token` | none (admin UI disabled) | separate operator token for the panel and its vault controls; see Admin panel |
| `max_body_bytes` | 32 MiB | largest request |
| `max_chunk_bytes` | 32 MiB | largest log chunk per response |
| `vault_quota_bytes` | 1 GiB | stored bytes per vault, including the join file, logs and retained checkpoint proof |
| `max_devices_per_vault` | 64 | |
| `max_vaults` | 0 (unlimited) | |
| `rate_limit_per_second`, `rate_limit_burst` | 50, 100 | per client IP on sign-in, join and admin API routes; 0 = off |
| `trust_forwarded_for` | false | see TLS |
| `session_ttl_secs`, `challenge_ttl_secs` | 3600, 60 | device sign-in lifetimes |
| `audit_days` | 90 | days the access audit keeps log reads of member devices (read by vault owners); 0 = forever |
| `audit_max_rows` | 100000 | audit rows kept per vault (oldest dropped); 0 = no cap |
| `log_format` | `json` | `json` or `pretty`; logs carry route, status, latency and vault id, never tokens or contents |

A server reachable from the internet with open registration accepts vaults from anyone, within the quotas. A saved admin registration policy overrides `registration_token` until the operator restores the configured policy.

## Admin panel

Set `RS_PASS_SERVER_ADMIN_TOKEN` (or `admin_token` in the TOML file), restart the server, and open `/admin/` under the server's URL. Behind a path prefix, use that prefix, for example `https://example.org/rs-pass/admin/`. Use HTTPS or a private localhost connection, as for the sync API.

Use a separate randomly generated token, 32–256 ASCII letters, digits or `-._~+/=` characters; the registration token cannot also be the admin token. An invalid token configuration prevents startup. With no admin token, the page, its assets and its API return 404.

The operator enters this token on the panel's sign-in form. It stays in that tab's memory, is sent only in the Authorization header, and is cleared by Sign out or reloading the page. The server does not create an admin session or cookie. Changing or removing the configured token and restarting invalidates access. Request rate limits also cover the admin API. Loading the page and its assets does not consume API requests, so the panel works with a burst limit of one.

The panel shows server version, database kind, current quotas and rate limits, whether registration requires a token, and totals for stored bytes, registered devices and unexpired sessions. Session counts include device and browser sessions. Counts cover vaults still stored on the server; sessions left after deleting a vault do not contribute. The vault list shows opaque ids, those counters and last sync activity, 100 vaults per page. Stored bytes include each vault's current join file and device logs, as in [Vault usage](#vault-usage). Refresh reloads the current metadata. An empty server shows zero counts.

Last sync activity is the server time of the latest recorded successful authenticated heads request, log download or log upload, including an exchange with no new frames. It does not prove that a client completed a full sync. The panel displays the date in the browser's local time zone. The timestamp survives server restarts and never moves backwards. Existing vaults show “No activity recorded” until an exchange is recorded after upgrading. Sign-in, join-file requests, usage, audit and admin reads, and failed sync requests do not update it. A busy database writer can skip the metadata update. A metadata-write failure leaves the previous timestamp and logs a safe warning without failing the exchange.

Rate-limit hits count requests rejected by this server's IP rate limiter, across the open sync API and admin API. The panel shows the start of the counting period in the browser's local time zone. Refresh and changing vault pages do not reset the server-wide count. The count resets when the server restarts; it is not stored in the database or combined across server instances. With rate limiting off, the count stays zero. Successful requests, authentication and validation errors, and loading the panel or its assets do not increment it. No client IPs or per-client counters are exposed.

Each vault has a “Revoke sessions” action. A confirmation shows the full vault id and explains that devices can sign in again. Confirming removes that vault's stored sessions, including expired ones; existing tokens then receive `401` on their next authenticated request. Already authorized requests may finish. Device registrations, certificates, keys, logs, join files, login challenges, audit rows and last sync activity remain unchanged, as do other vaults' sessions. Revoking again with no sessions succeeds. An unknown vault returns `404`.

Session revocation does not revoke a device or member: new or concurrent sign-ins can create valid sessions, and clients can automatically sign in again. Use the vault owner's device/member revocation and rekey flow to exclude a compromised device ([sync.md](sync.md), [sharing.md](sharing.md)). After success the panel reloads its current page. If that read fails, it reports the successful revocation separately from the refresh failure. A lost connection can leave the action's outcome unknown; refresh and retry if needed. Sign out cancels pending requests and clears the confirmation, but cannot undo a revocation the server has received.

“Manage devices” lists a vault's registered devices, 100 per page. It shows opaque device ids, relay blocks and signed revocation status. Registered service accounts also show their public certificate label and vault role or removal status. “Block device” and “Unblock device” each require confirmation showing the full vault and device ids. The block applies only to that pair on this server; another vault with the same device id is unaffected. Unknown vaults or devices return `404`. Repeating the same change succeeds.

A blocked device receives `403` when creating a server session or using an existing token on any authenticated vault endpoint. Blocks persist in SQLite or Postgres, including across restarts and when the panel is disabled. Checks read the database on every authorization; a failed check refuses the request. A request that already passed its check may finish, including a concurrent sign-in, but its resulting token remains subject to the block on later requests.

Blocking preserves certificates, logs, join files, membership, sessions, challenges and device-limit slots. Other devices can still download the blocked device's stored log. Unblocking restores relay access subject to normal authentication, membership and owner-signed revocations; an unexpired stored token can work again. Revoke the vault's sessions separately if those tokens must remain invalid. Deleting the server vault removes its blocks; recreating the same id starts unblocked.

This is a reversible relay access restriction, not a signed device revocation. It does not remove offline access, affect another server or folder/P2P transport, or rotate keys. Public join-file reads, login challenges and signed join-file replacement remain available: they do not authenticate a device session. Session counters continue to count unexpired stored tokens, including blocked devices' tokens. Use owner-signed revocation and rekey for a compromised device. Cancel or Escape changes nothing. Success refreshes the device list; refresh failures preserve the successful action message. A lost connection leaves the outcome unknown; refresh before retrying. Sign out clears device metadata and confirmations and aborts pending requests, but cannot undo a change already received.

Each vault also has a “Delete vault” action. Its confirmation shows the full vault id and warns that deletion permanently removes the server copy: join file, device registrations, logs, stored sessions, login challenges and access audit. Other vaults and copies on clients remain unchanged. This is an operator action; it does not require a vault owner's session or decrypt any data. An unknown or already deleted vault returns `404`. A storage failure rolls the transaction back.

Deleting a vault frees its storage and registration slot. Existing stored tokens then receive `401`, and clients cannot sign in or sync against the removed copy. This does not ban the vault id or revoke client keys: a client can register a new server copy under the normal registration rules. Already authorized or concurrent requests may finish; pause clients before deleting if they must not recreate data. After success the panel reloads its current page, which can become empty; Previous page remains available. Refresh failures preserve the deletion success message. A lost connection can leave the outcome unknown; refresh before retrying. Sign out clears the confirmation and aborts pending requests, but cannot undo a deletion the server has received.

Each vault has an “Edit storage quota” action. The dialog shows the full vault id, stored bytes and current quota source. Enter a whole number of bytes from 0 to 9007199254740991, or choose “Use server default” to remove the override. Saving changes only that vault's storage quota, survives restarts, and takes effect without restarting the server. The list distinguishes an override from the server default; authenticated clients receive the effective quota through the existing usage endpoint.

Lowering a quota below current usage never deletes data. Log uploads and join-file replacements whose resulting stored size exceeds the effective quota receive `507`; reads and device sign-in remain available. Zero permits no stored bytes. Changes are checked with each write in its database transaction; a write committed before the quota change can finish under the previous quota. Concurrent operator edits use the last committed value. Deleting the vault removes its override; re-registering the same id uses the server default. Cancel or Escape makes no change. Successful saves refresh the current page, preserving success if refresh fails. Sign out clears the dialog and aborts pending requests, but cannot undo a save the server received.

“Edit storage default” sets the byte quota for vaults without their own override. Enter a whole number of bytes from 0 to 9007199254740991; zero permits no stored bytes. “Use server configuration” removes the saved default and uses `vault_quota_bytes`, including after later configuration changes. The panel shows the effective default and its source. Saving persists in SQLite or Postgres and applies without restarting, including when the panel is later disabled. Servers sharing a database must use matching configuration.

Each new-vault creation, log upload and join-file replacement reads the effective quota inside its existing write transaction. A per-vault override takes precedence over the saved server default, which takes precedence over configuration. Lowering the default never removes data or overrides; writes exceeding their resulting quota receive `507`, while reads and device sign-in remain available. A write that already read the default may finish under its previous value. Failed policy reads refuse affected writes. Authenticated usage reports the effective quota. Concurrent operator edits use the last committed value. Cancel or Escape makes no change. Success refreshes the overview and remains reported if that refresh fails. Sign out clears the dialog and aborts requests, but cannot undo a save already received. An interrupted save has an unknown outcome; refresh before retrying.

“Edit vault limit” sets the maximum number of vaults stored on the server. Enter a whole number from 0 to 9007199254740991; zero means unlimited. “Use server configuration” removes the override and uses `max_vaults`, including after later configuration changes. The panel shows the effective limit and its source. Saving persists in SQLite or Postgres and applies without restarting, including when the panel is later disabled. Servers sharing a database must use matching configuration.

Lowering this limit below the current vault count never deletes data or blocks existing vaults' sync, join-file replacement or device sign-in. New vaults receive `507` while the count is at or above a nonzero limit. Deleting a vault frees a slot. The limit check and registration use one database transaction; concurrent registrations cannot exceed the limit. A registration committed before a limit change can finish under the previous limit. Concurrent operator edits use the last committed value. Cancel or Escape makes no change. Success refreshes the overview and remains reported if that refresh fails. Sign out clears the dialog and aborts requests, but cannot undo a save already received. An interrupted save has an unknown outcome; refresh before retrying.

“Edit device limit” sets the maximum registered devices per vault across the server. Enter a whole number from 0 to 4294967295; zero permits no new devices. “Use server configuration” removes the override and uses `max_devices_per_vault`, including after later configuration changes. The panel shows the effective limit and its source. Saving persists in SQLite or Postgres and applies without restarting, including when the panel is later disabled. Servers sharing a database must use matching configuration.

Lowering the limit below an existing device count never removes registrations, logs, sessions or data. Registered devices can still sign in and sync. A new device receives `507` when its vault has reached the limit; revoked devices still occupy their existing slots. Each new-device registration reads the saved limit inside its existing database transaction; concurrent first sign-ins cannot exceed the limit. A registration already checked can finish under the previous limit. Concurrent operator edits use the last committed value. Authenticated usage reports the effective limit. Cancel or Escape makes no change. Success refreshes the overview and remains reported if that refresh fails. Sign out clears the dialog and aborts requests, but cannot undo a save already received. An interrupted save has an unknown outcome; refresh before retrying.

“Edit registration” changes the server-wide policy for storing new vaults. Choose “Require a new token”, “Open registration”, or “Use server configuration”. A new token must contain 32–256 ASCII letters, digits or `-._~+/=` characters and must differ from the admin token. Generate and save it in your password manager before entering it: the panel never reads back the current token. Restoring configuration uses the current TOML/environment value, including after a later restart. The panel shows whether registration requires a token and whether the policy comes from configuration or an admin override.

Saving persists the policy in SQLite or Postgres and applies to subsequent registration checks without restarting. The database stores only the token's SHA-256 digest; no plaintext token is returned or logged. Existing vaults, device sign-ins, join-file replacements, sessions and stored data remain unchanged. A registration already checked under the previous policy may finish. Concurrent operator edits use the last committed policy. Servers sharing a database must use matching configuration. Disabling the panel does not remove a saved policy. A configured admin token matching a saved registration token prevents startup; choose a separate admin token. Cancel or Escape makes no change. Sign out clears the entered token and aborts pending requests, but cannot undo a save the server received. A failed overview refresh preserves the successful save message; an interrupted save has an unknown outcome, so refresh before retrying.

### Owner-approved changes

Use “Grant service access” to create a service account or add an existing one to this vault. A registered service account also has actions to change its role or remove its access. Use “Apply signed revocation” on a device to revoke it and rotate the vault keys. A compromised device can retain old keys and data. If the account credentials may be known, follow the [account rekey instructions](sync.md#m4-folder-sync).

1. Sync a trusted owner's local vault. Run `rs-pass --vault <vault> vault admin --output <approval-file> <action>`. The action is one of:

   - `create-service --name <name> --role <role> --token-file <new-file>`
   - `add-service --token-file <existing-file> --role <role> --out <new-file>`
   - `set-service-role <device-id> <member-id> <role>`
   - `remove-service <device-id> <member-id>`
   - `revoke-device <device-id>`

   Roles are `viewer`, `editor` and `owner`. Adding an existing account requires a token for the selected vault's server URL. The CLI asks for the owner's master password and prepares the signed approval from a disposable local snapshot. Use new paths for the approval and any token output. Keep the service token on the owner device until you distribute it to the workload. Give the operator only the approval artifact and the full device id printed by the CLI.
2. In the panel, open the matching vault and action, select the approval file, check the full device id and role where applicable, and confirm. The server verifies the current owner's signature, the selected vault, device and action, and the exact base join state. It applies the approved change using the normal join-file quota and atomic replacement. A stale approval fails if the vault changed while it was being prepared. Sync the owner's vault and prepare a fresh approval if the intended change is still pending.
3. Sync the owner's vault again to receive the change. New service accounts appear in the panel after their first server sign-in. A removal rotates the vault keys and ends the service account's access to this vault. For token rotation, grant a new account, replace the workload's token, then remove the old grant. The panel's signed changes reach clients through the relay; sync an owner to carry them to other transports.

The operator token authorizes submitting a signed approval. The owner signature authorizes the vault change. Cancel or Escape discards the selected file. If a connection fails during submission, refresh before retrying. Access checks use the latest signed state for new sign-ins and subsequent authenticated reads. Requests that already passed their checks can finish.

The panel exposes public service labels and operational metadata. Vault names, item contents, complete device certificates, service tokens, owner credentials, session identifiers, database addresses and configuration paths stay private. Responses use `no-store`; the page loads no external resources. Sign out clears displayed metadata and selected files.

## Diagnostics

Run `rs-pass-server --config server.toml debug report` to review safe settings and the database migration level. Add `--output report.zip --format zip` to save that collected text as a ZIP while stdout stays readable. Text output remains the default. File safety, archive contents and captured JSON log summaries: [diagnostics.md](diagnostics.md) § Today.

Logs go to stderr. Failed startup, configuration, healthcheck and report commands show a fixed message and stable code ([error-codes.md](error-codes.md) § Server commands), without raw library errors or configuration values. Capture stderr to retain the JSON events for a report. Successful healthchecks print nothing.

## Vault usage

An authenticated device can read its vault's stored bytes and byte quota, plus registered-device count and device limit. Stored bytes include the current join file, retained device log frames and any retained checkpoint proof. Database overhead, certificates stored separately, sessions and audit rows do not count. Replacing the join file replaces its contribution.

The device count includes every device registered by a successful first login, even before it uploads a log. Revoked devices and removed members' devices retain their slots and stored logs, matching `max_devices_per_vault` enforcement. The byte quota uses a per-vault admin override when set, otherwise the saved server-wide default, otherwise the running server configuration. Device limits use the saved server-wide admin override when set, otherwise the running configuration. Limits can be lowered below existing usage; zero is a zero limit for bytes and devices.

Current owner, editor and viewer devices may read usage for their own vault only. Revoked devices and removed members cannot read it, including through sessions issued before removal. The usage view is read-only. See [sync](sync.md) for client behavior with older servers.

## Backups and moves

- Back up the database (SQLite: `sqlite3 rs-pass-server.sqlite3 ".backup copy.sqlite3"` or a volume snapshot; Postgres: `pg_dump`). Native devices keep their local vaults. Before retiring a server, sync a writer that has received any permanent deletions. On the creator’s device, run `rs-pass sync detach --transport server` and then `rs-pass sync attach --server <new-url>` with the full prefix. Let the creator finish the first exchange before reconnecting invited members. Keep their local files. Other methods remain active and the old server copy stays in place. See [Moving to another server](guide/sync.md#moving-to-another-server).
- Delete a vault from the server: an owner runs `rs-pass sync detach --delete-from-server`. This deletes the server copy, including logs, device registrations, sessions and audit rows, and disconnects that server on the initiating device. Every device keeps its local copy. Other sync methods stay active.
- Restoring an older backup makes devices refuse the logs that went back in time (shown as sync warnings). For a move, use an empty server and follow the creator-first sequence above.
- Nothing expires on its own: a vault stays until you delete it from the database.

## Limits

- Each device can use one server, one shared folder and Direct together for the same vault. See [Sync](sync.md).
- Browser access uses each vault's signed account membership. No separate server account is required.
- Admin operations beyond the [panel](#admin-panel)'s delivered controls remain planned.
