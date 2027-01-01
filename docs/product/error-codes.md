# Error codes

A failure the user sees carries a short code next to the message: `COMPONENT-STEP-CAUSE`, e.g. `CLI-UNLOCK-VAULT-PASSWORD` or `IOS-UNLOCK-KC-25308`. The same code is in the log line of that failure ([diagnostics.md](diagnostics.md)), so a screenshot or one line in a support chat tells where it failed without a log. Codes use fixed uppercase ASCII tokens and numeric status digits. They omit names, paths and URLs. A token keeps its meaning across versions. Implementation: [tech/diagnostics.md](../tech/diagnostics.md).

Shown today: CLI (operational failures of every visible command: `error: … [CODE]` on stderr; exceptions in [cli.md](cli.md) § Global), desktop and mobile app (operational failures returned by app commands, background sync, per-device log failures and per-vault sync/attach/join/rekey/rejoin failures: in small print under the error or in the error toast). Mobile autofill providers also show codes for operational failures (below). Biometric cancellation has no failure code. App biometric failures preserve numeric OS status where available. Browser extension operational failures, server API and server command failures also carry codes (below).

## Component

| Token | Where |
|---|---|
| `CLI` | `rs-pass` command line |
| `DESK` | desktop app (macOS, Windows, Linux) |
| `MOB` | iOS and Android app |
| `IOS` | iOS AutoFill extension |
| `HOST` | browser native messaging host |
| `AND` | Android autofill and credential providers |
| `EXT` | browser extension |
| `SRV` | sync server API and commands (as a cause below it is the server's answer) |

## Step

| Token | What the user was doing |
|---|---|
| `UNLOCK` | unlocking: master password, Secret Key, biometric key, YubiKey, opening the vault files, rollback check |
| `SYNC` | a sync round, attach or join (folder, server, direct) |
| `IMPORT` | reading or importing a file (desktop: also the preview) |
| `EXPORT` | master password check, writing the export |
| `INIT` | creating a vault and its Emergency Kit |
| `ADD`, `GET`, `LIST`, `SEARCH`, `EDIT`, `DUPLICATE` | the matching item action in the CLI or app |
| `REMOVE`, `RESTORE`, `PURGE`, `HISTORY` | removing, restoring, purging, or viewing item history |
| `HEALTH`, `GENERATE`, `TOTP` | health report, password generation, one-time codes |
| `BACKUP`, `SETTINGS` | backup or app/vault settings |
| `SECRETS`, `READ` | CLI or desktop encrypted config files; CLI secret references |
| `SSH` | SSH agent setup or status |
| `VAULT`, `ACCOUNT` | vault management, sharing (including per-vault join results), account keys |
| `SERVICE`, `CONNECT`, `AGENT`, `MCP` | service account commands, Kubernetes connector or browser native host, host file renderer, AI-agent bridge |
| `LOCK`, `COMPLETIONS`, `MAN`, `DEBUG` | the matching CLI command |
| `OPEN` | Mobile autofill: finding the app's data (App Group, vault files) |
| `SUGGEST` | Mobile autofill: listing logins, passkeys or one-time codes |
| `FILL` | Mobile autofill: the picked item's password, passkey signature or code |
| `SAVE`, `PASSKEY` | Mobile autofill: checking or saving a login, placing or creating a passkey |
| `CONFIG`, `SERVE`, `HEALTHCHECK` | Server configuration, startup or serving, local liveness check |

## Cause

`<part>-<reason>`, or the part alone when it gives no finer reason. A number is an OS, HTTP or SQLite status without its sign.

| Cause | Meaning | What to do |
|---|---|---|
| `APP` | A check refused (file exists, option missing), or an error without a mapped core cause; the message says which | Follow the message |
| `YUBIKEY` | Local YubiKey enrollment or challenge-response failed | Follow the message or use the [Emergency Kit recovery path](hardware-key.md) |
| `VAULT-PASSWORD` | Wrong master password or Secret Key (deliberately not told apart) | Retype; check the Secret Key against the Emergency Kit |
| `VAULT-TRAVELHIDDEN` | Selected vault is hidden in this profile | End travel mode to access it |
| `VAULT-TRAVELACTIVE` | Travel mode is already active or blocks an account change | End travel mode and retry |
| `VAULT-TRAVELSELECTION` | Travel mode needs available vaults from this account | Choose from listed secondary vaults |
| `VAULT-EXISTS` | A vault file already exists there (create, join) | Pick another path or open the existing vault |
| `VAULT-FORMAT` | Not a vault file, or damaged header | Pick the right file; restore a backup |
| `VAULT-NEWER` | Written by a newer rs-pass | Update rs-pass |
| `VAULT-NOTFOUND` | Item or revision gone (deleted on another device) | Sync, then retry |
| `VAULT-NOTTRASHED` | Item is not in trash | — |
| `VAULT-INTEGRITY` | A stored record failed its signature or decryption | Report it with the diagnostic report; restore a backup |
| `VAULT-KEYSTORE` | OS credential store refused the Secret Key | Unlock the OS keychain / credential manager; enter the Secret Key by hand |
| `VAULT-ROLLBACK` | Vault file older than this device last saw (restored backup or tampering) | If restored on purpose: CLI `--accept-rollback`, then sync |
| `VAULT-REVOKED` | This device was removed from the vault on another device | Join again from a device still in the vault |
| `VAULT-EPOCH` | Vault keys rotated on two devices at once | Sync again, then revoke from one device only |
| `VAULT-NOREVOKE` | Cannot revoke this device or an unknown one | Revoke from another device |
| `VAULT-DETACHED` | Sync not set up for this vault | Set up sync |
| `VAULT-SHARESERVER` | The source vault has no sync server | Attach the vault to a server to manage shares |
| `VAULT-SHAREINVALID`, `SYNC-SHARELINK` | Share options, link or encrypted data are invalid | Check the options or ask the sender to resend the full link |
| `VAULT-SHAREUNAVAILABLE` | The share is unavailable or an emergency wait is still active | Check the ready time or ask the owner about a new invitation |
| `VAULT-SHAREPASSPHRASE` | The link requires a separate passphrase | Enter the passphrase shared by the owner |
| `VAULT-SHAREITEM`, `VAULT-SHARESIZE` | The selected item or the total size cannot be shared | Select supported items within the [share limits](sharing.md#emergency-access) |
| `VAULT-ATTACHED` | Another folder or server is already attached | Stop syncing first |
| `VAULT-MISMATCH` | The folder or server holds another vault | Pick the folder or server of this vault |
| `VAULT-FOLDERVAULTS` | Join: no vault (or several) in the folder | Pick the vault's folder |
| `VAULT-NOTMEMBER` | Not (or no longer) a member of the shared vault | Ask an owner to add you |
| `VAULT-NOTOWNER` | The action requires the owner role | Ask an owner |
| `VAULT-REKEYED` | The account got a new Secret Key on another device | Join again with the new Secret Key |
| `VAULT-URL` | The login does not match this site | — |
| `VAULT-READONLY` | Viewer of the shared vault | Ask an owner for the editor role |
| `VAULT-HOTPDEVICE`, `VAULT-HOTPAUTHORITY`, `VAULT-HOTPBACKUP`, `VAULT-HOTPDESTINATION` | HOTP authority belongs to another device, cannot be verified, is disabled on a backup, or the recipient is ineligible | Sync the active vault and transfer from the current authority to an eligible device |
| `VAULT-TOOLARGE` | A device-local setting above 32 KiB | Report it |
| `VAULT-NODELETE` | The personal vault cannot be deleted from a device | — |
| `VAULT-ITEMEXISTS` | The target vault already has this item | — |
| `VAULT-AMBIGUOUS` | Several vaults have this name | CLI: pass an id prefix |
| `VAULT`, `SYNC`, `PROTO`, `P2P`, `FILE`, `CRYPTO`, `MODEL`, `DB`, `IO` | That part failed without a finer reason | Report it with the diagnostic report |
| `SYNC-DIVERGED` | This device's log in the folder changed underneath (another process, restored file) | Sync again |
| `SYNC-SERVERDIVERGED` | The server's copy of this device's log differs | Sync again; report it if it stays |
| `SYNC-JOINEXISTS` | The folder already holds another vault's join file | Use an empty folder |
| `SYNC-RETENTIONCHANGED` | Checkpoint metadata or device inventory changed during reclamation | Sync and retry |
| `SYNC-URL` | Not an `https://` server address (plain `http://` only for this computer) | Fix the address |
| `SYNC-TLS` | TLS could not be set up | Report it |
| `SYNC-HTTP` | Server unreachable, timed out, or the connection broke | Check the address and network |
| `SYNC-UNAUTHORIZED` | Server refused this device's login | Sync again; join again if it stays |
| `SYNC-REVOKED` | The server reports this device as revoked | Join again from a device still in the vault |
| `SYNC-PEER` | Direct sync peer unreachable or answered badly | Check that the other device is unlocked with direct sync on |
| `SYNC-WATCH` | Folder watcher failed (background sync of a folder) | "Sync now" still works; report it |
| `SRV-<reason>` | The server's error: `INVALID`, `NOTFOUND`, `UNAUTHORIZED`, `FORBIDDEN`, `REVOKED`, `DIVERGED`, `JOINCONFLICT`, `REGISTRATION` (needs a registration token), `QUOTA`, `TOOLARGE`, `RATELIMITED`, `INTERNAL` | [server.md](server.md); ask the server's operator for `INTERNAL`, `QUOTA` |
| `HTTP-<status>` | The server answered an HTTP status without an rs-pass error (proxy, wrong address) | Check the address and any proxy in front of the server |
| `PROTO-FORMAT` | Malformed sync data | Report it; the folder or server copy may be damaged |
| `PROTO-SIGNATURE` | A device log or certificate failed its signature | Report it; someone may have changed the folder |
| `PROTO-ROLLBACK` | A device log is shorter than already seen | As `PROTO-SIGNATURE` |
| `PROTO-PRUNED` | The cursor predates the retained log | Sync using an authenticated checkpoint |
| `PROTO-FORK` | A device log diverges from the history already seen | As `PROTO-SIGNATURE` |
| `PROTO-ITEMMISMATCH` | Merge of states of different items | Report it |
| `PROTO-NEWER` | Sync data written by a newer rs-pass | Update rs-pass |
| `P2P-START` | Direct sync endpoint could not start (port, network) | Check the network; restart the app |
| `P2P-CONNECT` | Peer unreachable or the connection broke | Check that the other device is unlocked and on the same network or relay |
| `P2P-PROTOCOL` | Peer answered something the protocol does not allow | Update both devices |
| `P2P-PAIRING` | Offer expired, used, declined or the codes differed | Start a new offer |
| `P2P-PEER_CONTACT_REQUIRED` | The typed Direct offer needs its public routing contact | Use the full offer from the other device |
| `P2P-TIMEOUT` | Peer did not answer in time | Retry |
| `FILE-PARSE` | The import file is malformed or not in the chosen format | Export it again from the source app; pick the right format |
| `FILE-UNSUPPORTED` | A variant of the format rs-pass does not read (e.g. encrypted Bitwarden export) | Export it unencrypted from the source app |
| `FILE-NEEDPASSWORD` | The file needs its password | Enter it |
| `FILE-PASSWORD` | Wrong file password or key file | Retype |
| `FILE-KDF` | The file's key derivation cost is above the import limit | Lower it in the source app and export again |
| `CRYPTO-<reason>` | `DECRYPT` (wrong key or tampered data), `FORMAT`, `SECRETKEY` (not a Secret Key), `PUBKEY`, `SIGNATURE`, `RNG`, `KDF`, `ENCRYPT` | `SECRETKEY`: retype it from the Emergency Kit; others: report it |
| `MODEL-<reason>` | Item data unreadable: `DECODE`, `ENCODE`, `TIER`, `FIELD`, `FIELDTYPE` | Report it |
| `DB-<code>` | SQLite primary result code ([result codes](https://www.sqlite.org/rescode.html)): `DB-5` busy, `DB-8` read-only, `DB-11` corrupt, `DB-13` disk full | `5`: close other rs-pass processes; `11`: restore a backup |
| `IO-<reason>` | File system: `NOTFOUND`, `DENIED`, `EXISTS`, `FULL`, `READONLY`, `BUSY`, `TIMEOUT`, `INVALID`, or the OS error number | Check the file or folder, its permissions and free space |

## Local operation logs

| Code | Failure |
|---|---|
| `MOB-IMPORT-CXP-STATUS`, `MOB-IMPORT-CXP-LISTEN`, `MOB-IMPORT-CXP-RECEIVE` | Cannot check, listen for or claim an OS credential transfer |
| `MOB-EXPORT-CXP-PREPARE`, `MOB-EXPORT-CXP-SEND` | Cannot start the system destination picker or send the prepared transfer |
| `DESK-IMPORT-CXP-UNAVAILABLE`, `DESK-EXPORT-CXP-UNAVAILABLE` (also `MOB` on Android) | Credential Exchange is unavailable on this platform |
| `DESK-SSH-AGENT-START`, `DESK-SSH-AGENT-LISTEN`, `DESK-SSH-AGENT-REMOVE` | Automatic SSH agent startup, its listener or endpoint cleanup failed |
| `DESK-SSH-AGENT-CACHEWRITE`, `DESK-SSH-AGENT-CACHEREMOVE` | Cannot save or remove the SSH agent's public-key cache |
| `DESK-SETTINGS-QUICK-WINDOW`, `DESK-SETTINGS-QUICK-TRAY`, `DESK-SETTINGS-QUICK-SHORTCUT`, `DESK-SETTINGS-QUICK-PRESENT` | Cannot create or present Quick Access, install the tray icon, or register its shortcut |
| `DESK-SETTINGS-BRIDGE-START` | Cannot start the browser bridge |
| `DESK-SETTINGS-LOG-DATADIR`, `DESK-SETTINGS-LOG-FILE` (also `MOB`) | Cannot find the application data directory or open its log file |
| `MOB-SETTINGS-TLS-INIT` | Cannot initialize the Android platform TLS verifier |
| `HOST-CONNECT-DATADIR`, `HOST-CONNECT-CALLER`, `HOST-DEBUG-LOG-FILE` | Native host lacks a data directory, an accepted caller, or a writable log file |
| `HOST-CONNECT-BRIDGE-IO`, `HOST-CONNECT-BRIDGE-KEY`, `HOST-CONNECT-BRIDGE-RNG`, `HOST-CONNECT-BRIDGE-HANDSHAKE` | Native host I/O, authentication key, randomness or handshake failed |
| `HOST-CONNECT-BRIDGE-FRAME`, `HOST-CONNECT-BRIDGE-JSON`, `HOST-CONNECT-RELAY` | Native message frame, JSON encoding or relay failed |
| `CLI-MCP-BRIDGE-OFFLINE`, `CLI-MCP-BRIDGE-TIMEOUT`, `CLI-MCP-SESSION-OFFLINE` | Desktop bridge unavailable or timed out, or CLI unlock session unavailable |
| `CLI-MCP-BRIDGE-INVALID`, `CLI-MCP-TOOL-INVALID`, `CLI-MCP-TOOL-ENCODE`, `CLI-MCP-TOOL-EXEC` | Invalid bridge reply or tool input, response encoding failure, or command execution failure without a more specific cause |
| `CLI-MCP-TOOL-TIMEOUT` | The approved command exceeded the tool's timeout |

## App biometrics

OS status reaches the app message, app log and reviewed report as one code. Enabling biometric unlock uses `SETTINGS` instead of `UNLOCK`. A cancelled prompt has no failure code or failure log. Numeric statuses appear without their sign.

| Code | Meaning |
|---|---|
| `DESK-UNLOCK-KC-<status>`, `MOB-UNLOCK-KC-<status>` | macOS/iOS Keychain status, e.g. `KC-25308` when interaction is not allowed |
| `DESK-UNLOCK-WIN-<status>` | Windows HRESULT |
| `DESK-UNLOCK-HELLO-<status>` | Windows Hello `KeyCredentialStatus` |
| `DESK-UNLOCK-IO-<status>` | Reading, writing or deleting the local wrapped Windows key failed |
| `MOB-UNLOCK-BIO-<status>` | Android biometric prompt status |
| `MOB-UNLOCK-KC-<reason>`, `MOB-UNLOCK-KS-<reason>`, `MOB-UNLOCK-BIO-<reason>` | Native key store outcome without a numeric status: `INVALIDATED`, `NOTRECOGNIZED`, `OS` |

## Browser extension

`EXT-<step>-<cause>` appears with operational failures in the popup and passkey prompt. The extension report and desktop copy of its native-request history reconstruct the same code from fixed stored tokens. Locked and unpaired states have no failure code. Errors reading, clearing or copying diagnostics use `DEBUG` in the local UI; these operations are outside native-request history.

| Step | Operation |
|---|---|
| `CONNECT`, `PAIR` | Native host connection, desktop status/open, pairing |
| `SUGGEST`, `SEARCH`, `FILL`, `COPY`, `SYNC`, `GENERATE` | The matching operation; explicit HOTP consumption uses `COPY` |
| `PASSKEYLIST`, `PASSKEYCREATE`, `PASSKEYGET` | Listing, creating or signing with a passkey |
| `LOGINCHECK`, `LOGINSAVE` | Checking or saving a login |
| `DEBUG` | Reading, clearing or copying the local diagnostic report |

| Cause | Meaning |
|---|---|
| `BRIDGE-PAIRING`, `BRIDGE-TIMEOUT`, `BRIDGE-REAUTH` | Pairing denied, desktop timeout, master password confirmation required |
| `BRIDGE-INVALID`, `BRIDGE-OFFLINE`, `BRIDGE-FORBIDDEN` | Invalid request, desktop not running, operation forbidden |
| `HOST-MISSING`, `TAB-MISSING` | Native host missing, or no page to fill |
| `VAULT-URL`, `VAULT-NOTFOUND`, `VAULT-READONLY` | Site mismatch, item gone, read-only vault |
| `PASSKEY-EXISTS`, `APP` | Passkey already exists, or another operational failure |

## Server API

Every HTTP failure includes `X-Rs-Pass-Error-Code`; the request log and reviewed server report use the same code. The existing CBOR error and conflict head remain unchanged. Codes are `SRV-SYNC-SRV-<reason>` with `INVALID`, `NOTFOUND`, `UNAUTHORIZED`, `FORBIDDEN`, `REVOKED`, `DIVERGED`, `JOINCONFLICT`, `REGISTRATION`, `QUOTA`, `TOOLARGE`, `RATELIMITED` or `INTERNAL`. Actions: the `SRV-<reason>` row in the cause table above.

## Server commands

Operational failures exit 1 and print `rs-pass-server: <fixed message> [<code>]` on stderr. The structured log and reviewed report retain the same code. Usage errors exit 2 without a code. Parser, network and database descriptions are omitted because they can contain secrets or paths.

| Code | Meaning and action |
|---|---|
| `SRV-CONFIG-INVALID` | Configuration unreadable, unknown field or invalid value; check the TOML file and environment overrides |
| `SRV-CONFIG-TLS` | Set both `tls_cert` and `tls_key`, or neither |
| `SRV-SERVE-RUNTIME` | Async runtime unavailable; check process resources |
| `SRV-SERVE-LISTEN` | Cannot bind the listener; check its address, port and permissions |
| `SRV-SERVE-DB` | Database open or migration failed; check database configuration, backend support, permissions and schema |
| `SRV-SERVE-TLS` | TLS certificate or key unreadable, invalid or mismatched; check the PEM files |
| `SRV-SERVE-IO` | Server listener failed; restart and check process resources |
| `SRV-HEALTHCHECK-CLIENT` | Local HTTP client could not start; check process resources |
| `SRV-HEALTHCHECK-HTTP` | Local server unreachable, timed out or TLS handshake failed; check the server process and listener |
| `SRV-HEALTHCHECK-HTTP-<status>` | Local health endpoint returned a non-success HTTP status |
| `SRV-DEBUG-RUNTIME` | Report runtime unavailable; check process resources |
| `SRV-DEBUG-REPORT-PRINT` | Cannot print the report; check stdout |
| `SRV-DEBUG-REPORT-CREATE` | Cannot create the report; use a new file in a writable directory |
| `SRV-DEBUG-REPORT-WRITE` | Cannot write the report; check permissions and free space |

## Mobile autofill

Operational failures carry the same code in the provider UI, OS log and diagnostic report. Localized messages remain; arbitrary FFI or OS error descriptions are never appended. Cancelled authentication and normal empty suggestions have no failure code. Codes remain available when the private failure store is unavailable. Best-effort iOS index refresh failures enter only the log and report; Android fill and password-save refresh failures retain their code in the failure UI. A passkey already saved on Android returns a successful registration even if index refresh fails; that refresh failure enters the log and report.

| Code | Meaning |
|---|---|
| `IOS-OPEN-GROUP` | App Group container unavailable (signing, entitlement) |
| `IOS-OPEN-FFI-<error>`, `AND-OPEN-FFI-<error>` | Vault files unreadable |
| `IOS-SUGGEST-FFI-<error>`, `AND-SUGGEST-FFI-<error>` | Listing logins, passkeys or one-time codes, or refreshing the locked index failed |
| `IOS-UNLOCK-KC-<status>` | Keychain refused the biometric key; status without its sign, e.g. `KC-25308` (`errSecInteractionNotAllowed`, after 3 s of retries) |
| `IOS-UNLOCK-KC-NOTRECOGNIZED` | Face ID did not recognize the user; counts toward the app's limit |
| `IOS-UNLOCK-KC-INVALIDATED` | Biometric key invalidated; unlock in the app with the master password |
| `AND-UNLOCK-KS-<error>` | Android Keystore failed |
| `AND-UNLOCK-BIO-<error>` | Android biometric unlock failed; numeric OS status when available |
| `IOS-UNLOCK-FFI-<error>`, `AND-UNLOCK-FFI-<error>` | Opening the vaults with a biometric key or master password failed |
| `IOS-FILL-FFI-<error>`, `AND-FILL-FFI-<error>` | Returning a picked password, passkey signature or code failed |
| `IOS-SAVE-FFI-<error>`, `AND-SAVE-FFI-<error>` | Checking or saving a login failed |
| `IOS-PASSKEY-FFI-<error>`, `AND-PASSKEY-FFI-<error>` | Finding a destination for a passkey, creating it or upgrading a login failed |

Fixed reasons: `WRONGKEY` (wrong key or tampered key file), `NOTFOUND`, `NOMATCH` (item does not match the site), `INVALID` (invalid input or failed verification), `STORAGE`, `INVALIDATED`, `NOTRECOGNIZED`, `OS` (no numeric status), `OTHER`. A numeric OS status replaces `OS` when available. No code contains user data.
