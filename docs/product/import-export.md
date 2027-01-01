# Import and export

Crate `import-export`: pure conversion, bytes in, items + warnings out. Items get fresh IDs in the target vault. Warnings name the entry (title or `#position`) and never contain secret values; neither do errors. Each warning is a typed `WarningKind`: the CLI prints its English text, the desktop UI translates it by `code` with `detail` (type name, label, RP ID or reason) filled in.

## Import

| Format | Input | Status |
|---|---|---|
| Bitwarden JSON | unencrypted `.json` export | done; encrypted export rejected (re-export unencrypted) |
| Bitwarden CSV | `.csv` (`login_*` columns) | done |
| KeePass | KDBX 4 and older KDBX 3 or KDB files the parser supports, with a master password and/or key file | done |
| 1Password | `.1pux` (zip, `export.data` capped at 256 MiB) | done |
| Chrome / Firefox / Apple Passwords | `.csv` | done |
| rs-pass CSV | output of CSV export | done |
| rs-pass encrypted | output of encrypted export, export password | done |
| CXF | FIDO Credential Exchange Format 1.0 JSON (unencrypted; e.g. from Bitwarden, or `rs-pass export --format cxf`) | done |

Into the vault (`Vault::import`): all items of a file in one transaction, all or none. Each gets a fresh id; `created`, `modified` and trash state come from the source. Duplicates of existing items are not detected.

`detect(file_name, bytes)` guesses the format: KDBX / `RSPX` / zip signatures, JSON with `exporterRpId` (CXF) or `items` (Bitwarden), CSV header names.

For a legacy `.kdb` file, select KeePass explicitly. In the CLI, pass `--format keepass`.

### Mapping

- Folders, KeePass groups (one tag per path segment below root), 1Password vault names and tags → `tags[]`; 1Password archived → tag `archived`; KeePass recycle bin → trash (`deleted_at` = import time).
- OTP: valid HOTP URIs retain their counter without consumption ([HOTP](item-types.md#hotp)). TOTP in any notation (`otpauth://`, bare base32, `steam://`, KeePass `TOTP Seed`/`TOTP Settings`) → `otpauth://` URI in `login.totp`; unparseable values: Bitwarden/CSV skip with warning, KeePass keeps as hidden custom field.
- KeePass named attachments stay on the login within the [item file limits](item-types.md#attachments). A skipped file produces a warning. The KeeAgent import reads both the XML string field and the UTF-16LE settings attachment. It can recover supported OpenSSH and PuTTY keys. [SSH key mapping](ssh.md#keys)
- Password history (Bitwarden, KeePass entry history, 1Password) → `login.password_history`. KeePass entry creation, modification and history timestamps retain their UTC times at the source's second precision.
- Unmapped fields → `custom[]`: hidden if the source marks them secret (Bitwarden hidden, KeePass protected, 1Password concealed); CSV `fields` column → hidden; unknown CSV columns → text.
- 1PUX wireless routers map the network name, wireless security and network password to a Wi-Fi item. Other router fields retain their labels and concealment.
- 1PUX passports and driver licenses import as identity documents. Document numbers are concealed, and other template fields are retained as custom fields.
- 1PUX API credentials map the credential to the concealed API key, hostname to host, and expiry to a date. Website URLs and remaining template fields become custom fields.
- 1PUX software licenses and bank accounts import into their dedicated types. The bank account number, IBAN, telephone PIN and license key are concealed. Remaining fields keep their original labels and concealed status.
- Bitwarden: login, secure note, card, identity (SSN, passport, license → hidden custom fields), SSH key. URL match, per URL: default/base domain → domain, host → host, starts-with → starts-with, exact → exact, regex → regex, never → never; an unknown type → domain (warning). 1Password, KeePass, browser CSVs and CSV: no rules in the source, every URL → domain.
- Bitwarden passkeys (`login.fido2Credentials`) → `login.passkeys`. Credential id as Bitwarden reads it: a GUID (passkeys created in Bitwarden) → its 16 bytes, `b64.<base64url>` (passkeys Bitwarden imported) → the decoded bytes. `keyValue` (PKCS#8) and `userHandle` in base64url or base64; no `userHandle` → empty. `counter` kept (CXF resets it), `discoverable` = `"true"`, `created` = `creationDate` or the item's creation; `rpName` dropped. Warning and skipped, login kept: unsupported key type or a mismatch between the declared algorithm/curve and PKCS#8 key (supported pairs: `ECDSA`/`P-256`, `EdDSA`/`Ed25519`), no RP ID, unreadable user handle, or a credential id in neither form.
- 1Password logins and passwords import as logins. Credit cards, identities, secure notes and SSH keys import into their corresponding types. A software license keeps its original title. The 1PUX format has no separate product name. Unmapped supported fields keep their labels, sections and concealed status. Documents are skipped. Other categories become notes with custom fields and a warning.
- Browser CSV: title falls back to the URL host; Firefox `timeCreated` / `timePasswordChanged` → created / modified.

### Not imported (warning per item)

Attachments from formats other than KeePass and rs-pass encrypted export, Bitwarden linked fields, and 1Password documents.

### Credential exchange between apps

On iOS and iPadOS 26 or later, rs-pass can receive and send passkeys through the system’s FIDO Credential Exchange flow. Both apps must support credential exchange. The system identifies the apps and transfers the credentials directly without creating an export file.

- **Receive:** In the source app, start an app-to-app export and select rs-pass. Unlock rs-pass if prompted. Under **Import**, choose **Receive credentials**, select a writable vault, then preview and import. The [CXF mapping](#cxf) and [duplicate handling](#preview-and-duplicates) apply to what the source sends. If the transfer expires or rs-pass locks after receiving the data, restart the transfer from the source app.
- **Send:** Under **Import**, choose **Send passkeys**. Select the vault and either one login or all its logins with passkeys. Enter the master password and choose the destination in the system sheet. Only passkeys and their login metadata are sent. Passwords, verification codes, notes, and other secrets stay in rs-pass. Passkeys with a nonzero signature counter are skipped and reported. The source credentials remain in the vault.

Android app-to-app credential exchange is pending verification of redistribution rights for the provider transport. Desktop and CLI support CXF files. [Android provider transport](../tech/mobile.md#android-provider-transport-distribution)

### CXF

All accounts of the file are imported. rs-pass accepts major version 1. Each CXF item becomes one item. Its credentials determine the kind in the order below.

| Kind | Chosen when the item has | Mapping |
|---|---|---|
| Login | `basic-auth`, `passkey`, `generated-password`, or scope URLs without an API key, Wi-Fi network or identity document | first `basic-auth` → username, password; scope URLs → `urls` (domain match), Android apps → `androidapp://<package>` URLs (exact); first `totp` → `login.totp`; every `passkey` → `login.passkeys`; `generated-password` → password when there is no `basic-auth` |
| API credential | `api-key` | Key, URL and expiry map to `key`, `host` and `expires`. The second secret travels as a concealed field in the rs-pass API section. Username, key type and valid-from date are kept as custom fields. |
| Wi-Fi network | `wifi` | SSID, passphrase, network security and hidden status. Export normalizes known security names to their CXF spelling. |
| Card | `credit-card` | number, `fullName` → holder, `cardType` → brand, `verificationNumber` → CVV, PIN, expiry `YYYY-MM` → `MM/YYYY`; `validFrom` → custom field |
| Identity document | `passport`, `drivers-license`, or `identity-document` | Document type, document number, issuing authority, and issue and expiry dates. CXF carries numbers as text. rs-pass conceals them on import. Additional holder and country details go to custom fields. |
| Identity | `person-name`, `address`, or a `custom-fields` credential labelled `Identity` | `person-name`: title, given → first, `given2` → middle, surname → last, other name parts → custom fields; first `address` → address (`territory` → region), `tel` → phone; `Identity` fields `Email`, `Company`, `Birth date` → identity fields |
| SSH key | `ssh-key` | PKCS#8 → OpenSSH PEM, public key and fingerprint recomputed; Ed25519 and ECDSA P-256/384/521 (ECDSA needs the public point in the key); comment kept; dates and source → custom fields |
| TOTP | `totp` | secret, algorithm (SHA-1/256/512), digits (6–8), period → `otpauth://totp` URI |
| Note | anything else | first `note` → body |

Everything else of the item:

- First `note` not used as body → `notes`; further notes → custom text fields.
- `custom-fields` → custom fields, label → section; concealed → hidden, email, date, other types → text; a field of unknown type or with an unreadable value → text (warning) instead of failing the file.
- Unused credentials of other types (`wifi`, `api-key`, documents, a second card or address, ...) → custom fields, one section per credential type, concealed values hidden; further `totp` → custom TOTP fields.
- Collections → tags (one per path segment), plus item `tags`; `favorite`, `creationAt` / `modifiedAt` (seconds). Use `YYYY-MM-DD` for calendar dates. The parser may normalize nonstandard date strings it can read.
- Scope URLs of non-login items → custom URL fields; `subtitle` → custom field unless it repeats the title or username.
- Passkeys: P-256 and Ed25519 PKCS#8 keys, signature counter set to 0 as CXF requires, discoverable, `created` = the item's `creationAt`.
- Warning and dropped: `file` (attachments), `item-reference`, unknown credential types without fields (with fields: imported as custom fields, still warned), TOTP with an unknown algorithm or unsupported digits, unsupported passkey algorithms, passkey extension data (PRF/hmac-secret, credBlob, largeBlob), RSA/DSA or unreadable SSH keys (item kept as a note), item extensions (sharing).


## Preview and duplicates

Before writing anything, `Vault::import_preview` reports the file's item count per type, how many arrive in trash, and duplicates of an active item of the vault or an earlier entry of the file:

- logins whose first site (web host without `www.`, or Android package) and username (case-insensitive) match;
- items of any type identical to one (§ Identical items).

`Vault::import_new` imports without those duplicates, but keeps the passkeys of skipped logins: each new one (credential id neither in the vault, trash included, nor earlier in the file) goes to the login the duplicate matches, so a login imported before without passkeys gets them on a second import. A login of the vault gets them as a normal edit (new version, synced; the version before stays in its history); a duplicate of an earlier entry of the file hands them to that entry before it is imported. Duplicates in trash bring none. All in one transaction with the import; a vault you can only read fails the import when a login there would get passkeys. The preview counts these passkeys. CLI: `import --dry-run` (unlocks, changes nothing) and `import --skip-duplicates`; desktop, iOS and Android ([mobile.md](mobile.md) § Import): "Choose file…" (desktop also: drop a file on the window, which opens Import & export with it) → format and file password → "Preview" (counts per type, trash, duplicates by title; "twice in the file" for an earlier entry) → "Import", with "Skip duplicates" checked when there are any (`import_preview`, `import_run_new`); the result names how many duplicates were skipped; preview and result also count the passkeys of skipped duplicates added to the logins they duplicate.

Preview describes a snapshot. When skipping duplicates, the import checks matches and credential IDs again under the write lock. A login in trash or with a different site or username no longer receives keys for its old identity. The result counts what was committed, so it can differ from the preview.

### Identical items

Two items are identical when they have the same type, title and every field and secret value: notes, custom fields (label, kind, value, section, in order), URLs with their match rules, password, one-time code, card, identity, SSH, age and OpenBao fields. Not compared: ids, created and modified times, trash state, tags, favorite, a login's passkeys, password history, dismissed health findings and "hide while locked", a card's dismissed findings and billing-address link (an item id, different per import). So a file imported twice is found again even after tags were added or an item starred. Items of different vaults are never duplicates of each other.

The comparison runs in the unlocked core: items sharing type and title are decrypted and their fields compared in memory; nothing about it (no plaintext, no hash) is stored, logged or sent to the UI. Duplicates already in a vault: [health.md](health.md) § Duplicate items.
## Export

Covers all items outside trash (`Vault::export`). The item list and contents come from the same verified snapshot, including additions and restores committed by other sessions before export. Mobile credential exchange uses the same snapshot for eligible passkeys. The CLI and desktop create files with mode 0600 and never overwrite them.

- **CSV** (`export_csv`): columns `type,title,username,password,urls,totp,notes,tags,favorite,fields`; multi-value cells newline-separated. Non-login types write their fields as `label: value` lines in `fields`. Unencrypted: every secret in clear; UI must warn. Lossy: URL match rules, custom field kinds, timestamps, history; re-import turns non-login, non-note types into notes.
- **CXF** (`export_cxf`): CXF 1.0 JSON, one account, `exporterRpId` `rs-pass.dev`. Unencrypted: every secret and passkey private key in clear; UI must warn as for CSV. Each kind maps back as in the import table, so a re-import gives the same items (custom field ids aside). Returns a warning per item part CXF cannot hold:
  - passkeys whose signature counter is above 0 are left out (CXF forbids exporting them). rs-pass keeps the counter at 0 (`docs/tech/crypto.md` § Passkeys), so only passkeys imported from elsewhere with a counter can be affected;
  - URL match rules of web URLs (all come back as domain; `androidapp://` URLs go to the scope's Android apps), password history, card billing-address link, SSH host patterns and passphrase (the key is written decrypted);
  - SSH keys other than Ed25519/ECDSA, encrypted without a stored passphrase, or encrypted with more than 1024 bcrypt-pbkdf rounds: item left out;
  - non-TOTP codes (Steam, HOTP): written as a concealed `TOTP` custom field;
  - age keys, OpenBao credentials, bank accounts, software licenses and crypto wallets: written as concealed custom fields with a warning (come back as notes);
  - custom field kinds URL, phone, TOTP: written as text / concealed text.

  Not warned, by design: timestamps lose milliseconds; passkey `created` and `discoverable` are not carried (on import: item creation time, discoverable).
- **Encrypted native** (`export_native`): all fields of all items, CBOR, sealed with a key from the export password alone (no Secret Key), so it opens on any install. Construction: `docs/tech/crypto.md` § Encrypted export. Files with key-derivation parameters other than the v1 set are refused before key derivation.

## Limitations

- Parsers copy secrets through `serde`/`csv` buffers (CXF also through the `credential-exchange-format` types and `serde_json` values, on import and export); owned secret strings and output files are zeroized, intermediate parser buffers are not.
- KeePass files carry their own KDF parameters. The header is read before key derivation and the file is refused above: Argon2 memory 1 GiB, Argon2 memory × iterations 16 GiB, Argon2 parallelism 256, AES-KDF 500 million rounds (KDBX 3/4 and KDB). Every header entry counts, including repeated ones. Lower the cost in KeePass and re-export if a real file is refused.
- JSON and CSV files (Bitwarden, CXF, browser and rs-pass CSV) above 64 MiB are refused before parsing.
- Native encrypted exports include attachment names and bytes. CSV and standalone CXF JSON exports omit file data and report a warning for every affected item. Item history stays in vault backups.
