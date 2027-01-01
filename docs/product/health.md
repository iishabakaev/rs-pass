# Health report

Crate `health`. Runs locally over unlocked items; findings are item IDs only.

| Finding | Rule |
|---|---|
| Weak | zxcvbn score below 3 (of 4); item title, username and URLs count as guessable inputs |
| Reused | two or more active logins with the same password; grouped by HMAC-SHA256 under a random per-run key, so no password copy or reusable fingerprint is kept |
| Old | current password unchanged for more than 365 days (set at its latest password-history entry, else item creation) |
| Missing 2FA | login without TOTP whose URL host (or a parent domain) is on the bundled list of sites offering TOTP |
| Passkey upgrade | active password login at a supported HTTPS site, with no matching passkey on the login or on a separate login for the same username and vault |
| Breached | opt-in online check, below |
| Plain HTTP | login with a URL starting `http://` (not `regex` or `never` rules): the password crosses the network unencrypted |
| Card expired / expiring | card expiry (`MM/YYYY`, `MM/YY`, `YYYY-MM`) past, or within 60 days (`card_expiring_days`) |

Trashed items are skipped. Thresholds are options (`weak_below`, `old_after_days`, `card_expiring_days`).

## Dismissing

A finding can be dismissed per item (`Vault::dismiss_finding`, undone by `restore_finding`). The dismissal is stored in the login or card itself (`dismissed[]`: finding, time), so it is encrypted and syncs like any edit. Password findings (weak, reused, old, breached) come back when the password changes after the dismissal; the others stay dismissed until restored. A reused group stays while one member is not dismissed.

App: weak logins show their score by name (Very weak, Weak, Fair), as the strength meter does. "Dismiss" and "Restore" are available for items in writable vaults. Read-only and archived vault findings remain visible. A toast offers Undo after dismissal. "Restore dismissed (n)" lists hidden findings and shows any error when restoring one. Summary tiles count weak, reused, old, missing 2FA, plain-HTTP logins and cards to renew (expired or expiring).

CLI: `rs-pass health` lists the findings that are not dismissed for the `--vault` vault, one row per item and finding ([cli.md](cli.md)); dismissing stays in the app.

## Duplicate items

Items identical to another active item of the same vault (definition: [import-export.md](import-export.md) § Identical items; any type, not only logins), e.g. after importing a file twice. `Vault::duplicate_groups` lists the groups, each newest-modified first (ties by id); `Vault::merge_duplicates` resolves listed groups in one transaction per vault:

- the newest item stays and takes over the tags, favorite, "hide while locked" and passkeys (by credential id) of the others, as one edit (its version before stays in history);
- the others go to trash as a normal trash move: synced, restorable for 30 days, Undo in the app restores them. Their own content and passkeys stay as they were;
- items trashed or changed since the listing are left alone (the group is checked again first); a vault you can only read is skipped and counted.

App: Password health (desktop rail, phone Health tab) shows "Duplicate items" while there are any: per group the kept item (type icon, title, vault with several vaults, number of copies) with "Keep newest, trash the rest"; "Clean up all…" asks first, naming how many items go to trash and that they can be restored from Trash for 30 days. A toast offers Undo. Groups of read-only vaults are marked and left as they are (`item_duplicates`, `item_duplicates_resolve`). The CLI has no command for it.

## Breached passwords (opt-in)

- HIBP Pwned Passwords range API with k-anonymity: only the first 5 hex characters of the password's SHA-1 are sent; `Add-Padding: true` hides how many matches came back. One request per distinct prefix.
- Off by default (cargo feature `hibp`, plus a user setting). Offline or failing service gives an error, never a partial "all clear".
- Desktop: feature on; per-device opt-in switch on the health page (`desktop.json`, not synced); the check runs only on an explicit button press.
- CLI: feature on; the check runs only with `rs-pass health --hibp`.
- Requests go to `api.pwnedpasswords.com` over HTTPS (rustls); no API key, no account data.

## Passkey upgrades

Open a suggested login from Password health, visit its site, and add a passkey in account security settings. The site controls registration. Checks run offline. The CLI lists the same suggestions as `passkey_upgrade` in `rs-pass health --json`.

The bundled Passkey Directory snapshot covers passwordless sign-in. Matching uses an exact domain or its standard `www` form, plus Google's account sign-in host. A bare hostname assumes HTTPS. Plain HTTP, custom ports, URLs with embedded credentials, regex and never-match rules are skipped. A separate passkey for the same account counts only within the same vault. Dismiss and Restore are available in the app. The dismissal syncs in an optional login field. Older clients can read the login and may clear this preference when editing it. [Directory and data license](../../THIRD_PARTY_NOTICES.md#passkey-directory) · [Google Account passkeys](https://support.google.com/accounts/answer/13548313)

## 2FA site list

- Bundled from [2fa.directory](https://2fa.directory) (`api.2fa.directory/v3/totp.json`, MIT, `THIRD_PARTY_NOTICES.md`): domains whose entry lists `totp`. Refreshed by hand per release.
- Parent domains count (`gist.github.com` matches via `github.com`); public suffixes are approximated (`co.uk`, `com.au` style), no Public Suffix List.
