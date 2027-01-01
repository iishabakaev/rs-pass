# Vault activity and travel mode

## Activity

In **Settings → Vaults**, open **Activity** for a vault you own. In the CLI, use
`rs-pass --vault Work vault activity` (add `--json` for structured output).
The latest 200 entries show time, action, source, item ID and reporting device.
In a shared vault, owners can also see received activity from current members.
The member safety number and device ID come from the verified certificate.
The action and its time are what the reporting client recorded. Other members
can send their own activity, including viewers, and cannot inspect the log.

The log records these successful actions:

- App: single-item creation, editing, trash, restoration, permanent deletion,
  revision restore, note display, and explicit reveal or copy.
- CLI: `add`, `duplicate`, `edit`, `rm`, `restore`, `purge`, `history restore`,
  `get` with `--field`, `--reveal` or `--copy`, and codes from stored items
  supplied by `totp` or `hotp`.
- Browser extension: password fills, passkey sign-in, credential copies, and
  saving or updating a login.
- Mobile autofill records one fill when it releases a selected username,
  password, passkey assertion or one-time code to the provider. This includes
  QuickType codes and confirmed standalone and custom counter codes. The
  event does not establish that the OS delivered the result or a sign-in
  succeeded. Only the selected login enters recent password fills. Saving
  or updating a login records a creation or edit. Cancelling before release
  or saving an already stored pair adds no event.

Mobile providers recheck the selected account, login name and destination
at delivery. A password change alone allows filling the current password.
A login without a password can supply a name or passkey separately. Only
a matching password fill can authorize an automatic passkey upgrade.
Counter codes require the current device's authority. A password update
applies to the reviewed login version. A different intervening password
requires another review, while an unrelated note edit is preserved.

Entries omit field values, field names, item titles, usernames, URLs, IPs and
search text. Passive search and suggestions, sync, service or agent access,
and other operations leave no entries. The [server access audit](machine-secrets.md)
covers machine reads. Full vault backups include the encrypted local history.
History is best effort if storage cannot record an event.

A reporting device retains its latest 200 actions while offline. Sync sends
this bounded history separately from items over folder, relay, and Direct sync. Each
reporter sends to its configured destinations.
Older clients continue syncing items and contribute activity only after they
upgrade. The current owners can see the retained history once a reporting
device syncs with the updated owner list. Reports authenticated by a removed
member or revoked device disappear from the current view. Copies received and
decrypted while someone had owner access can survive a later role change.

## Travel mode

In **Settings → Vaults → Travel mode**, select vaults to hide and confirm with
your master password. You can select Personal, even when it is your only vault.
The app locks when travel mode changes. To restore access, unlock the account,
return to Travel mode and confirm with your master password again. Unlocking
the account for recovery does not open items in a hidden Personal vault.

The CLI uses the same local profile. Use `rs-pass vault travel enable Work Family`
to select vaults, `rs-pass vault travel status` to check whether travel mode is
active, and `rs-pass vault travel disable` to recover. Enable and disable require
fresh Personal vault credentials, including its Secret Key from the usual CLI
source. CLI name and ID selection, vault listings, searches, sync and credential
providers omit the selected vaults until recovery.

Mobile autofill identifies Personal by its file. If it is unavailable,
saving a login or passkey requires an explicit writable destination, even
when only one shared vault remains. Archived vaults remain readable.
After unlock, the vault name and available site help distinguish similar
choices. These labels add no fields to the locked index. Replacing or
removing Personal invalidates the provider's previous account and picks.

Travel mode applies to this installation only. It preserves the original vault
files and pending changes. Device storage, independent backups and other
installations retain their copies. Travel mode provides app-level concealment
against normal use of this installation. Anyone with access to the filesystem
can discover the encrypted files and their local metadata. It does not erase
disk data or revoke someone's access on a different device.
