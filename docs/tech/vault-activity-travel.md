# Vault activity and device-local travel policy

Human entry points attach an action and item ID at the point of credential use
or mutation. The encrypted event history uses the vault's KEK-wrapped local
storage. A shared vault publishes one independently signed snapshot per
reporting device. Each snapshot contains the latest 200 local entries, sealed
with a fresh data key under the existing AEAD. Existing HPKE wraps that key to
the exact current owner keys. A separate domain label binds the vault, device,
and audience. The reporting device signs the complete envelope using its
existing certified device key.

The authenticated membership fold supplies the actor and audience. Unlike
item writes, reporting accepts active viewers. Recipients recheck current
membership and device revocation before accepting or displaying events.
Ownership or key changes require reporters to encrypt a fresh snapshot to the
new owners. A newly entitled owner can receive retained earlier entries when
the reporter next sends them. Previously decrypted copies cannot be recalled.

Only one snapshot per reporting device is retained. Versions are monotonic
per device and the accepted history replaces the older snapshot. Retries with
the same bytes are idempotent. Receivers pin the highest accepted version per
reporting device. Lower versions cannot replace accepted versions. Delivery
depends on the transport and reporter.
A receiver cannot prove that an offline or compromised reporter submitted
every action.
Folder sync uses a separate `<device>.activity` file, the relay an additive
authenticated endpoint and table, and Direct sync a separate request. Old
readers ignore these files or decline the optional request. Existing item log
frames, checkpoints, and their retention rules are independent. Server access
logging remains a separate protocol. Relay migration 0014 adds a table in
SQLite and PostgreSQL without rewriting existing sync data. A migrated SQLite
relay requires a server build that recognizes schema version 0014.

Travel selection is committed as one device-local change in the Personal vault.
The policy applies to Personal and registered sibling files in the same
installation, including paths reached through symlinks. Managed file opening
and discovery consult the same selection. When Personal is hidden, the app
authenticates the account header and skips loading its item index. The recovery
command checks the password and opens no item records. Account and provider operations recheck selection
before using their in-memory vaults. App changes lock the account and invalidate
credential caches. In-flight operations can finish with data they already
obtained before the change.

The original encrypted data, unsynced records and sync state stay in place.
Rekey requires ending travel mode so its password/key change covers every
registered vault. On recovery, the next unlock opens the files as usual.
Raw files, independent backups and a user who can modify the local policy are
outside the app-level boundary. See [product behavior](../product/vault-activity-travel.md).

## App session and pending actions

The main window and Quick Access share one open account. Password and biometric
unlock take the generation before waiting for a key. Only the first result for
an unchanged, empty slot can install the account, update the unlock policy and
start services. Lock invalidates outstanding attempts even when the slot is
empty. The main lock screen checks the backend again on focus. The first-run
Emergency Kit stays on screen until the user finishes setup.

The desktop watcher treats a long pause as sleep. On phones, elapsed time
counts toward the configured [inactivity and background deadlines](../product/mobile.md#security).
Travel policy changes still lock the session when both timers are off.

Lock discards picked import data and any verification-code setup already
shown. An unseen setup can wait for the same account. Its ten minutes start
at receipt on iOS, including cold launch and suspension. Each link has its
own ID so an earlier expiry cannot clear a replacement. Reset and account
replacement also discard unseen links and pending credential exchanges.

After unlock, iOS replaces QuickType suggestions from current visible logins.
A passkey carries its relying party, credential ID, user name and user handle
with the same vault/item reference used by the provider. These extra fields
are read while unlocked and do not extend the locked index. Credential
exchange exports the latest active passkeys after the system picker returns.
