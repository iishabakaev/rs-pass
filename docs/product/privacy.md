# Privacy policy

Applies to the rs-pass apps (macOS, Windows, Linux, iOS and Android), CLI and browser extension. Effective 2026-12-29.

## What we collect

Nothing. rs-pass has no account with us, no analytics, no telemetry, no ads, no tracking. We run no server that receives your data.

## Your vault

Vault item contents are encrypted on your device with your master password and Secret Key before they are written or synced ([crypto](../tech/crypto.md)). Neither we nor the sync server or shared-folder provider can read those contents. Those providers can read signed synchronization metadata, including opaque identifiers, public keys, device certificates and their names and platforms. A service account's creation name is its device-certificate name.

## Network requests the app makes

The requests below depend on the features you use. Android site verification and member lookup work independently of website icons and password breach checks.

- When you enable [sync](sync.md), your chosen transport carries encrypted item contents and signed synchronization metadata. Your sync server sees connection IP addresses and request timing. Its [access log](machine-secrets.md#reads-and-access-auditing) records downloads of nonempty batches of changes. Owners can see the reader, items, time and IP address. Opening a cached item creates no separate entry.
  - Shared folder: your folder service (for example iCloud Drive), under that provider's privacy policy.
  - Sync server: the server you or your organization run ([server.md](server.md)). Its operator controls retention of logs, audit records and backups. Deleting the server copy removes the live vault and its audit records. Copies on devices and in existing backups can remain.
  - Direct sync: straight to your paired devices; through a relay when no direct path exists, your own or, only if you enable it, a public one, which sees encrypted traffic and IP addresses.
- **Android site verification.** When a native app requests a passkey for a website, rs-pass checks whether the site authorizes the app. It requests `/.well-known/assetlinks.json` over HTTPS from the relying party's domain. For web forms in an app without a trusted browser signature, Autofill can check both the registrable domain and the exact host. Digital Asset Links lists can refer to more HTTPS lists on other hosts through `include`. Each host contacted sees the requested URL, IP address and timing. rs-pass checks the app package and signing certificates locally. It sends no vault contents, passwords, passkeys, cookies or authorization credentials in these requests.
- **Member search.** Opening Sharing can check whether the vault's configured sync server offers an account directory. This check sends no email address. Only when you select **Look up member** or use `vault share --email` does a compatible server receive the exact address to find a member key. It can associate the lookup with your signed-in device, IP address and request time. Typing an address or using a member key alone sends no email to the directory. Neither self-hosted mode provides a directory. [Invitations](sharing.md#invite)
- Breach check, off by default: sends the first 5 characters of a password's SHA-1 hash to Have I Been Pwned (`api.pwnedpasswords.com`); never the password, its full hash or your account details ([health.md](health.md)).
- Website icons, off by default: rs-pass requests a website’s own `favicon.ico` when needed and may follow up to two same-site redirects. These requests disclose your IP address and send no cookies ([desktop.md](desktop.md) § Settings).

## Stores and beta testing

When you install from the App Store, Google Play or TestFlight, the store handles purchase and install data under its own privacy policy. In TestFlight, crash reports and feedback reach us only if you send them, through Apple.

## Diagnostics

Logs stay on your device. A diagnostic report leaves it only when you save it and send it yourself ([diagnostics.md](diagnostics.md)).

## Changes and contact

Policy changes are recorded here with an effective date. For general questions, see [Support](../../.github/SUPPORT.md). Use the [private reporting instructions](../../SECURITY.md) for security issues. Never post account or vault data in a public issue.
