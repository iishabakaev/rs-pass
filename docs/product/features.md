# Features

rs-pass stores encrypted vaults locally. The CLI, desktop and mobile apps use the same vault format. The browser extension connects to the desktop app. The [roadmap](roadmap.md) tracks remaining work.

## Vaults and items

| Capability | Available behavior |
| --- | --- |
| Account and recovery | Unlock the account's vaults with a master password and Secret Key. The Emergency Kit records the Secret Key. The desktop and CLI can require a USB YubiKey with the master password. [First run](guide/first-run.md) · [Hardware key](hardware-key.md) |
| Item management | Create and edit logins, notes, cards, identities, OTPs, SSH and age keys, OpenBao credentials, bank accounts, software licenses, crypto wallets, API credentials, Wi-Fi networks and identity documents. Search locally, organize with tags and favorites, restore from trash or item history, and add custom fields and supported files. Share a supported Wi-Fi network through a join QR. [Item types](item-types.md) · [Item guide](guide/items.md) |
| Passwords and one-time codes | Generate random passwords and EFF passphrases. Keep up to 50 accepted generator results in encrypted, device-local history. Use TOTP and Steam codes. Generate HOTP explicitly from login, standalone and custom fields and hand off counter authority between devices. The mobile item editor reads provisioning QR codes with the camera. [Desktop](desktop.md) · [HOTP](item-types.md#hotp) |
| Password health | Check weak, reused and old passwords, missing 2FA, eligible passkey upgrades and duplicate items. The optional breach check queries HIBP by hash prefix. [Health report](health.md) |
| Import, export and backup | Import Bitwarden, 1Password, KeePass, browser CSV and CXF. Supported KeePass imports retain named files and can recover KeeAgent keys. Export encrypted native files, CSV and CXF from the desktop or CLI. Restore encrypted vault backups. [Formats and platform support](import-export.md) · [Backup guide](guide/backup.md) |
| Sync and sharing | Use a shared folder, a self-hosted server and Direct peers at the same time. Direct offers support typed pairing codes and pairing eligible account vaults together. Share with roles and signed invitations. Revoke devices and rotate keys. Owners of server-attached vaults can issue expiring links to encrypted item snapshots and give a verified contact delayed emergency access. [Sync](sync.md) · [Sharing](sharing.md) |
| Vault activity and travel mode | Owners can inspect signed shared-vault activity. Travel mode hides selected vaults on this device. [Activity and travel mode](vault-activity-travel.md) |

## Apps and autofill

| Surface | Available behavior |
| --- | --- |
| Desktop | Multi-vault editing, Quick Access over full-screen macOS apps, SSH agent with optional Touch ID or Windows Hello approval, clipboard clearing, automatic locking, optional biometric unlock and opt-in encrypted website icons. [Desktop app](desktop.md) · [SSH](ssh.md) |
| Browser | Search, copy, fill and save logins in supported desktop browsers. Paired extensions can offer matching logins while locked after the first app unlock. Supported desktop browsers offer conditional passkeys and can fill or save in supported embedded frames. Safari on iPhone and iPad uses the on-device vault. [Browser extension](browser-extension.md) |
| iOS and Android | Edit vaults, import files and sync through a server or Direct, including via QR entry. iOS supports iCloud Drive and LAN discovery with the multicast entitlement. Android supports shared folders through the system picker. Native providers fill passwords and supported passkeys and can generate built-in, standalone and custom HOTP with confirmation. iOS offers eligible time codes in QuickType, respects site password rules in generated suggestions and supports automatic passkey upgrades. Authorized Android apps can use passkeys through Digital Asset Links. A managed device can suggest the organization's sync server. [Mobile capabilities and OS requirements](mobile.md) |
| Watch and widgets | Generate passphrases offline on Apple Watch and Wear OS. Open Generator from an iPhone or Android widget. [Watch and widgets](mobile.md#watch-and-widgets) |
| CLI | Manage items, shared vaults, backups, health reports and sync from scripts or the terminal. macOS and Linux support timed unlock sessions. [CLI](cli.md) |
| Language and accessibility | The apps and extension support English and Russian. Product guides describe keyboard access and the scope of accessibility checks. [Desktop accessibility](desktop.md#accessibility) · [Extension accessibility](browser-extension.md#accessibility) |

## Developer and operator tools

- Encrypt structured configuration files, import Ansible Vault data, rotate recipients and run commands with selected secrets. [Developer secrets](dev-secrets.md)
- Read fields using service accounts, the Go, Python and JavaScript direct relay SDKs, or [connect](machine-secrets.md) and its clients. The host agent, Kubernetes integrations, Terraform, Ansible and CI jobs deliver selected credentials. A scheduled job can rotate a credential at its target and save the confirmed replacement. [Machine secrets](machine-secrets.md)
- Let an MCP client search metadata, request approved commands, save generated passwords and fill approved destinations in Chrome-family browsers, Firefox and macOS Safari. The CLI unlock session supports search and command grants from a local policy. [AI agents](ai-agents.md)
- Operate a self-hosted relay or vault server. Browser vaults decrypt locally. Inspect redacted diagnostics and review a local report before sharing. [Server](server.md) · [Diagnostics](diagnostics.md) · [Privacy](privacy.md)
