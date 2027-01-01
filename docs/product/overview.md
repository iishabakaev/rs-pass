# Overview

Open-source, offline-first password manager. Each device stores a local vault. Optional sync uses a shared folder (including iCloud Drive), a server or a direct device connection. Also supports encrypted configuration files and machine secrets.

## Platforms

| Target | Shell | Autofill |
|---|---|---|
| macOS, Windows, Linux | Tauri v2 desktop | browser extension; Safari Web Extension on macOS |
| iOS, Android | Tauri v2 mobile | OS credential provider (native extension + Rust core) |
| Browser (Chromium, Firefox, Safari) | MV3 extension | in-page, talks to desktop app |
| CLI | Rust core, no Tauri | — |
| Sync server | Rust, self-hostable | — |

## Principles

- Open, search and edit local vaults offline, and use a paired browser extension while the desktop is running. A vault can sync with a folder, a server and Direct peers at the same time. [Sync](sync.md)
- No single point of failure: each device holds full encrypted vault; server and iCloud are dumb ciphertext relays.
- Vaults encrypt item contents, including titles, URLs and tags. Sync peers and relay operators can read signed metadata such as device names and public keys. [Privacy policy](privacy.md#your-vault)
- One crypto scheme, no user-facing algorithm choice. Spec: `docs/tech/crypto.md`.
- Core is a library; desktop, mobile, CLI, extension and server are thin frontends.
- The apps and both self-hosted server modes are free. [Pricing and service access](monetization.md)
- No telemetry by default.
