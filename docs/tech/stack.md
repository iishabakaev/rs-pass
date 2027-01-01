# Stack

Crypto and sync crates: `crypto.md`, `sync.md`. Rejected options listed only where non-obvious.

Versions below describe the repository's selected dependency families, not the latest upstream releases. Exact Rust and JS versions live in `Cargo.lock` and `pnpm-lock.yaml`; toolchains and CLI tools are pinned in `mise.toml`.

## Rust core / CLI

| Area | Pick |
|---|---|
| OTP | `totp-rs` 6 (`otpauth`, `steam`, `zeroize`); HOTP reuses its HMAC-SHA-1 code generator with a one-second step and the stored counter as its input, behind a strict HOTP URI parser. QR screenshots: `png` 0.18 + `rqrr` 0.11 without its `image` feature (feature `qr` of `otp`); the image and text buffers are zeroized, `rqrr`'s internal copy of the pixels is not |
| Passkeys (authenticator side) | `passkey-types` 0.6 (WebAuthn JSON options, authenticator data) + `passkey-crypto` 0.1 (ES256 and Ed25519 keys, PKCS#8) from 1Password `passkey-rs`; crate `passkey`. Not `passkey-client`/`passkey-authenticator`: async API over store traits and a second PSL (`public-suffix`), while RP ID rules live in `autofill` |
| YubiKey unlock | Standalone YubiKey Manager CLI (`ykman`, BSD-2-Clause), installed separately. Uses the vendor's USB OTP transport. [Unlock design](crypto.md#yubikey-unlock) |
| CXF/CXP import-export | `credential-exchange-format` 0.4 (Bitwarden, MIT) pinned to its Jiff backend; key conversion PKCS#8 ↔ OpenSSH via `sec1` 0.7 (`pkcs8`) and `ssh-key` |
| KeePass KDBX4 | `keepass` 0.15.5, with a local Jiff timestamp patch |
| Vault search | `nucleo-matcher` 0.3 (MPL-2.0, Helix), fuzzy over index tier |
| Strength | `zxcvbn` 3; exposed to the UI through a Tauri command, no JS copy |
| Pairing QR code | `qrcode` 0.14 (SVG only, no image deps), rendered in Rust, shown as `data:` image |
| Website icons | `reqwest` 0.13 (blocking, rustls, no proxy, pinned resolve), `psl` for registrable domains, `base64ct` for `data:` URLs; crate `favicon` (`favicons.md`) |
| Breach check | Direct HIBP range API client over `reqwest` 0.13 (blocking, rustls), `Add-Padding` header, `sha1`; feature `hibp` of `health`, no `hibp` crate dependency |
| 2FA site list | 2fa.directory TOTP domains, bundled (MIT) |
| Reuse grouping | `hmac` + `sha2`, random per-run key |
| Passphrase list | EFF large wordlist, 7776 words, vendored in `crates/generator/data` (CC-BY-3.0-US, `THIRD_PARTY_NOTICES.md`) |
| SSH | `ssh-agent-lib` 0.7.0-rc.0 (Unix socket, Windows named pipe), `ssh-key` 0.7.1 (Ed25519/ECDSA signing, `known_hosts` parsing), `tokio` current-thread runtime in the CLI. [Prerelease and compatibility checks](tooling.md#dependency-security-follow-up-2026-12-29) |
| ansible-vault import | own parser on `pbkdf2`, `aes`, `ctr`, `hmac` (RustCrypto); `ansible-vault` crate unmaintained since 2022 |
| Dev secret files | `serde_json` (`preserve_order`), `yaml-rust2` 0.13 (order kept, comments not), `toml_edit` 0.25 (comments kept), `ini_core` 0.2 (event parser and serializer; case/order kept, comments normalized away, duplicate and single-line validation), own `.env` parser; crate `devsecrets` |
| Other importers | own `serde` structs + `serde_json`, `csv`, `zip` (deflate only), `jiff` (RFC 3339 timestamps) |
| CLI | `clap` 4 (+ `clap_complete`, `clap_mangen`), `unicode-width` (table columns), `rpassword`, `dialoguer`, `directories`, `arboard` (no image feature), `serde_json` (`--json`); Unix FIFO execution: `nix` (safe `mkfifo`, including macOS), `rustix` (nonblocking writes and polling); tests `assert_cmd`, `predicates`, `tempfile` |
| MCP server (`rs-pass mcp`) | `rmcp` 3 (official Model Context Protocol Rust SDK, Apache-2.0), features `server`, `macros`, `transport-io` only (stdio; no HTTP, auth or client code); tool schemas from its re-exported `schemars`; `tokio::process` for `run_with_secrets` (`ai-agents.md`) |
| URL matching | `url` 2, `psl` 2 (Public Suffix List data, MPL-2.0), `regex` 1 with size limits; crate `autofill` |
| Browser bridge | `interprocess` 2 (Unix socket / Windows named pipe, blocking), `hmac` + `sha2` handshake, `serde_json` messages, `windows-registry` host manifest keys; crate `bridge` |
| Benchmarks | `criterion` 0.8 (no plots), crate `bench`, `mise run bench` (`performance.md`) |
| Vault schema migrations | `rusqlite_migration` 2 (`PRAGMA user_version`, `formats.md`) |
| Async / logs / errors | `tokio`, `tracing`, `thiserror` (libs), `anyhow` (bins); `tracing-subscriber` + `tracing-appender` (daily log files) in `crates/diagnostics` |
| Rejected | `bincode` (unmaintained, RUSTSEC-2025-0141), `webauthn-rs` (relying-party side), `tauri-plugin-stronghold` (upstream inactive) |

## Sync client

- Folder transport: `std::fs` (+ `File::lock`), `notify` 8 (CC0-1.0) for change events.
- Native server sync uses blocking `reqwest` with [hybrid TLS](post-quantum.md#transport-policy) from `rs-pass-tls`. The [HTTP client](../../crates/sync-client/src/server/http.rs) refuses redirects and permits plaintext only on loopback.

## Bindings

- Swift/Kotlin: `uniffi` 0.32.2, proc-macros (no UDL), crate `ffi`; generator only behind its `bindgen` feature (Kotlin JNA under Apache-2.0 option).

## Tauri v2 (2.12)

- SSH signature verification uses a fresh macOS `LAContext` with the biometric-only policy or a Windows Hello operation attached to the main HWND. The agent worker waits up to 60 seconds for this check. The verifier never reads the vault unlock key. Only a successful one-time verification authorizes signing in this mode. [Apple LocalAuthentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthenticationwithbiometrics) · [Windows desktop verification](https://learn.microsoft.com/en-us/windows/win32/api/userconsentverifierinterop/nf-userconsentverifierinterop-iuserconsentverifierinterop-requestverificationforwindowasync)
- Quick Access (`src/quick.rs`, desktop only): `global-shortcut` plugin (`global-hotkey`; registered from Rust only, no `global-shortcut:*` permission in any capability) and Tauri's `tray-icon` feature; window `quick` (loads `/quick`, hidden instead of closed, on all Spaces, capability `capabilities/quick.json`: unlock, `item_list`, `item_copy`, `clipboard_copy`, `quick_*` with `quick_detail` (index-tier values and the names of filled secret fields); no reveal or writes, checked by a test against `main.json`). macOS menu bar panel: `positioner` plugin (`TrayBottomCenter`, constrained to the icon's screen; Rust calls only, no `positioner:*` permission). macOS creates the hidden webview during app startup because Wry activates the app when constructing a webview. A nonactivating AppKit `NSPanel` hosts that same webview while shown, accepts keyboard input on full-screen Spaces and returns the view to its original window on dismissal. Hidden Quick Access does not mount the unlock form. The main window's `Destroyed` exits the app.
- Official plugins: `dialog` (folder and file pickers, called from Rust only), `global-shortcut`, `single-instance`, `opener` (website, change-password page and note links in the system browser; called from Rust only, link-click script off, no `opener:*` permission in any capability), `positioner`.
- Mobile (`mobile.md`): own plugin `rs-pass` (`native/tauri-plugin`, Kotlin/Swift OS glue: Keystore/Keychain, `BiometricPrompt`/`LAContext`, sensitive clipboard, autofill state, Android import document handles). Rejected: official `biometric` plugin (authenticate only, not bound to a key: a webview script could fake the gate), `clipboard-manager` (no sensitive flag or expiry). Android TLS roots: `rustls-platform-verifier` Kotlin part (its bundled Maven repo) + `jni` 0.21 init. iOS Secret Key: `apple-native-keyring-store` `protected` store. Android libraries (Apache-2.0): AndroidX core-ktx, appcompat, biometric, credentials; JNA (UniFFI Kotlin, Apache-2.0 option). `AutofillService` uses the Android framework, not an AndroidX autofill dependency.
- Desktop biometrics (`crypto.md` § Biometric unlock): macOS `security-framework` 3 (data-protection keychain item with biometry ACL, feature `OSX_10_15`); Windows `windows` 0.62 (`KeyCredentialManager`, Windows Hello). Both already in the tree via other deps; no `unsafe` in our code. Rejected: `tauri-plugin-biometry` (its storage commands return the secret to the webview, TM-003; community 0.x), `objc2-local-authentication` (only adds a custom prompt text, needs `unsafe`).
- Remembered Secret Keys: `keyring-core` 1 + `apple-native-keyring-store` (macOS/iOS) and `windows-native-keyring-store`; Linux and Android use the private file store (`security.md`). Android biometric and locked-suggestion keys use the native Keystore through the mobile plugin, without an Android keyring crate.
- Clipboard auto-clear: `arboard` 3 + timer, secrets marked concealed (excluded from OS clipboard history).
- Typed IPC: `tauri-specta` 2 (rc, pinned `=`); `mise run bindings:generate` exports `ui/src/lib/bindings.ts`. The desktop registry test checks its contents.
- Security: isolation pattern, strict CSP (no inline scripts; inline styles allowed for Base UI), one capability per window, app commands allow-listed in `capabilities/main.json`, read by `build.rs`.
- Auto-lock: Rust watcher; OS idle time via `system-idle-time` 1 (fallback: unlock and window input the UI reports through `vault_activity`, at most every 15 s; other IPC calls do not count), system sleep detected by wall-clock gap; emits `vault://locked`. Screen lock polled each tick (`crates/screen-lock`, cross-checked for Windows by `mise run check:windows`): macOS `CGSessionCopyCurrentDictionary` (`objc2-core-graphics`), Windows `OpenInputDesktop` (`windows-sys`), Linux logind `LockedHint` via `loginctl show-session` (no D-Bus crate: zbus 5 pulls unmaintained crates; no `loginctl` = unknown).

## Browser extension

- `wxt` 0.21, MV3, Chrome-family, Firefox (≥ 140) and Safari on macOS (`browser-extension.md` § Safari). React popup reusing `ui/` components; Vitest.
- Native messaging to the desktop app via `rs-pass-native-host`; no keys in the extension (`browser-extension.md`).

## Frontend

| Area | Pick |
|---|---|
| Base | React 19, TypeScript 7 (native `tsc`), Vite 8 |
| Routing / data | `@tanstack/react-router`, `@tanstack/react-query`, `@tanstack/react-virtual` (item list mounts only the rows on screen) |
| State | `zustand` |
| UI | Tailwind 4 + shadcn/ui on `@base-ui/react`; `cn` (class merge), `lucide-react` icons, `sonner` toasts |
| Markdown | `react-markdown` + `remark-gfm` (secure notes; React elements, no `innerHTML`; raw HTML skipped) |
| Theme | own zustand module, no `next-themes` (inline script breaks strict CSP) |
| Forms | `@tanstack/react-form` + `zod` 4 |
| i18n | Lingui (PO files for community translators) |
| Tests | Vitest, Playwright, Puppeteer (Firefox extension E2E, Linux), WebdriverIO + `tauri-driver` (desktop GUI, Linux) |
| Lint/format | Biome 2 |
| Packages | pnpm 12 (install scripts blocked via `allowBuilds`, `minimumReleaseAge` 1 day) |

## P2P

`iroh` 1.3 uses the [hybrid TLS provider](post-quantum.md#transport-policy) from `rs-pass-tls` for QUIC and HTTPS. `noq-proto` exposes the negotiated group. LAN discovery uses `iroh-mdns-address-lookup`. Self-hosted `iroh-relay` and public n0 relays are opt-in. Pulls `webpki-roots` (CDLA, exception in `licensing.md`).

## Server

`axum` 0.8, `axum-server` ([hybrid TLS](post-quantum.md#transport-policy) via `rs-pass-tls`), `rusqlite` + `rusqlite_migration` (SQLite, default: one writer and 8 read-only connections pooled with `deadpool` and `deadpool-sync`), `tokio-postgres` + `deadpool-postgres` + `tokio-postgres-rustls` (feature `postgres`; TLS roots via `rustls-platform-verifier`), `figment` (TOML + env config), `tower_governor` (rate limit), `tracing` + `tracing-subscriber` (JSON logs), `subtle` (registration token compare); Docker image on `distroless/cc` (nonroot); `iroh-relay` later. Cargo requires every SQLite driver in the workspace to share a single `libsqlite3-sys` because it owns the `sqlite3` link name. Vault item payloads remain ciphertext; the server also stores [relay and operator metadata](../product/server.md).
