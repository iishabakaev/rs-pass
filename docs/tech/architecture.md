# Architecture

Cargo workspace, edition 2024, resolver 3. `rust-version = "1.91"` for libraries; `apps/server` sets its own in its manifest.

```
crates/
  crypto/         primitives + key hierarchy; #![forbid(unsafe_code)], no I/O
  model/          item types, per-kind field table (keys for UI, CLI, CSV), tiers, CBOR records, HLC
  vault/          local store, unlock, search index, history
  location/       per-user data dir (`RS_PASS_DATA_DIR` override); lets the native host build without the vault
  generator/      passwords, EFF passphrases, zxcvbn strength
  devsecrets/     encrypted config files (JSON/YAML/TOML/.env/INI/whole-file), ansible-vault import
  health/         health report (weak, reused, old, missing 2FA); HIBP behind feature `hibp`
  favicon/        website icons: site and image checks; HTTPS fetcher behind feature `http`
  otp/            TOTP/Steam and explicitly consumed HOTP codes from otpauth URIs (totp-rs); model stays dependency-light
  sync-proto/     field clocks + merge, device certs, signed device logs, join file, server wire types (no I/O)
  sync-p2p/       iroh transport: peer log exchange between certified devices, pairing
  sync-client/    transports: shared-folder device logs (M4), sync server client (M7)
  tls/            TLS profiles shared by native clients, Connect and the sync server
  import-export/  KDBX, Bitwarden, 1Password, browser CSV, CXF; CSV, CXF + encrypted export
  ssh-agent/      agent protocol, key rules; used by CLI and desktop
  autofill/       item URL rules vs page URL, passkey RP ID vs origin (extension bridge, mobile autofill)
  passkey/        WebAuthn client + authenticator over stored passkeys (ES256 and Ed25519, no I/O)
  bridge/         browser extension and `rs-pass mcp` protocol: messages, framing, handshake, local socket
  diagnostics/    logs (tracing subscriber, rotating files), error codes, diagnostic report text; apps only
  secret-staging/ private temporary plaintext files (Unix modes, Windows protected ACLs) and atomic Windows agent snapshots, checked cleanup
  screen-lock/    OS screen-lock state (macOS, Windows, Linux logind) for auto-lock
  bench/          criterion benchmarks (performance.md)
  heap-probe/     test-only global allocator for the heap-copy tests (crypto.md § Rules)
  ffi/            UniFFI bindings (Swift, Kotlin) for mobile autofill providers (mobile.md)
apps/
  cli/
  native-host/    browser native messaging host; relays to the desktop bridge
  desktop/src-tauri/
  server/         self-hosted sync server: untrusted relay for signed device logs and join file (M7)
.github/actions/connect-exec/  source Linux/macOS/Windows GitHub Action: connect reads into one trusted command environment
.gitlab/ci/connect-exec/       source Linux/macOS/Windows GitLab jobs: connect reads using the Node SDK and existing command supervisor
templates/connect-exec.yml    configurable GitLab CI/CD component for the source jobs
integrations/ansible/         Ansible lookup plugin for reading fields through connect
integrations/terraform/       Terraform provider for connect
sdk/go/           dependency-free Go client for connect (not relay decryption)
sdk/python/       dependency-free Python source package for connect
sdk/javascript/   dependency-free Node.js and same-origin browser ESM source clients for connect
fuzz/             cargo-fuzz targets (own workspace, nightly)
xtask/            build steps behind mise tasks: native host sidecar, manifest versions (not a default member)
ui/               React app shared by desktop/mobile and extension
extension/        WXT, MV3
native/
  tauri-plugin/       Tauri plugin `rs-pass`: mobile OS glue called from the shell's Rust side
  ios-plugin/         Swift side of the plugin (Keychain, pasteboard, privacy cover)
  ios-autofill/       Swift AutoFill Credential Provider extension
  safari-extension/   macOS Safari Web Extension app (browser-extension.md § Safari)
  android-autofill/   Kotlin side of the plugin + AutofillService + CredentialProviderService
assets/brand/     SVG icon masters (brand.md)
```

- Packages named `rs-pass-<dir>` (lib `rs_pass_<dir>`).
- CLI also ships as container image (`connect`, `docs/product/machine-secrets.md`).
- Core crates never depend on `tauri`; async runtime only where I/O lives (`sync-*`, apps).
- Tauri crate (also the iOS/Android app, `mobile.md`) and its plugin excluded from `default-members`.
- Shared deps and lints: `[workspace.dependencies]`, `[workspace.lints]`.
- Mobile autofill extensions are separate native targets (Tauri cannot host app extensions); they call core via UniFFI and share data through App Group / Keychain access group (iOS), incl. index key for locked suggestions.
- TS bindings for Tauri commands: `tauri-specta`; never hand-written.
