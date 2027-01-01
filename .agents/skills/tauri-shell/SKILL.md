---
name: tauri-shell
description: Project rules for the Tauri v2 app (apps/desktop/src-tauri) — commands, state, capabilities, IPC typing, plugins, mobile and native autofill boundaries. Use when adding or changing Tauri commands, capabilities, plugins, tauri.conf.json, or mobile targets.
---

# Tauri shell rules

Tauri is a thin adapter. Business logic lives in core crates (`docs/tech/architecture.md`); a command only converts types, calls core, maps errors.

## Layout

```
src-tauri/
  src/
    lib.rs            builder, plugins, setup, session paths only
    registry.rs       specta builder: every command + event (source of bindings.ts)
    registry/tests.rs bindings export, command ↔ capability checks
    state.rs          managed state (unlocked session, sync handles)
    error.rs          command error enum, Serialize, no secrets
    commands/<feature>.rs   IPC adapters, mirror ui/src/features (rule below)
    item_view.rs      item DTOs (masked/index data out, input in)
    host services     bridge, pairing, ssh_agent, sync, p2p, quick, autolock, biometric,
                      favicons, clipboard: long-lived Rust-side work started in setup
    platform glue     mobile, background (mobile auto-lock), native_dialog, native_text,
                      native_hosts
    prefs.rs          device-local preferences (desktop.json)
    e2e.rs            test hooks, feature `e2e` only
  capabilities/<window-label>.json
  tauri.conf.json
```

- Command names are global: prefix with feature (`vault_unlock`, `item_list`).
- A host service is not a command module: commands call into it, it never registers commands.
- Commands `async` when they touch I/O or Argon2; never block main thread.
- One `commands/<feature>.rs` per `ui/src/features/<feature>` (`browser-extension` → `browser_extension.rs`); a part of the feature in `commands/<feature>/<part>.rs` (`sharing/audit.rs`, `sharing/service.rs`, `vaults/backup.rs`, `vaults/recreate.rs`, `sync/p2p.rs`, `items/quick.rs` = `features/items/quick`). Exceptions: `clipboard.rs` and `favicons.rs` are cross-feature (no UI folder); `onboarding` is UI-only (reads other features' commands).

## IPC

- Types and commands exported with `tauri-specta`; generated TS bindings committed, never edited by hand.
- New command: `commands/<feature>.rs` + `registry.rs` + `allow-<name>` in `capabilities/main.json` (`build.rs` reads the command list from it) + `mobile.json` or `DESKTOP_ONLY` (`registry/tests.rs`).
- Secrets cross IPC only when user acts (reveal, copy, fill). Prefer Rust-side actions: copy-to-clipboard, autofill, TOTP generation happen in Rust; UI receives masked/index data.
- Every command checks session state (locked/unlocked) itself; capabilities are not authorization.

## Security

- Capabilities: one file per window label, `platforms` set, minimal permissions; list files explicitly in `tauri.conf.json` (`app.security.capabilities`), else all files are active. https://v2.tauri.app/security/capabilities/
- CSP strict, no remote content, no `unsafe-eval`. https://v2.tauri.app/security/csp/
- Isolation pattern enabled. https://v2.tauri.app/concept/inter-process-communication/isolation/
- No shell/fs/http plugin scopes wider than one feature needs. Debug-only plugins behind cargo feature, absent from release builds.

## Plugins

Pick from `docs/tech/stack.md` first. New plugin: official `tauri-apps/plugins-workspace` preferred; community plugin needs maintenance + license check.

## Mobile and native

- Tauri cannot host app extensions. iOS AutoFill and Android Autofill/Credential services live in `native/`, call core via UniFFI (`crates/ffi`), never via Tauri IPC.
- Platform code (Swift/Kotlin) stays minimal: OS API glue only.

## Reference

Calling Rust: https://v2.tauri.app/develop/calling-rust/ — full docs index: https://v2.tauri.app/llms.txt (index only; open specific pages).
