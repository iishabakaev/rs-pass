# AGENTS.md

Cross-platform password manager. Rust core (also CLI), Tauri v2 shell, React UI, self-hostable server. Open source under MPL-2.0. Both self-hosted server modes are free.
Product: `docs/product/`. Tech: `docs/tech/` (architecture, stack, crypto, licensing).

## Rules

- Business feature change = code + doc update in same change.
- Skip the obvious and what code/context already says. No filler in code, comments, docs.
- Prefer maintained, current external libs over own code. Own code only when no fit exists; justify in PR.
- Licensing is mandatory: new dependency must match allow-list in `docs/tech/licensing.md`, pass `cargo deny check`, keep attribution. Project license MPL-2.0; commits signed off (DCO, `git commit -s`).
- Project docs live in `docs/`; root holds only README, LICENSE, SECURITY, CONTRIBUTING, notices. One file per topic/task. Related topics go to a subfolder with `README.md` (short summary + TOC). Update parent TOC on add/rename/delete. No duplication across docs: link to the source instead; move shared content to its own file.
- Toolchains/SDKs/CLI tools and automation: `mise.toml` (`mise install`, `mise run <task>`). Language deps: native managers only (`Cargo.toml`, `package.json`). No global installs. Every entry point is a mise task; shell beyond one line lives in `mise-tasks/`, typed build logic in `xtask/` (called only by mise tasks).
- One crypto scheme (`docs/tech/crypto.md`). No algorithm options, no custom primitives. Secrets: zeroize, never in logs/errors/`Debug`.
- Core crates stay UI-agnostic: no `tauri` dependency, usable from CLI.
- `unsafe` only with `// SAFETY:` proof (skill `unsafe-rust-review`).
- Size soft/hard (lines): Rust fn 60/100, Rust file 600/1000, TS fn/component 50/200, TS file 300/1000; one feature per change (`docs/tech/code-size.md`). Split by domain concept, not by kind (`utils`, `helpers`).
- Tests earn their place: a business scenario from `docs/product/`, a security/crypto/sync/format invariant, or a regression of a real bug. None for trivial code (getters, derives, defaults, constants, library behavior) or repeating a lower layer's test without own logic; one scenario over many fragments. Fast: test KDF params, injected short timeouts, events instead of sleeps.
- Run tests atomically. Coordinate one focused scenario/package at a time and reserve broad suites or `mise run check` for integration checkpoints or delivery. Defer physical iOS/Android devices, manual native OS/browser checks, real CI runners and deployed-service validation until the user explicitly requests them. See [release validation](docs/tech/release-validation.md). For requested platform checks, discover the S24U and OrbStack Linux VM and explicitly select the ADB serial. Android E2E resets app data and requires a dedicated test device or profile.
- Keep macOS test builds isolated: loopback-only listeners, temporary data directories, no installation into Applications, native-host registration, login items or persistent system permissions. Before requesting a firewall exception, fix the test listener or run the scenario in the Linux VM. Inspect stale test registrations with `mise run clean:macos-registrations`; cleanup requires reviewing its dry-run and explicit authorization for `--apply`. It removes only missing build paths in this checkout, never the installed rs-pass application, its data or unrelated applications. Do not reset firewall/LaunchServices databases or weaken firewall settings. See `docs/tech/tooling.md`.
- Read only docs/files the task needs; follow TOCs, don't load whole trees.
- Package-specific rules: `<package>/AGENTS.md` + sibling `CLAUDE.md` containing `@AGENTS.md`. Only rules that differ from this file.

## Skills

`.agents/skills/` (`.claude/skills` symlink). Load the one matching the task:

- `feature-workflow` — any user-visible behavior change
- `rust-workspace` — Rust layout, errors, lints, tests; idioms: `rust-best-practices`
- `tauri-shell` — commands, capabilities, IPC, mobile/native boundary
- `react-ui` — UI/extension structure, state, secrets in webview
- `unsafe-rust-review`, `security-threat-model`

On rule conflict: this file > project skills > third-party skills. Rust rule IDs (M-…): https://microsoft.github.io/rust-guidelines/agents/all.txt (grep, don't load whole).

## Commands

`mise run check` (lint + test + deps), `mise run fmt`.
