---
name: rust-workspace
description: Project rules for Rust code in this repo — crate/module layout, errors, lints, tests, size limits. Use when creating or changing any Rust crate, module, Cargo.toml, or Rust test here. General idioms: skill rust-best-practices.
---

# Rust workspace rules

Crate map and boundaries: `docs/tech/architecture.md`. Rule IDs (M-…): https://microsoft.github.io/rust-guidelines/agents/all.txt — grep the ID, never load whole file.

## Layout

- Flat `crates/` and `apps/`; no crate inside crate (M-CRATES-FLAT-FOLDER). New concept with own deps or own consumers = new crate (M-SMALLER-CRATES).
- Modules named after domain concepts (`vault`, `item`, `record`), never `utils`, `helpers`, `types`, `errors`, `traits` (M-BALANCED-MODULES).
- `foo.rs` + `foo/`, never `mod.rs`.
- `pub(crate)` by default; `pub` only for crate API. One path per item (M-SINGLE-ITEM-PATH), no glob re-exports.
- Unit tests in `#[cfg(test)] mod tests` at file end; a module whose tests would push it past 600 lines keeps them in `<module>/tests.rs` (`#[cfg(test)] mod tests;`); cross-module behavior in `tests/`; shared fixtures behind `test-util` feature (M-TEST-UTIL).

## Size

- Limits in `AGENTS.md`; clippy enforces function lines (100), args (7), cognitive complexity (25).
- Each change touches the smallest set of crates possible; core API change = update all callers in same change.

## Errors

- Libraries: one error type per crate (or per module boundary) via `thiserror`, carrying context, no secrets (M-ERRORS-CANONICAL-STRUCTS).
- Binaries (`apps/*`): `anyhow` (M-APP-ERROR).
- Panic only on programming bugs (M-PANIC-ON-BUG). Never on input, I/O, crypto data.

## Secrets

- Handling rules: `docs/tech/crypto.md` § Rules.
- `crypto` crate: `#![forbid(unsafe_code)]`, no I/O, deny `unwrap_used`, `expect_used`, `indexing_slicing`, `panic`.

## Lints

Workspace `Cargo.toml`, inherited via `[lints] workspace = true`:

```toml
[workspace.lints.rust]
unsafe_code = "deny"            # override only in crates with SAFETY-proven FFI
missing_debug_implementations = "warn"

[workspace.lints.clippy]
pedantic = { level = "warn", priority = -1 }
cognitive_complexity = "warn"
mod_module_files = "deny"
allow_attributes_without_reason = "deny"
undocumented_unsafe_blocks = "deny"
dbg_macro = "deny"
todo = "warn"
```

Suppress with `#[expect(lint, reason = "...")]`, never bare `#[allow]` (M-LINT-OVERRIDE-EXPECT).

## Tests

- Tests specify behavior: name = expected behavior (`merge_keeps_loser_in_history`).
- Merge, crypto round-trip, format encode/decode: `proptest`.
- Parsers (importers, URIs, records): fuzz target in `fuzz/`.
- No tautological tests (M-TAUTOLOGICAL-TESTS); assert observable behavior.

## Dependencies

Before adding: check existing workspace deps, `docs/tech/stack.md`, license allow-list. Add to `[workspace.dependencies]`, use `dep.workspace = true`.
