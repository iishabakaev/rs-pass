---
name: feature-workflow
description: Order of work for adding or changing a product feature end to end (docs, core crate, Tauri command, UI, CLI, tests). Use when a task adds or changes user-visible behavior, an item type, sync behavior, or any business rule.
---

# Feature workflow

1. Read only the relevant `docs/product/*.md` (start at `docs/product/README.md` TOC) and the matching `docs/tech/*.md`.
2. Update the product doc first: behavior, edge cases, what is out of scope. New topic = new file + TOC line.
3. Core crate: model/logic + tests that state the behavior. No UI or Tauri types here.
4. Expose: CLI subcommand and/or `src-tauri/src/commands/<feature>.rs` (skill `tauri-shell`); UniFFI (`crates/ffi`) if mobile autofill needs it, a bridge message (`crates/bridge`) if the extension does.
5. UI: `ui/src/features/<feature>/` (skill `react-ui`).
6. Import/export mapping if item fields changed (`docs/product/item-types.md`).
7. `mise run check`. Fix, don't suppress.

Scope: one feature per change. Refactors needed by the feature go in a separate preceding change.
