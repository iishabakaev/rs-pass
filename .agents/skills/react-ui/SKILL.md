---
name: react-ui
description: Project rules for the React UI (ui/) and WXT extension (extension/) — feature folders, routing, state, IPC calls, secrets in the webview, size limits. Use when creating or changing React components, routes, hooks, stores, or extension entrypoints here.
---

# React UI rules

Stack: `docs/tech/stack.md` (React 19, TanStack Router/Query/Form, zustand, shadcn/ui on Base UI, Tailwind 4, Lingui, Biome).

## Layout

```
ui/src/
  app/                   router, providers, window layout shells (main, Quick Access)
  routes/                TanStack file routes; thin: parse params, render feature component
  features/<feature>/    api/ components/ hooks/ stores/ types/ — create only what is needed
  components/ui/         shadcn generated, edit in place
  components/            shared app components
  lib/                   backend facade, i18n, query client, cross-feature hooks and stores (below)
```

- `lib/`, no components: backend facade (`backend.ts`, `backend-tauri.ts`, generated `bindings.ts`, `backend-errors.ts`, `mock/` browser backend), `i18n.ts`, `query-client.ts`, `ui-labels.ts` (strings for `components/ui`), and hooks/stores two or more features need: `vaults`, `clipboard`, `secret-action`, `reauth`, `platform`, `settings`, `url-rules`. Features share state through these, never through each other.
- Feature = one folder, mirrors `src-tauri/src/commands/<feature>.rs` (`-` → `_`; exceptions in skill `tauri-shell` § Layout). A second window that serves one feature lives in `features/<feature>/<window>/` with the same subfolders (`items/quick/` = Quick Access); its shell, which composes other features (vault lock, reauth), in `app/`.
- No cross-feature imports; compose in `app/` or `routes/`. No barrel `index.ts` files.
- Co-located non-route files in `routes/` prefixed `-`.

## Data and state

- Backend calls only through generated `tauri-specta` bindings wrapped in TanStack Query hooks in `features/<f>/api/`.
- Server state = TanStack Query; UI state = local `useState` or feature zustand store. No global store for data that Query owns.
- Forms: TanStack Form + zod schema in `features/<f>/types/`.

## Secrets in the webview

- Never keep passwords, TOTP secrets, keys in React state, stores, Query cache, `localStorage`, URLs, or logs.
- Reveal = short-lived fetch on demand, cleared on hide/blur/lock. Copy, fill, TOTP compute: call Rust command, don't round-trip the secret.
- Query cache cleared on lock.

## Size

- Limits in `AGENTS.md`; Biome `noExcessiveLinesPerFunction` set to `maxLines: 200`. One exported component per file. Logic > ~20 lines leaves JSX into a hook.

## i18n and a11y

- All user-visible strings via Lingui macros. No hard-coded text.
- Base UI primitives for interactive elements; keyboard navigation for every action.

## Extension

```
extension/
  entrypoints/           WXT entrypoints; compose features (the extension's app/)
  features/<feature>/    autofill, background (service-worker router), commands, generate, passkey, popup, save-login, settings
  lib/                   bridge/ (protocol, native client, runtime messages, sender policy, tab fill, recent item),
                         forms/ (field detection, fill), inline-menu/, prompt, page-ui-guard, commands, i18n
```

- Same rules as `ui/`: no cross-feature imports, `lib/` never imports `features/`. A feature that needs another gets it from the entrypoint (`startAutofill(document, generateInto)`).
- Shared UI from `ui/` (`@ui/*`). No vault keys or secrets: the extension only talks to the desktop (`docs/tech/browser-extension.md`); pairing token in the background's IndexedDB, transient state in `storage.session`.
