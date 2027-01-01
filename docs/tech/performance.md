# Performance

`mise run bench` (crate `crates/bench`, criterion; not part of `mise run check`). `BENCH_ITEMS` sets the vault size (default 10 000 logins with URL, username, password and tag).

Fixture of the `scale` bench (`crates/bench/benches/scale.rs`): the vault is shared with one member and pushed to a folder; its last login is a second account at the site of login 7, so one page has two suggestions. A second device joined before the logins were put pulls them in one round. Get and update run on a copy taken before sharing (personal vault) where 100 items have 32 revisions (the most kept); `update_item_shared` updates such an item in the shared vault.

## Results

Apple M4 Pro, release build, 2026-10-20, 10 000 items:

| What | Time | Notes |
|---|---|---|
| Argon2id `KdfParams::V1` (64 MiB, t = 3, p = 4) | 66 ms | once per unlock |
| Open with KEK (index of every item) | 130 ms | batch Ed25519 verification of every record (340 ms one by one); single-threaded, before the core changes below |
| List (active) | 3 ms | |
| Fuzzy search | 3.7 ms | |
| Add 10 000 items | 4.6 s | one transaction per item (as the user saves; `import` uses one) |
| First push to a folder | 180 ms | |
| Remove a member (rotate keys) | 6 ms | also device revoke and rekey; items are not re-sealed (4.2 s re-sealing every item, one commit each) |
| Join from the folder (new device) | 1.5 s | Argon2 + replaying every frame in one commit per log (12.6 s with one commit per record) |
| Vault file / sync folder | 8.6 MiB / 8.9 MiB | |

Baseline of the `scale` bench, measured before the core changes below: Apple M4 Pro, release build, 2026-10-22, 10 000 items, machine loaded by other jobs (load average 16–59 on 14 cores). Three runs; "Time" is the lowest criterion median, "Runs" the range of the three medians.

| What | Bench (`vault_10000/`) | Time | Runs | Notes |
|---|---|---|---|---|
| Open with KEK | `open_with_kek` | 142 ms | 142–173 ms | 130 ms unloaded (above) |
| List (active) | `list` | 2.8 ms | 2.8–15 ms | |
| Fuzzy search | `search` | 5.5 ms | 5.5–12 ms | |
| Autofill suggest | `suggest_rank` | 2.5 ms | 2.5–5.5 ms | `rank` over the listed tiers for one page URL + `get` of both matches; `list` not included |
| Export every item | `export_all` | 430 ms | 430–750 ms | one `get` per item |
| First `times()` after unlock | `times_first` | 60 ms | 60–180 ms | decrypts every secret tier; on top of the open |
| Locked reader (autofill while locked) | `locked_open` | 132 ms | 132–240 ms | `LockedVault::open` with the suggest key: as an unlock without Argon2 |
| Remove a member | `remove_member` | 4.8 ms | 4.8–15 ms | |
| Join from the folder | `join_from_folder` | 1.65 s | 1.65–4.0 s | |
| Second device pulls 10 000 records of a shared vault | `pull_10000_shared` | 1.41 s | 1.41–3.0 s | one `sync_now` |
| Get an item with 32 revisions | `get_item` | 0.97 ms | 0.97–1.6 ms | verifies every revision |
| Update an item with 32 revisions | `update_item` | 3.4 ms | 3.4–4.7 ms | personal vault |
| Same, shared vault | `update_item_shared` | 3.7 ms | 3.7–6.3 ms | |

Core hot-path changes, 2026-10-22, M4 Pro under heavy parallel load (load average 15–45), so figures are rough: ad-hoc example (not the criterion benches), median of 3–200 runs, before → after on the same machine and session. Shared vault, 10 000 logins, 100 of them with 32 revisions (13 100 records), two devices.

| What | Before | After | Item |
|---|---|---|---|
| Open with KEK | 133 ms | 33 ms | verify and decrypt on all cores, `latest` without sorting all revisions |
| First `times` after open | 60 ms | 7 ms | parallel secret-tier decryption |
| Locked reader open | 128 ms | 32 ms | parallel verification and decryption, indexed latest revisions |
| Identities for the iOS identity store after unlock (`vault_10000/locked_tiers`, criterion) | `LockedVault::open` of every vault (34 ms) | 16 ms (4× less than `locked_open` in a heavily loaded rerun) | from the unlocked index, one parallel index-tier probe per login; Android skips it |
| Locked suggestion request, provider already open (`vault_10000/locked_request`, criterion) | cold open + list copy + rank, every request | 1.5 ms | one view per provider process, `stale()` check, prepared-URL rank; cold open `vault_10000/locked_open` 42 ms |
| Get an item with 32 revisions | 0.97 ms | 0.04 ms | newest record only |
| Save (get + put), shared vault, 32 revisions | 4.3 ms | 1.0 ms | newest revision only, cached SQL statements and roster (personal vault, few revisions: 0.6 → 0.4 ms) |
| Export 10 000 items | 810 ms | 34 ms | one query, one batch verify, parallel decrypt |
| Second device pulls 10 000 records | 6.7 s | 1.4 s | reuse authority checks and prepared statements, verify each pulled record once, read latest revisions |
| Join from the folder (Argon2 included) | 5.5 s | 1.5 s | same |
| List / search | 2.2 / 3.7 ms | 1.8–2.3 / 2.7–3.1 ms | precomputed sort key and haystack; borrowed `Vault::tiers` ≈ 0.07 ms |
| Rank 10 000 items for a page URL | ≈ 2 ms + list copy | 0.7 ms | item URLs parsed once |
| Devices list (2 devices) | 0.8 ms | 1.3 ms | one `GROUP BY` scan for all devices instead of one per device |
| Allocations per save of a login with a 20 KB note | 280–310 | 150 | newest revision only, fewer item clones |

Desktop commands, 2026-10-22, same machine and load, timing probe over the desktop crate's command functions (optimized test build), median: an account of two vaults with 10 000 logins each, after the core changes above.

| What | Before | After | Item |
|---|---|---|---|
| Find the vault of an item (every item command) | 8.4 ms | 42 ns | `has_item` instead of listing every vault |
| `item_get` | 7.9 ms | 0.04 ms | same |
| `item_icon`, icon known this session | 10.6 ms | 0.4 µs | same |
| SSH agent key list (after every item write) | 10.3 ms | 0.3–0.5 ms | borrowed tiers |
| Master password re-entry | Argon2 + open (≈ 110 ms) | Argon2 only (74–88 ms) | KEK check without reading records |
| `item_list` all, 20 000 items | 16.8 ms | 13.0 ms | filter on the tier, no second sort for one vault |
| `item_list` tag + kind | 13.1 ms | 3.3 ms | summaries only for matches |
| `item_list` JSON, 20 000 items | 7.4 MB | 6.4 MB | epoch ms instead of ISO strings |
| Extension `suggest`, 2 matches | 16.8 ms | 2.1 ms | `Vault::rank` per vault, only matches decrypted |
| Extension `search`, 50 shown of many hits | 317 ms | 4.7 ms | decrypted only the 50 returned, not every hit |
| Unlock with password, two vaults | 150 ms (Argon2 70 + opens 80) | 138 ms (Argon2 74 + opens 64) | vaults open at once; each open already uses all cores, so the gain is short of "the slowest vault only" |
| 50 icons, each through a same-site redirect, local server | 119 ms | 51 ms | one HTTP client and runtime for all fetches |

## CLI per command

Each command without an unlock session runs Argon2id once and opens the vault: `rs-pass list --no-keystore --password-stdin` on 10 000 items, release build, M4 Pro under load (load average ≈ 90), median of 15 wall-clock runs: 216 ms → 150 ms after removing the second Argon2id derivation for a typed Secret Key. Below that only an unlock session (`rs-pass unlock`, [cli.md](../product/cli.md)) goes: it skips Argon2id.

## UI

Item list with 10 000 items, browser mock (`ui/e2e/specs/large-list.spec.ts`; `localStorage["rs-pass:mock-extra-items"]` seeds generated logins, `globalThis.rsPassMockCalls` counts backend calls), Vite dev build, 1280×720, 2026-10-22:

- Rows mounted: about 16 of 10 012 (`@tanstack/react-virtual`, rows on screen plus 6); a selection change re-renders only the rows whose checkbox changed.
- List paint after navigating to Items with data cached: 37–48 ms (97 ms the first time).
- Website icons: one `item_icons` call per settled scroll position for the logins on screen, none while icons are off, none once every row on screen has an answer; pending ones are asked again at 1.5 → 5 s. 40 known icons in one call: 0.15 ms (debug build).
- Search: `item_search` (Rust `Vault::search`, 2.7–3.1 ms for 10 000) once typing pauses for 100 ms; the UI maps the ranked ids onto the loaded list. Results of different vaults follow the account's vault order (no cross-vault score). Keystroke to rows in the mock (its own JS matcher) 140–200 ms including the 100 ms pause; the Tauri figure needs a devtools trace in the app.
- Reveal, copy and Quick Access hide update "Recently used" in the cached list; no `item_list` call. Background sync refetches item views only, never icons.
- `item_list`: one call per refresh, active and trashed items together (`with_trash`), shared by the list, trash, sidebar, setup checklist and Quick Access. 10 000 logins: 3.19 MB of JSON without URLs (≈ 3.6 MB with them).

## Argon2 on phones

The `argon2` crate computes the 4 lanes on one thread, so cost scales with single-core speed and memory bandwidth. Estimated from the M4 Pro figure, not measured: about 150–250 ms on mid-range phones (Cortex-A78 class) and 0.7–1.3 s on low-end ones (Cortex-A53/A55). That is below the 2 s limit, so the RFC 9106 second recommended parameters stay. An Android emulator on Apple silicon runs at host speed and would not show phone timings. Biometric unlock skips Argon2 (stored KEK). The iOS AutoFill extension's memory limit allows 64 MiB, but never more.

## Gaps

- Open: 10 000 items on a low-end phone: estimated 0.7–1.3 s (Argon2) + 0.6–1.3 s (open on one core), with verify and decrypt on 4 cores about 0.25–0.5 s, up to about 1.8 s. Not measured on a device; close to the 2 s target for low-end phones with 10 000 items, mid-range ones stay well below it (about 0.3 s). Biometric unlock skips the Argon2 part.
- Mobile autofill cold open: the first suggestion request after a device unlock or a vault change opens the locked view (`locked_open`, 42 ms M4 Pro; estimated 0.2–0.4 s on low-end phones, not measured on a device); later requests of the same provider process stay in milliseconds.
- Shared-vault join and pull: cost grows with the frame count (`pull_10000_shared`; 1.4 s for 10 000 records after caching verification inputs and eliminating duplicate checks) until compaction (below) cuts it.
- CLI per-command cost: Argon2 + open on every command (§ CLI per command); only an unlock session skips Argon2.
- First `item_list` after unlock: the desktop list needs `times()`, which decrypts every secret tier once after the open (`times_first`: 60 ms before parallel decryption, 7 ms after).
- Join grows with the whole history (every revision since creation). Log compaction: after v0.1.0 (`sync.md` § Compaction (planned)).
