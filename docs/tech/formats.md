# Formats and versions

From v0.1.0 every release opens the files, logs and join files of every earlier release. An older release refuses newer vault/log/join data with `NewerFormat` ("made by a newer version of rs-pass: update rs-pass"); unsupported dev-secret metadata versions return a parse error. It never misreads that data and never rewrites it without the newer parts.

## Where versions live

| Data | Version | Newer than this build | Change by |
|---|---|---|---|
| Vault file (SQLite) | `PRAGMA user_version` (1 for V1, 2 for a new local V2 vault) | `NewerFormat` on open | append SQL steps in `crates/vault/src/store/profile.rs` and keep released steps unchanged |
| Vault file family | meta `format_version`, frozen at 4 (last pre-release break: revision-bound item AADs, `crypto.md` § Key wrap) | `NewerFormat`; older pre-release files: `Format` | never |
| Device log | `RSPL` and one version byte. Legacy uses 1 for full logs and 2 after reclamation. [Composite signatures](sync.md#single-owner-v2-packets) use 3 for full logs and reserve 4. | `NewerFormat("log")` | framing or signature changes |
| Frame payload | CBOR kind tag. Legacy uses 0–4. V2 uses 5 for certificates and 6 for revisions. | unknown kind yields `NewerFormat("frame")` | new kind for new content or a changed signed structure |
| Enums inside (membership operations, item kinds, …) | CBOR variant index | unknown variant: `NewerFormat(<what>)` | new variant |
| Join file | field 14 `format`, absent = 1 | `NewerFormat("join file")` | bumping it |
| Dev secret metadata | CBOR field 0: V1 or V2 | parse error before key access; older binaries reject V2 | V2 authenticates recipients and format; new writes V2, V1 editing stays V1 unless a complete roster is independently supplied ([crypto.md](crypto.md#dev-secret-files)) |
| Item state (secret tier, encrypted) | field 2 `format`, absent = 1, 2 for attachments, 3 for HOTP authority | `NewerFormat("item state")`: not decoded, so never merged or re-sealed | bumping it |

Inspection reads the file family and schema without configuring or migrating SQLite. Opening a V1 vault can still migrate schema 0 to 1 before unlock. It never advances to schema 2. A V1 reader refuses schema 2 with `NewerFormat`. Unknown families, mixed profiles and files without a vault header cannot select a fallback profile.

Schema 2 is created only in a new local file. Its header and device commit together before publication at an unused path. Both profiles use file family 4. In V2, `meta.signed_header_v2` holds the signed header packet (up to 16 KiB). The lookup fields are `vault_id`, `user_id`, `device_id`, `sig_root`, `sig_generation` and `key_epoch`. They must agree with the authenticated header and independent pin. There is no V1 `user_keyset`. The single device row holds its full 1,985-byte public key and original certificate packet (up to 8 KiB).

Each V2 record includes mandatory positive integers `sig_generation` (up to `i64::MAX`) and `key_epoch` (up to `u32::MAX`). The canonical record (up to 15 MiB), signed scope, epoch and original 3,374-byte signature reproduce the exact revision packet without signing again. Tombstones have three empty ciphertexts. Readers verify each revision before using its contents. The local V2 writer keeps all revisions.

Version 2 of the item state adds map key 11 on the item, a map from unique filenames to byte strings. Empty attachments are omitted. The encrypted chunk framing also prevents older vault readers from opening and re-sealing these revisions. Earlier revisions and items without attachments retain their original encoding.

## Unknown fields

[Single-owner v2 packets](sync.md#single-owner-v2-packets) and dev secret metadata V2 require canonical known-field CBOR. Legacy sync decoders ignore unknown CBOR map keys. A writer may add an optional field without a version bump only where no reader re-encodes the decoded value.

- Never in signed structures (`Record`, `DeviceCert`, `DeviceRevocation`, membership `Entry`, `JoinInfo`). Their signatures cover the re-encoding, so an older reader would report a bad signature. Use a new payload kind or bump the join file `format` instead.
- Never in `Item` or `ItemState`: an older client would drop the field on its next edit. Bump the item state `format` instead.
- Allowed in legacy frame bodies (signed over the raw bytes), server API messages and local meta.
- Join file field 15 is an unsigned checkpoint locator. Its contents are checked against the independently signed checkpoint frame. Old builds can ignore the field and still verify the original join metadata.
- Join file field 16 carries independently device-signed checkpoint acknowledgments. It is outside the join signature. A compacted folder log starts with `RSPL\x02 || base_seq(u64 LE) || base_hash(32) || original_frame_1`, followed by unchanged frames after the base.

## Mixed versions

Select the signature protocol from trusted vault state before parsing a log or headerless continuation. Reject any incompatible version, unknown field or failed signature on the v2 path. Keep existing v1 vaults on their own path. The original signed bytes and hashes remain valid there.

In v1, a device that writes a newer kind or version stops older devices from reading that log (or join file) until they update. They keep syncing the logs they can read. Writers therefore bump only when the new data needs it, and keep writing the old version for content that fits it.

## Fixtures

`crates/vault/tests/fixtures/v0.1.0`: a vault file (items of several kinds, history, trash, a member) and its sync folder (device log, signed join file with membership entries). The password is in `formats.rs`. `TEST-ONLY-secret-key.txt` belongs to this throwaway test vault only. `crates/vault/tests/vault/formats.rs` opens the file, joins from the folder, refuses a newer `user_version` and migrates a file from before migrations existed. A separate test disconnects a temporary copy, rekeys it and restores a historical password, then reopens it to verify both versions. A release that changes any format adds its own fixture directory next to it. Never regenerate a released one (`write_v0_1_0_fixtures` is `#[ignore]`).

`apps/server/tests/fixtures/sqlite-v4` holds a synthetic server database at migration 4 and its WAL from SQLite 3.53.2 (`libsqlite3-sys` 0.38.2). The schema was checkpointed before inserting the join, device and log frame. Those rows exist only in committed WAL frames. The migration test copies both files, upgrades to the current schema, verifies the rows and checks that later writes survive reopening. Keep both fixture files frozen.

Dev-secret compatibility fixtures: `crates/devsecrets/tests/fixtures/devsecrets-v1` and `devsecrets-v2`. Their test-only wrapping key and plaintext are documented beside the frozen files. Reader tests preserve V1 access, require explicit complete-roster migration, and pin V2 canonical integrity and byte-stable unchanged edits. Never regenerate either fixture.
