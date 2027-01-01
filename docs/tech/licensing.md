# Licensing

## Project license

The original code in this repository uses [MPL-2.0](../../LICENSE), including both [self-hosted server modes](../product/server.md). Crates and packages declare `MPL-2.0`. Third-party components keep their own terms. See [pricing and service access](../product/monetization.md) for what the project provides.

- File-level copyleft: modified MPL files must stay open; new files around them may use any license.
- Binaries may ship under other terms if source stays available (MPL §3.2): App Store / Google Play builds by anyone, owner included, without CLA.
- Explicit patent grant; GPL-compatible (no Exhibit B).
- Contributions: DCO (`Signed-off-by`, `git commit -s`), inbound = outbound MPL-2.0. No CLA.
- Clone protection: trademark on name and logo, not license. Forks must rebrand.

## Source snapshot

Follow the [first public release instructions](tooling.md#release) before the ordinary release workflow. Prepare a manifest from the approved working files, including approved new files and excluding deletions, ignored material, Git metadata and local credentials. Record each path, type, mode, symlink target and file digest. Review fixture provenance, attribution, public contacts, authorship and DCO sign-off. Keep the existing repository private.

Reserve the root path `hosted/` for an independent private checkout. Exclude it and any links to it from the manifest, Git tree, build contexts and archives. Never add a gitlink or submodule. [Git ignores](https://git-scm.com/docs/gitignore) do not protect tracked files, forced additions, manual copies or existing history. Do not copy the working directory wholesale, mirror refs or publish local checkpoints. Review the actual tree and archive even when [archive exclusions](https://git-scm.com/docs/gitattributes#_creating_an_archive) are set.

Apply the [third-party skill exclusions](../../.agents/skills/THIRD_PARTY_NOTICES.md#excluded-from-distribution) to the manifest. In the snapshot only, remove both optional Vercel skill references from `AGENTS.md` and the performance skill reference from `.agents/skills/react-ui/SKILL.md`. Preserve the `.claude/skills` symlink without copying its targets. Git's `export-ignore` protects archives only. Check both a clean clone and the archive for excluded directories and verify the included third-party skills have their licenses beside them.

Check `meta` → `sync.folder` in the v0.1.0 vault fixture for a local home directory. If present, replace it with a neutral absolute path of the same byte length in the snapshot copy only. Verify that only this value changed, SQLite integrity passes and the file contains no home directory path. Run the [vault format tests](../../crates/vault/tests/vault/formats.rs) against that copy. Keep the original fixture private and unchanged.

Before publication compare the new repository and source archive with the manifest, allowing for the documented archive exclusions. Verify a single approved root, only intended refs and no objects imported from the private history. Check local links, builds and tests in an isolated checkout without any private sources.

## Release notices

[THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md) travels with the CLI and server archives and appears in Settings → About. Both server and Connect images put it and `LICENSE` in `/usr/local/share/rs-pass/`. Keep the notice self-contained. On dependency changes compare each target's actual components with the notices, copy the original license and copyright texts, and check notices accompanying separately packaged assets. A license identifier or SBOM alone does not provide these texts.

Run `mise run licensing:test-notices` for the offline package checks. The version comes from `[workspace.package]` in `Cargo.toml`. About uses the installed app's version. Before distribution verify that the exact public release tag serves the matching `source.tar.gz`, including for prereleases. Compare its SHA-256 with both `source.tar.gz.sha256` and `sha256.sum`. Give preview recipients the build commit and corresponding source. A distributor of modified builds must supply its own matching source location.

### Target-specific checks

- **Mobile AutoFill.** Check the locked normal dependencies of `rs-pass-desktop` for Android and `rs-pass-ffi` for iOS. Both must retain `rs-pass-generator` with `site-rules` and the [patched parser](#vendored-rust-patches). Keep `pretty-lint` and its Rust dependency `colored` out of the graphs and lockfiles. The published renderer lacks its MIT notice. Recheck both targets and the [parser notice](../../THIRD_PARTY_NOTICES.md#site-password-rules) before returning to an upstream release.
- **Dalek.** Match each locked version of `curve25519-dalek`, `ed25519-dalek` and `x25519-dalek` to its [upstream license](../../THIRD_PARTY_NOTICES.md#curve25519) and refresh the digests in the [offline checks](../../mise-tasks/licensing/notices.test.mjs). The two 3.0.0 notices omit a trailing space on the last line.
- **Composite signatures, SSH, Direct pairing and native TLS.** Preserve the [shared MIT notice](../../THIRD_PARTY_NOTICES.md#rust-dependencies-under-the-mit-license) and the additional [Sun notice in crypto-primes](../../THIRD_PARTY_NOTICES.md#crypto-primes-072). For each update, compare the copyright and permission text with the locked crate archives before refreshing the shared notice digest in [the packaging tests](../../mise-tasks/licensing/notices.test.mjs).
- **Native TLS.** Recheck the headers and license files in the locked [ring](../../THIRD_PARTY_NOTICES.md#ring-01714) and [rustls-webpki](../../THIRD_PARTY_NOTICES.md#rustls-webpki-010316) archives. Keep the two ISC texts separate. In ring, match the Apache terms for BoringSSL, fiat-crypto and `once_cell` to the shared license. Preserve the MIT text for `once_cell` and `slice.rs`. Revisit the support code exclusions if the archive contents change.
- **Windows.** Check the normal and build dependencies for each MSVC target and the import libraries chosen by the linker. Match the [Rust for Windows notice](../../THIRD_PARTY_NOTICES.md#rust-for-windows) to the selected versions, compare `license-mit` with the locked archives and update the [notice test](../../mise-tasks/licensing/notices.test.mjs). Verify that the installed app includes the complete notice.
- **Signature test data.** The [source archive check](../../mise-tasks/release/source.mjs) requires the composite signature implementation, its tests, the [fixture](../../crates/crypto/src/signature_v2/rfc10073-s-with-context.bin), the [notice tests](../../mise-tasks/licensing/notices.test.mjs) and the [IETF attribution and Revised BSD license](../../THIRD_PARTY_NOTICES.md#ietf-rfc-10073-test-vector) together. It pins the fixture and the complete notice section separately. On refresh, decode `sWithContext` for `id-MLDSA65-Ed25519-SHA512` from [RFC 10073 Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E). Compare the bytes and review the terms before updating either digest.
- **macOS desktop.** Keep the [objc2 notice](../../THIRD_PARTY_NOTICES.md#macos-ssh-verification) with the shared Apache-2.0 text. This option applies to `objc2-local-authentication 0.3.2` only. Before releasing the macOS app, resolve the upstream caveat about Apple SDK-derived bindings against the applicable Xcode terms.
- **CLI and app health data.** Match each API snapshot to a revision of `entries/*/*.json`. For [TOTP](../../THIRD_PARTY_NOTICES.md#2fadirectory-totp-site-list), take `domain` and `additional-domains` where `tfa` contains `totp`. For [passkeys](../../THIRD_PARTY_NOTICES.md#passkey-directory), take the filename stem and `additional-domains` where `passwordless` is set. Sort and deduplicate with `LC_ALL=C sort -u`. On refresh, verify that the revision reproduces the bundled file, pin its links, copy its full `LICENSE.md`, preserve attribution and update the [offline checksums](../../mise-tasks/licensing/notices.test.mjs).

### Vendored Rust patches

Keep the manifests, source files and licenses together in the source archive and build contexts. Match each private version to its [audit](../../supply-chain/audits.toml) and the portable notice. Both workspaces check licenses for private packages, including vendored dependencies with `publish = false`.

| Source | Local change |
|---|---|
| [keepass](../../vendor/keepass/) | [Jiff timestamps](tooling.md#dependency-security-follow-up-2026-11-15) |
| [libfuzzer-sys](../../fuzz/vendor/libfuzzer-sys/) | [C callbacks and pinned native engine](tooling.md#libfuzzer-audit) for the separate fuzz workspace |
| [netwatch](../../vendor/netwatch/) | [iOS route constants](mobile.md#direct-sync-on-ios) and [Windows WMI features](tooling.md#dependency-security-follow-up-2026-11-15) |
| [password-rules-parser](../../vendor/password-rules-parser/) | [Omit terminal diagnostics](../../vendor/password-rules-parser/README.md) |
| [zxcvbn](../../vendor/zxcvbn/) | [WASM clock](tooling.md#dependency-security-follow-up-2026-11-15) |

## Dependencies

- Allowed: MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, Unicode-3.0, CC0-1.0, MPL-2.0, BlueOak-1.0.0, BSL-1.0, Unlicense, 0BSD, MIT-0. Dual-licensed: pick permissive option (e.g. JNA Apache-2.0).
- The `libfuzzer-sys` exception in `deny.toml` permits [NCSA](https://opensource.org/license/NCSA) and Apache-2.0 WITH LLVM-exception only for `0.4.13-rs-pass.1`. Keep the wrapper’s MIT text, the compiler-rt Apache-2.0 text with LLVM exceptions and the NCSA notice [together](../../THIRD_PARTY_NOTICES.md#libfuzzer-sys-0413-rs-pass1). Recheck the [sources and checksums](tooling.md#libfuzzer-audit) on changes.
- Exception: `target-lexicon` (Apache-2.0 WITH LLVM-exception), build-time only via `system-deps` on Linux; scoped in `deny.toml`.
- Exception: `webpki-root-certs` (CDLA-Permissive-2.0, Mozilla CA root data) via `rustls-platform-verifier`; scoped in `deny.toml`.
- Exception: `webpki-roots` (CDLA-Permissive-2.0, same Mozilla CA data) via `iroh-relay` / `iroh-dns` (P2P relay TLS); scoped in `deny.toml`.
- Denied: GPL/AGPL/LGPL-only, no license, non-OSI custom licenses.
- Build-time data dependencies under CC-BY-3.0/4.0 (e.g. `caniuse-lite`, SPDX lists) must stay out of app bundles. Separately attributed assets such as the EFF wordlist and Passkeys Directory are covered under [release notices](#release-notices).
- Enforced: `cargo deny check licenses` (Rust); `pnpm --filter ui run licenses` and `--filter @rs-pass/extension run licenses` (`license-checker-rseidelsohn`, production deps, allow-list above, `caniuse-lite` excluded).
- Mobile native deps (Gradle, Swift packages; `docs/tech/mobile.md`): same allow-list, checked by review when added (no automated gate yet); pinned exact versions in `build.gradle.kts` / `Package.swift`. JNA: Apache-2.0 option. Exception: JUnit 4 (EPL-1.0) in the Android instrumentation test APK only (via `androidx.test.ext:junit`), never shipped.
- Android provider events exception, owner-authorized. The Android Software Development Kit License is permitted for local, opt-in debug development of conditional passkey creation and credential exchange using exactly `com.google.android.gms:play-services-identity-credentials:16.0.0-alpha12`, `com.google.android.gms:play-services-base:18.7.2`, `com.google.android.gms:play-services-basement:18.9.0`, and `com.google.android.gms:play-services-tasks:18.3.2`. The exception can cover distribution of those client artifacts only after the publisher verifies redistribution rights for the relevant channel and fulfills the attribution obligations. Verification is open for both Google Play app bundles and direct APKs. The release variants exclude these artifacts. [Publisher terms, artifact evidence and notice requirements](mobile.md#android-provider-transport-distribution)
- Terraform provider Go dependencies: pinned in `integrations/terraform/go.mod` and `go.sum`, reviewed against the same allow-list. The provider check compares every selected module/version with the bundled notice inventory; license classification remains a review on dependency changes. Upstream license/notice texts live in `integrations/terraform/THIRD_PARTY_NOTICES.txt` and are copied beside the binary by `integration:terraform:build`. The Go SDK itself has no third-party dependency. `cargo deny` remains the Rust gate; it does not inspect Go modules.
- CSI provider linked Go modules and their Apache-2.0/BSD-3-Clause notices are recorded in `integrations/csi/THIRD_PARTY_NOTICES.txt` and ship with its binary. The native ESO provider builds against pinned upstream ESO source. Its upstream submission and distribution are deferred.
- Release tooling (`fastlane/Gemfile.lock`: fastlane and its gems; developer machines and CI only, never shipped): same allow-list, checked by review on update. Gems under the Ruby license (`highline`, `json`, `reline`, `rdoc`, Ruby/GPL-2.0 dual) take its BSD-2-Clause option; `babosa` and `colored` declare no license in their gemspec and are MIT upstream.
- Data/assets: record attribution (e.g. EFF wordlist CC-BY-3.0-US) in `THIRD_PARTY_NOTICES.md`; ship notices in every app's About screen.
- Vendored agent skills: [source notices](../../.agents/skills/THIRD_PARTY_NOTICES.md).
