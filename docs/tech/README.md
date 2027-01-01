# Tech

Engineering decisions. Manifests and lockfiles record dependency versions; [stack.md](stack.md) records the choices and rationale.

- [architecture.md](architecture.md) — repo layout, crate boundaries
- [stack.md](stack.md) — libraries per area
- [crypto.md](crypto.md) — the one crypto scheme
- [post-quantum.md](post-quantum.md) — post-quantum readiness and proposed pre-1.0 migration gates
- [sync.md](sync.md) — sync implementation
- [formats.md](formats.md) — versions of files, logs and envelopes; migrations; compatibility fixtures
- [performance.md](performance.md) — benchmarks (`mise run bench`): KDF, 10k-item vault
- [sharing.md](sharing.md) — accounts with several vaults, shared vaults (membership log), rekey
- [machine-secrets.md](machine-secrets.md) — service accounts, machine API, `connect`, access audit
- [vault-activity-travel.md](vault-activity-travel.md) — local activity records and travel policy
- [terraform.md](terraform.md) — source connect data source, local provider build, state exposure and protocol checks
- [security.md](security.md) — non-functional security requirements
- [diagnostics.md](diagnostics.md) — logging setup, error code mapping, never-logged test, report
- [threat-model.md](threat-model.md) — assets, trust boundaries, abuse paths, open risks
- [browser-extension.md](browser-extension.md) — extension ↔ native host ↔ desktop bridge, URL matching
- [firefox-signing.md](firefox-signing.md) — Mozilla signing, readable sources, matching XPI cache for desktop installation
- [ai-agents.md](ai-agents.md) — `rs-pass mcp` ↔ desktop bridge: agent requests, approval, masking, prompt injection
- [mobile.md](mobile.md) — Tauri mobile shell, plugin `rs-pass`, UniFFI autofill providers, mobile builds and E2E
- [favicons.md](favicons.md) — opt-in website icons: fetch rules, cache, privacy
- [brand.md](brand.md) — app icon masters (`assets/brand/`), where each is used, `mise run brand:icons`
- [licensing.md](licensing.md) — project license, dependency policy
- [tooling.md](tooling.md) — mise, CI, quality gates
- [release-validation.md](release-validation.md) — publication, external integrations and deferred device checks
- [github-pages.md](github-pages.md) — project website, manual release and search verification
- [tasks.md](tasks.md) — every `mise run` task (generated)
- [apple-signing.md](apple-signing.md) — Apple certificates, profiles, App IDs, notarization (fastlane, match, App Store Connect API key)
- [code-size.md](code-size.md) — line limits and evidence
