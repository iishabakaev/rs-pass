# Apple signing

Certificates, profiles, App IDs and notarization without Xcode or the developer portal: fastlane (`fastlane/Fastfile`, MIT, pinned in `fastlane/Gemfile.lock`; Ruby is a task tool) with an App Store Connect API key, an Apple ID session for what that API lacks (App Groups, iCloud containers), and `match` storing certificates and profiles encrypted in a private Git repository.

## Manual steps

- App Store Connect → Users and Access → Integrations → Team Keys: one key, role Admin; the `.p8` goes to `~/.appstoreconnect/AuthKey_<key id>.p8` (downloadable once).
- Developer ID certificate: only the Account Holder may create one (the API key gets 403). `mise run apple:developer-id` writes a CSR to `target/apple/developer-id/` (key: `~/.appstoreconnect/developer-id/key.pem`, `APPLE_DEVELOPER_ID_KEY` overrides; deleted after the import); developer.apple.com → Certificates → + → Developer ID Application (G2 Sub-CA) → upload it → download; `mise run apple:developer-id <file>.cer` imports it into match and reruns `apple:setup` (profile through the API). Again only on expiry (5 years).
- Environment (shell or untracked `mise.local.toml` `[env]`): `RS_PASS_TEAM_ID`, `ASC_KEY_ID`, `ASC_ISSUER_ID` (Integrations page; or the file `~/.appstoreconnect/issuer_id`); `ASC_KEY_PATH` overrides the key path; `RS_PASS_APPLE_ID` (Apple ID of the Account Holder or an Admin) for App Groups and iCloud containers. Never committed.
- For tasks that use match, set `RS_PASS_MATCH_REPO` in the same environment to the private GitHub repository in `owner/repo` format. Omit the URL, credentials and `.git` suffix. For existing CI installations, set this Actions secret before the next signed build. Updating this secret alone does not require rotating the deploy key.
- Apple ID session (`apple:setup` only, and only for App Groups and iCloud containers): the first run asks the Apple ID password (stored in the login keychain by fastlane) and the two-factor code in the terminal; spaceship keeps the session cookie in `~/.fastlane/spaceship/<apple id>/cookie` for about a month, then asks the code again. The cookie is a login to the account: never paste or commit it.

## Tasks

| Task | Does |
|---|---|
| `apple:setup` | Registers every bundle ID with its capabilities (`BUNDLE_IDS` in the Fastfile), creates and assigns its App Groups and iCloud containers and the App Store Connect app (Apple ID session; skipped without `RS_PASS_APPLE_ID`), registers the iPhones paired with this Mac, creates certificates and profiles (`match` types `development`, `appstore` for iOS; `developer_id` for macOS), stores them in the certs repo; first run creates the match password (login keychain item `rs-pass-match`). Idempotent; rerun after adding a device, bundle ID or capability. |
| `apple:developer-id [cer]` | Developer ID certificate through the Account Holder (§ Manual steps). |
| `apple:sync [types]` | Read-only: installs certificates and profiles on any Mac or CI (CI: temporary keychain without lock timeout); `developer_id` also writes `target/apple/tauri.signed.conf.json` (§ macOS). |
| `apple:ci-secrets` | Uploads the CI secrets (§ CI); rerun to rotate. |
| `desktop:build:signed` | `desktop:build` signed with Developer ID; notarizes the app and newly built DMGs, staples their tickets and checks the DMGs with Gatekeeper. |
| `apple:notarize-dmg <dmg>` | Notarizes one existing signed DMG, staples and validates its ticket, verifies its signature and Gatekeeper acceptance; no rebuild. |
| `mobile:ios:testflight [--no-upload]` | iOS App Store build uploaded to TestFlight (§ iOS). |

## Bundle IDs

`dev.rs-pass.desktop` (desktop and iOS app: App Groups, AutoFill credential provider), `dev.rs-pass.desktop.autofill` (iOS AutoFill extension: same), `dev.rs-pass.desktop.safari` (iOS Safari Web Extension: App Groups), `dev.rs-pass.desktop.widget` (WidgetKit) and `dev.rs-pass.desktop.watchkitapp` (Apple Watch) with no additional capabilities, `dev.rs-pass.safari` and `dev.rs-pass.safari.extension` (macOS Safari Web Extension: Developer ID certificate only). The App Group `group.dev.rs-pass` (all three iOS IDs) and the iCloud container `iCloud.dev.rs-pass` (`dev.rs-pass.desktop`: iCloud Drive sync on iOS and signed macOS builds, `docs/tech/sync.md`) are not in the App Store Connect API. `apple:setup` creates and assigns them through the Apple ID session (spaceship portal API: iCloud with CloudKit support and the App Group service), then regenerates older profiles. Container IDs cannot be deleted. Without `RS_PASS_APPLE_ID`, setup fails when a profile lacks them. The keychain group `$(AppIdentifierPrefix)dev.rs-pass.shared` needs no registration.

## iOS

TestFlight passes `target/ios/testflight/build.conf.json` as one absolute `--config` argument, including in checkouts with spaces. For manual `mobile:ios:build` runs, pass file paths as quoted task arguments. `IOS_BUILD_ARGS` supplies the space-separated target and build flags.

Device builds sign manually with the match development profiles, no Xcode account: `mise run mobile:ios:device` ([mobile.md](mobile.md) § Build and run). `mise run mobile:ios:testflight` builds with the `appstore` profiles (`RS_PASS_IOS_CERT`, `RS_PASS_IOS_PROFILES` for `project.yml`), exports with `gen/apple/ExportOptions.appstore.plist` and uploads through the API key (fastlane `upload_to_testflight`, no wait for processing). Build number (`bundle.iOS.bundleVersion`): UTC `YYYYMMDD.HHMM`, since `--build-number` appends a fourth component to the version, which App Store Connect rejects. The App Store Connect app `rs-pass` (`APP_RECORD` in the Fastfile) is created by `apple:setup` through the Apple ID session: the API cannot create apps. After processing the build reaches internal testers; external groups need Beta App Review. External group `Public` has the public link (App Store Connect → TestFlight); its Test Information (description, feedback email, [privacy policy URL](../product/privacy.md#changes-and-contact)) and Beta App Review contact are set once, each new build is added to the group and submitted for review. Export compliance: answered once in App Store Connect (standard encryption algorithms, app not offered in France; Apple stores it as `usesNonExemptEncryption: false`), so `ITSAppUsesNonExemptEncryption: false` in the app's `Info.plist` skips the question per build. Offering the app in France needs the French encryption declaration first.

## macOS

`target/apple/tauri.signed.conf.json` (merged after `tauri.bundle.conf.json`): `signingIdentity` (the match Developer ID certificate), `entitlements` (`apps/desktop/src-tauri/macos/signed.entitlements` with `TEAM_ID` replaced: data-protection keychain group for biometric unlock) and the Developer ID profile as `embedded.provisionprofile`. Without them biometric unlock reports `needs_signed_app`; the entitlements without the profile get the app killed at launch. Tauri notarizes the `.app` with `APPLE_API_KEY`, `APPLE_API_ISSUER`, `APPLE_API_KEY_PATH` (set from `ASC_*` by `desktop:build:signed` and CI).

Tauri signs the DMG but notarizes only the app inside it. For a signed local release or a public tag, `desktop:build:signed` passes the exact project-relative DMG path from `RS_PASS_RELEASE_DMG` to `apple:notarize-dmg`. Without that variable it selects only DMGs newer than its build-start marker in the selected target's bundle output. The task uses the same `ASC_*` credentials, runs `notarytool submit --wait`, requires `Accepted`, then runs `stapler staple`, `stapler validate`, `codesign --verify --strict` and `spctl --assess --type open --context context:primary-signature`. Submission metadata is kept in `target/apple/notarization/<dmg filename>.json`. Run `mise run apple:notarize-dmg <file>.dmg` to finish an existing image without rebuilding it.

Native messaging host: Tauri signs every `externalBin` with the app's entitlements, and a bare executable cannot carry the profile those restricted entitlements need, so macOS killed the host at launch (the browser extension then waits on "Connecting" forever). `desktop:build:signed` therefore signs the host itself (Developer ID, hardened runtime, timestamp, no entitlements: it only relays to the app's socket) into `target/apple/rs-pass-native-host` and ships it through `bundle.macOS.files` at the same path, `Contents/MacOS/rs-pass-native-host`, with `externalBin` emptied (`target/apple/native-host.conf.json`, merged last); Tauri copies `files` without re-signing, and the app signature seals it. Unsigned builds keep `externalBin`.

### Safari on macOS

Apple permits [Developer ID distribution of a notarized Safari web extension](https://developer.apple.com/documentation/safariservices/distributing-your-safari-web-extension) outside the Mac App Store. This route covers the macOS companion. The [mobile extension](browser-extension.md#ios-and-ipados) ships inside the iOS app.

On a public release tag, `release-browsers.yml` takes the universal host and Chromium files from the same run's macOS desktop archive and compares its XPI with the [verified Firefox artifact](firefox-signing.md#releases). The build job uses Xcode Release for [both architectures](https://developer.apple.com/documentation/apple-silicon/building-a-universal-macos-binary), checks all three executables and compares the embedded host with the desktop copy before signing. The [marketing version](https://developer.apple.com/help/glossary/version-number/) uses the three numeric components of the tag. The workflow run and attempt numbers identify the build.

A separate runner installs the locked fastlane bundle before receiving credentials. [Read-only match](https://docs.fastlane.tools/actions/match/) uses `RS_PASS_MATCH_REPO`, `MATCH_GIT_PRIVATE_KEY` and `MATCH_PASSWORD` to import the Developer ID Application identity into a temporary keychain. The signing step checks the desktop host against `APPLE_TEAM_ID`, then [signs from the inside out](https://developer.apple.com/documentation/xcode/creating-distribution-signed-code-for-the-mac) with each target's entitlements, hardened runtime and secure timestamp. The host inherits the extension sandbox. [Developer ID requirements](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements) apply to every architecture.

Only the notarization step receives `ASC_KEY_ID`, `ASC_ISSUER_ID` and `ASC_KEY_P8`. It requires an accepted submission, [staples the app and creates a fresh ZIP](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow). The extracted app must pass architecture, ticket, signature and Gatekeeper checks before upload as `rs-pass-safari-universal.zip`. Missing credentials or a failed check stop the release.

For local builds and manual previews, `extension:safari:build` passes Xcode the host from the selected Cargo release directory. Both this task and `preview:binaries` honor an absolute `CARGO_TARGET_DIR` or one relative to the project root. The default is `target`. The [preview installation procedure](browser-extension.md#safari) applies to ad-hoc builds only.

## CI

While Actions is off, use the [local Mac release procedure](tooling.md#release). A public tag build requires [all seven Apple secrets](release-validation.md#public-release-setup) and successful signing and notarization of both desktop downloads and the Safari companion. Manual previews skip release signing.

The macOS job in `desktop-release.yml` pins [GitHub’s Ed25519 host key](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints), writes `ASC_KEY_P8` to a temporary file, runs `mise run desktop:build:signed` and verifies the team on the app and DMG. The browser workflow receives the same seven named secrets for its separate [Safari job](#safari-on-macos).

## Rotation

- API key: create a new one, revoke the old one in App Store Connect, update the `.p8` and `ASC_KEY_ID`, `apple:ci-secrets`.
- Run `apple:ci-secrets` once at a time. It records the existing deploy key IDs titled `rs-pass CI (match, read-only)`, adds a read-only key, updates `MATCH_GIT_PRIVATE_KEY`, then removes only the recorded IDs. If listing fails, the task stops before adding a key. An unconfirmed add or secret update leaves the earlier keys in place. Check the CI configuration before removing any extra key. A successful rerun rotates again and removes leftover keys with the same title.
- Match password: `fastlane match change_password` (through `apple:*` env), update the keychain item, `apple:ci-secrets`. Another Mac needs the same item: `security add-generic-password -s rs-pass-match -a match -w` (prompts).
- Certificates expire (development, distribution: 1 year; Developer ID: 5 years): `apple:setup` creates a new development or distribution one when match reports none valid; Developer ID: `apple:developer-id` again. Never `match nuke`: it revokes every certificate on the team.
