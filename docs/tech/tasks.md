# Tasks

Every `mise run` task with its usage, generated from the descriptions in `mise.toml` and the `#MISE`/`#USAGE` headers of `mise-tasks/` by `mise run fmt`; `mise run lint` fails when this file is stale. Hidden helper tasks are left out. Where task logic lives: [tooling.md](tooling.md) § mise.

<!-- mise-tasks -->
## `apple:ci-secrets`

- **Usage:** `apple:ci-secrets`

Uploads the Apple signing secrets of CI to GitHub: App Store Connect key, team, match password, new read-only deploy key of the certs repo; rerun to rotate

## `apple:developer-id`

Developer ID certificate, which only the Account Holder can create: without args a CSR to upload at developer.apple.com, then with the downloaded .cer the import into match


- **Usage:** `apple:developer-id [cer]`

### Arguments
- **`[cer]`** — Certificate downloaded from the portal (.cer)

## `apple:notarize-dmg`

Notarizes one signed DMG with the App Store Connect API key, staples its ticket and verifies Gatekeeper acceptance (no rebuild)


- **Usage:** `apple:notarize-dmg <dmg>`

### Arguments
- **`<dmg>`** — Existing signed DMG to notarize

## `apple:setup`

- **Usage:** `apple:setup`

One-time Apple signing setup via the App Store Connect API key: App IDs and capabilities, paired iPhones, match certificates and profiles; rerun after adding a device or bundle ID

## `apple:sync`

Installs Apple certificates and profiles from the match repo, read-only (any Mac, CI); developer_id also writes target/apple/tauri.signed.conf.json


- **Usage:** `apple:sync [types]`

### Arguments
- **`[types]`** — Comma-separated match types

  **Default:** `development,appstore,developer_id`

## `bench`

- **Usage:** `bench`

Benchmarks: Argon2 unlock cost, vault with BENCH_ITEMS (default 10000) items; results in docs/tech/performance.md

## `bindings:check`

- **Usage:** `bindings:check`

Compare the app command registry with the TypeScript bindings in the working tree

## `bindings:generate`

- **Usage:** `bindings:generate`

Write the TypeScript bindings after changing the app command registry

## `brand:icons`

- **Usage:** `brand:icons`

Regenerates every app, extension and favicon icon from assets/brand/*.svg, incl. the generated iOS/Android projects (docs/tech/brand.md)

## `build:server:web`

- **Usage:** `build:server:web`

Build the server's browser vault assets in target/web-vault

## `check`

- Depends: lint, test, deps, sdk:go:check, sdk:python:check, sdk:javascript:check, integration:github:check, integration:gitlab:check, integration:terraform:check

- **Usage:** `check`

Lint, tests (including generated bindings), dependencies, SDKs, connect CI and Terraform provider

## `check:android`

- **Usage:** `check:android`

Clippy of the Android app, plugin and autofill FFI on arm64, ARMv7 and x86 (API 26); writes gen/android/tauri.settings.gradle

## `check:ios`

- **Usage:** `check:ios`

Clippy of the app, its mobile plugin and the FFI crate for aarch64-apple-ios-sim (macOS with Xcode)

## `check:windows`

- **Usage:** `check:windows`

Cross-check Windows-only code (registry host manifests, screen lock, private secret staging) from macOS/Linux

## `clean:macos-registrations`

Inspect stale macOS firewall/LaunchServices registrations under this checkout's build directories; --apply removes only missing build paths, preserving installed apps


- **Usage:** `clean:macos-registrations [--apply]`

### Flags
- **`--apply`** — Remove the reviewed stale build registrations (firewall removal may require administrator authorization)

## `clean:stale`

- **Usage:** `clean:stale`

Delete build artifacts unused for CLEAN_DAYS (default 1) in target/ and fuzz/target; safe during builds

## `deps`

- **Usage:** `deps`

Licenses, advisories, audits, unused deps

## `desktop:build`

- Depends: desktop:sidecar, extension:dev

- **Usage:** `desktop:build`

Desktop release bundle with the native host and unpacked Chromium and Firefox extensions, dependency list embedded (TAURI_TARGET as for desktop:sidecar; TAURI_BUNDLES: comma-separated bundle types, default all of the OS; extra args go to cargo tauri build)

## `desktop:build:signed`

- **Usage:** `desktop:build:signed`

desktop:build signed with Developer ID and notarized (macOS): apple:sync developer_id, notarization with the App Store Connect API key (extra args go to cargo tauri build)

## `desktop:sidecar`

- **Usage:** `desktop:sidecar`

Release native host as Tauri sidecar binaries/rs-pass-native-host-&lt;triple> (TAURI_TARGET: triple or universal-apple-darwin; default host)

## `dev`

- **Usage:** `dev`

Desktop app with hot reload (Vite + Tauri); builds the browser native host next to it

## `docs:guide-shots`

- **Usage:** `docs:guide-shots`

Screenshots of docs/product/guide/img from the UI with the mock backend (light theme), optimised

## `docs:tasks:check`

- **Usage:** `docs:tasks:check`

Compare the task reference with the current mise tasks

## `e2e:android`

- Depends: EMULATOR_HEADLESS=1 mobile:android:emulator

- **Usage:** `e2e:android`

Android autofill E2E: emulator, rs-pass debug APK, UiAutomator test in native/android-autofill/e2e

## `e2e:desktop`

- **Usage:** `e2e:desktop`

Desktop GUI E2E (tauri-driver + WebKitGTK) in a Linux container; any host with Docker

## `e2e:desktop:linux`

- **Usage:** `e2e:desktop:linux`

Desktop GUI E2E on Linux (WebKitGTK, webkit2gtk-driver, Xvfb installed): CI and the e2e:desktop container

## `e2e:extension`

- **Usage:** `e2e:extension`

Extension in real Chromium against the desktop app (scratch vault, e2e feature build)

## `e2e:extension:firefox`

- **Usage:** `e2e:extension:firefox`

Extension in headless Firefox against the desktop app in a Linux container; any host with Docker

## `e2e:extension:firefox:linux`

- **Usage:** `e2e:extension:firefox:linux`

Extension in headless Firefox (Puppeteer, WebDriver BiDi) against the desktop app on Linux (Xvfb, libasound2 installed): CI and the e2e:extension:firefox container

## `e2e:ios`

- Depends: mobile:ios:build

- **Usage:** `e2e:ios`

iOS AutoFill E2E on a temporary iPhone Simulator (IOS_SIMULATOR=&lt;udid> reuses a dedicated iPhone named rs-pass and resets its keychain): Safari login after Face ID in English and Russian

## `e2e:ios-site`

- **Usage:** `e2e:ios-site`

Serve the local Safari password and WebAuthn fixture at http://localhost:8765 without resetting the Simulator

## `e2e:server`

- **Usage:** `e2e:server`

Sync server E2E (apps/cli/tests/e2e_server.rs): docker compose (SQLite, then Postgres) + CLI devices on the host; `RS_PASS_E2E_VARIANTS`, `RS_PASS_E2E_PORT` (default: free port)

## `e2e:server:web`

- Depends: build:server:web

- **Usage:** `e2e:server:web`

Open a synced vault in Chromium using the standalone server and CLI (SQLite or loopback RS_PASS_TEST_POSTGRES_URL)

## `e2e:ui`

- **Usage:** `e2e:ui`

UI in real Chromium against a production bundle (vite preview) with the in-browser mock backend (any OS); `E2E_DEV=1`: Vite dev server, `E2E_PORT`: second run in the checkout

## `extension:dev`

- **Usage:** `extension:dev`

Browser extension builds (Chrome and Firefox); stage a matching Mozilla-signed Firefox XPI when cached

## `extension:firefox:sign`

- **Usage:** `extension:firefox:sign`

Sign a Firefox XPI with Mozilla for persistent installation (WEB_EXT_API_KEY / WEB_EXT_API_SECRET)

## `extension:firefox:stage-release`

- **Usage:** `extension:firefox:stage-release`

Build Firefox and stage the matching Mozilla-signed XPI; fail on a missing or stale package

## `extension:safari:build`

- **Usage:** `extension:safari:build`

Safari Web Extension for macOS (native/safari-extension): WXT safari build + release native host into a containing app; RS_PASS_TEAM_ID / RS_PASS_SIGN_IDENTITY sign, else ad-hoc

## `extension:safari:build-ios`

- **Usage:** `extension:safari:build-ios`

Build Safari Web Extension resources for the iOS app

## `fmt`

- Depends: sdk:go:fmt, integration:terraform:fmt

- **Usage:** `fmt`

Format Rust, JS/TS, Go SDK and Terraform provider; regenerate the task reference docs/tech/tasks.md

## `fuzz`

- Depends: fuzz:check

- **Usage:** `fuzz`

Time-boxed run of every fuzz target (pinned nightly as task tool; FUZZ_SECONDS per target, default 30)

## `fuzz:check`

- **Usage:** `fuzz:check`

Compile fuzz targets on stable Rust and verify the libFuzzer source and audit

## `hooks:install`

- **Usage:** `hooks:install`

Install a Git pre-push hook that runs `mise run check`

## `integration:ansible:check`

- **Usage:** `integration:ansible:check`

Ansible lookup against a loopback TLS fixture using ansible-playbook on PATH

## `integration:csi:build`

- **Usage:** `integration:csi:build`

Build the Linux amd64 or arm64 rs-pass CSI provider

## `integration:csi:check`

- **Usage:** `integration:csi:check`

Verify CSI provider against the driver gRPC client over a local Unix socket

## `integration:eso:build`

- Depends: integration:eso:prepare

- **Usage:** `integration:eso:build`

Build the ESO controller with the native rs-pass provider

## `integration:eso:check`

- Depends: integration:eso:prepare

- **Usage:** `integration:eso:check`

Test the native provider against ESO registration and local services

## `integration:eso:prepare`

- **Usage:** `integration:eso:prepare`

Prepare the native rs-pass provider in pinned ESO source and generate CRDs

## `integration:github:check`

- **Usage:** `integration:github:check`

GitHub connect action: local HTTP/process and Windows configuration scenarios (not runner validation)

## `integration:gitlab:check`

- **Usage:** `integration:gitlab:check`

GitLab connect source job: local HTTP/process and Windows configuration scenarios (not runner validation)

## `integration:rotation:postgres-check`

- **Usage:** `integration:rotation:postgres-check`

Exercise password rotation against a cached local PostgreSQL image with no external network

## `integration:terraform:build`

- **Usage:** `integration:terraform:build`

Build the source Terraform provider and licenses into target/terraform for a local development override

## `integration:terraform:check`

- **Usage:** `integration:terraform:check`

Terraform connect provider: format, module integrity, vet and local protocol/HTTP tests (not CLI release validation)

## `integration:terraform:fmt`

- **Usage:** `integration:terraform:fmt`

Format the source Terraform connect provider

## `lint`

- Depends: docs:tasks:check

- **Usage:** `lint`

rustfmt and Biome check, clippy (warnings denied), TypeScript typecheck, task definitions, task reference up to date

## `mobile:android:build`

- Depends: mobile:ffi:bindings

- **Usage:** `mobile:android:build`

Android APK for the host ABI or ANDROID_TARGET (aarch64, armv7, i686, x86_64 or all); extra args go to cargo tauri android build, e.g. --debug

## `mobile:android:dev`

- Depends: mobile:ffi:bindings

- **Usage:** `mobile:android:dev`

Android app with hot reload (cargo tauri android dev) on the rs-pass AVD or ANDROID_DEVICE (emulator or device name)

## `mobile:android:emulator`

- **Usage:** `mobile:android:emulator`

Boots the rs-pass AVD (headless with EMULATOR_HEADLESS=1) and waits until Android is up

## `mobile:android:lint`

- Depends: mobile:ffi:bindings, check:android

- **Usage:** `mobile:android:lint`

Android Lint of the autofill module (native/android-autofill), MissingTranslation included

## `mobile:android:release-build`

- **Usage:** `mobile:android:release-build`

Build the unsigned universal and Wear OS release APKs on the tag runner

## `mobile:android:release-sign`

- **Usage:** `mobile:android:release-sign`

Check the release inputs, then sign and verify both APKs on the isolated signing runner

## `mobile:android:sdk`

- **Usage:** `mobile:android:sdk`

Android SDK packages (platform 36, build-tools, NDK; emulator + system image of the host ABI unless ANDROID_SDK_NO_EMULATOR=1) and the rs-pass AVD

## `mobile:android:test-providers`

- Depends: mobile:ffi:bindings, check:android

- **Usage:** `mobile:android:test-providers`

Android native tests (trust, passkeys, code requests, import metadata); ANDROID_SERIAL selects a device, extra Gradle args can filter one class

## `mobile:ffi:bindings`

- **Usage:** `mobile:ffi:bindings`

UniFFI bindings of rs-pass-ffi (library mode from a host build of the FFI crate alone; its features serve the mobile targets): Kotlin for native/android-autofill, Swift for native/ios-autofill

## `mobile:ios:build`

- Depends: mobile:ffi:bindings, mobile:ios:sbom, mobile:ios:xcodegen

- **Usage:** `mobile:ios:build`

iOS app for the Simulator (default `--target aarch64-sim --debug`; extra args go to cargo tauri ios build) and its SBOMs (mobile:ios:sbom)

## `mobile:ios:counter-code-check`

- **Usage:** `mobile:ios:counter-code-check`

Host Swift checks of iOS HOTP requests and automatic upgrade eligibility (no Simulator or device)

## `mobile:ios:dev`

- Depends: mobile:ffi:bindings, mobile:ios:xcodegen

- **Usage:** `mobile:ios:dev`

iOS app with hot reload in the Simulator (cargo tauri ios dev)

## `mobile:ios:device`

- **Usage:** `mobile:ios:device`

iOS debug build signed with the match development profiles (apple:sync development), installed on the connected iPhone or IOS_DEVICE (devicectl name or id)

## `mobile:ios:sbom`

- **Usage:** `mobile:ios:sbom`

CycloneDX SBOMs of the iOS app and AutoFill extension (static libraries carry no cargo-auditable data) into target/sbom/ios

## `mobile:ios:testflight`

iOS App Store build signed with the match appstore profiles, uploaded to TestFlight (--no-upload: .ipa only, target/ios/testflight); build number: UTC date.time


- **Usage:** `mobile:ios:testflight [--no-upload]`

### Flags
- **`--no-upload`** — Export the .ipa without uploading

## `mobile:wear:build`

- **Usage:** `mobile:wear:build`

Standalone Wear OS debug APK (pass Gradle tasks such as bundleRelease for an unsigned release bundle)

## `preview:android`

- **Usage:** `preview:android`

Stage one debug APK for aarch64, armv7, i686, x86_64 or wear

## `preview:binaries`

- **Usage:** `preview:binaries`

Build and archive the CLI and SQLite server for one native preview target

## `preview:simulator`

- **Usage:** `preview:simulator`

Archive the built arm64 Simulator app with its extensions and watch app

## `release:build`

- Depends: release:cli-extras

- **Usage:** `release:build`

Release artifacts on this Mac (docs/tech/tooling.md § Release): CLI and server archives and installers for macOS arm64/x86_64 (cargo-dist) into target/distrib, universal desktop .app/.dmg (signed and notarized when RS_PASS_TEAM_ID and ASC_KEY_ID are set)

## `release:cli-extras`

- **Usage:** `release:cli-extras`

Shell completions and the man page of the CLI into target/dist-extra/{completions,man} (cargo-dist includes both in the release archives)

## `release:publish`

- **Usage:** `release:publish`

GitHub release v&lt;version> from release:build output: verify the tagged commit and upload only the recorded files

## `release:test-desktop`

- **Usage:** `release:test-desktop`

Check release inventory, workflows and retries with synthetic artifacts and stubbed tools

## `release:versions`

Copy the workspace version into the app manifests outside Cargo (--check: compare only)


- **Usage:** `release:versions [--check]`

### Flags
- **`--check`** — Fail on a mismatch instead of writing

## `sdk:go:check`

- **Usage:** `sdk:go:check`

Go connect SDK formatting, module metadata, vet and tests

## `sdk:go:direct:build`

- **Usage:** `sdk:go:direct:build`

Build the Rust cdylib and C header for the native Go relay SDK

## `sdk:go:fmt`

- **Usage:** `sdk:go:fmt`

Format the dependency-free Go connect SDK

## `sdk:go:race`

- **Usage:** `sdk:go:race`

Go connect SDK tests with the race detector (host C compiler required)

## `sdk:javascript:browser:check`

- **Usage:** `sdk:javascript:browser:check`

Browser connect SDK in real Chromium against local HTTP fixtures (not deployed connect)

## `sdk:javascript:check`

- **Usage:** `sdk:javascript:check`

Dependency-free Node.js connect SDK public API tests

## `sdk:machine:check`

- **Usage:** `sdk:machine:check`

Verify native Go and JS/WASM direct reads and CLI rotation with a loopback relay

## `sdk:python:check`

- **Usage:** `sdk:python:check`

Dependency-free Python connect SDK public API tests (warnings are errors)

## `sdk:python:direct:build`

- **Usage:** `sdk:python:direct:build`

Build the native direct relay reader and its Python bindings into sdk/python/rspass/_native

## `sdk:python:direct:check`

- Depends: sdk:python:direct:build

- **Usage:** `sdk:python:direct:check`

Exercise the Python direct reader against a local SQLite relay and CLI-managed service account

## `site:assets`

- **Usage:** `site:assets`

Render the static site icons and social card from the brand tile with Playwright Chromium

## `site:check`

- **Usage:** `site:check`

Check the static Pages site on loopback with the UI Playwright installation

## `test`

- **Usage:** `test`

Rust tests (nextest), doctests, JS/TS unit tests
<!-- /mise-tasks -->
