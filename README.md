<img src="assets/brand/tile.svg" width="80" alt="">

# rs-pass

An offline-first password manager. Create an encrypted vault on your device, use it from the desktop app or CLI, and choose how to sync it. You can use rs-pass without a server or subscription.

**Pre-release and unaudited.** Try it with sample data. Keep an independent backup and avoid storing your only copy of important credentials here.

[Website](https://iishabakaev.github.io/rs-pass/) · [Downloads](#downloads) · [Installation](docs/product/install.md) · [User guide](docs/product/guide/README.md) · [Features](docs/product/features.md) · [Get help](.github/SUPPORT.md)

## Downloads

The first public release is in preparation. [Build from source](docs/product/install.md#from-source) or try a [preview](docs/tech/release-validation.md#manual-preview-builds) with sample data. Sign in to GitHub, open a successful manual run and scroll to **Artifacts**. Test downloads expire after three days and lack release signing.

- [Desktop release](https://github.com/iishabakaev/rs-pass/actions/workflows/desktop-release.yml) builds the macOS, Windows and Linux apps.
- [Preview builds](https://github.com/iishabakaev/rs-pass/actions/workflows/preview.yml) includes the CLI and SQLite server, Android and Wear OS debug APKs, Safari for macOS and the iOS Simulator app. The simulator archive cannot be installed on an iPhone.

Once a version is published on [GitHub Releases](https://github.com/iishabakaev/rs-pass/releases), use the platform links in its description or expand **Assets**. [Verify the download](docs/product/install.md#verify-a-download) against `SHA256SUMS` from the same release before installing. Release candidates omit the Android and Wear OS APKs.

- **Desktop** — open the universal macOS DMG, run the matching Windows MSI or choose AppImage, DEB or RPM for Linux. Windows and Linux support x64 and ARM64.
- **CLI and server** — unpack each tool separately for macOS or Linux (x64 or ARM64) or Windows x64. Both work without a hosted account.
- **Phones and watches** — [install the signed APKs](docs/product/install.md#mobile) separately on Android and Wear OS. iPhone, iPad and Apple Watch require an App Store release or TestFlight invitation when available.
- **Browsers** — [pair with the desktop](docs/product/browser-extension.md#setup). Load the extracted Chromium folder, install the signed Firefox XPI or open the Safari companion app on macOS.

## Try it locally

**Desktop.** Check the [installation guide](docs/product/install.md) for platform requirements and checksum instructions. Use a matching package if the release includes one. Otherwise, build from source on macOS, Linux or Windows. Linux desktop builds need WebKitGTK 4.1 development packages.

From the repository root with [mise](https://mise.jdx.dev/) installed and activated, set up the tools and start the desktop app in development mode.

```sh
mise install
pnpm install --frozen-lockfile
mise run dev
```

For a local bundle, run `mise run desktop:build`. On [first launch](docs/product/guide/first-run.md), choose a master password, save the Emergency Kit offline and add a sample login. You need both the password and the kit’s Secret Key on a new device.

**CLI.** After tool setup, run the following in a private terminal with Cargo’s bin directory on your PATH. Start with a fresh profile. `init` prints the Emergency Kit to the terminal. Keep it out of logs and screen recordings.

```sh
cargo install --locked --path apps/cli
rs-pass init
rs-pass add login --title Example --generate
rs-pass list
```

See the [CLI reference](docs/product/cli.md) for vault selection and commands. The CLI and desktop share the default vault. Skip `init` if you already created it.

To try [ML-DSA-65 and Ed25519 signatures](docs/tech/post-quantum.md#application-signatures) on logins and notes, follow the [local V2 guide](docs/product/cli.md#local-v2). This CLI mode keeps a separate file and Emergency Kit. It cannot sync with your account or migrate an existing vault.

**Browsers and phones.** Set up [Chromium or Firefox](docs/product/browser-extension.md) through the desktop app. Safari on macOS uses a separate app. The [iOS and Android apps](docs/product/mobile.md) are pre-release with no public store release yet.

## Choose how to sync

- **Shared folder** — use a folder synced by a provider such as Syncthing or iCloud Drive.
- **Direct** — pair devices for peer-to-peer sync.
- **Self-hosted server** — run [rs-pass-server](docs/product/server.md) from a release archive, from source or with Docker. Relay mode forwards encrypted logs. Vault database mode also offers read-only browser access.

You can [combine sync methods](docs/product/sync.md) or keep a vault local.

## Licensing and participation

The apps, CLI, core, browser extension and both self-hosted server modes are free and open source under [MPL-2.0](LICENSE). You can build and run them from this repository without an account with the project. See [pricing and service access](docs/product/monetization.md).

[Contribute](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Community guidelines](.github/CODE_OF_CONDUCT.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

Explore the [documentation index](docs/README.md), [technical design](docs/tech/README.md), [threat model](docs/tech/threat-model.md) and [release checks](docs/tech/release-validation.md).
