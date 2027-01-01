# Install

Open [GitHub Releases](https://github.com/iishabakaev/rs-pass/releases), choose a [version](../changelog.md) and follow the platform links in its description. Expand **Assets** if needed. Older releases and local Mac builds may lack the menu, some packages, signatures, the full checksum list or GitHub attestations. Files labelled **Source code** and `source.tar.gz` require a build. If your platform is missing, [build from source](#from-source).

The desktop app and CLI work offline. The standalone server supports self-hosting without a subscription or a separate managed service. This is pre-release software without an independent security audit. Use sample data and keep backups. [Manual previews](../tech/release-validation.md#manual-preview-builds) expire and are for testing only.

## Verify a download

Before opening a file, download **SHA256SUMS** from the same release. Calculate the file’s SHA-256 and compare all 64 hexadecimal digits with the line for its exact name. Replace `FILE` with the downloaded filename.

```sh
shasum -a 256 FILE     # macOS
sha256sum FILE         # Linux
```

In PowerShell use `Get-FileHash -Algorithm SHA256 .\FILE`. For APKs you can verify on a computer before transferring the file. **Stop if the file is absent from the list or the digest differs.** For older versions with only an archive and its matching `.sha256`, use e.g. `shasum -a 256 -c rs-pass-cli-aarch64-apple-darwin.tar.xz.sha256`. Checksums detect damaged downloads. They rely on the trustworthiness of the release itself.

## CLI (`rs-pass`)

macOS (Apple silicon, Intel), Linux (x86_64, arm64, glibc), Windows (x86_64).

Extract `rs-pass-cli-<target>.tar.xz` or the Windows ZIP and put `rs-pass` or `rs-pass.exe` on your `PATH`. Apple silicon and Linux ARM64 use `aarch64`. Intel Macs and x64 PCs use `x86_64`. Alternatively, verify and review the installer from your chosen release, then run `sh rs-pass-cli-installer.sh` or `.\rs-pass-cli-installer.ps1` in PowerShell. Installers default to Cargo’s bin directory. See [CLI commands](cli.md).

Shell completions and the man page come from the binary itself, so they match its version; the release archives also hold them in `completions/` and `man/`:

- zsh: `rs-pass completions zsh > ~/.zfunc/_rs-pass` (with `fpath+=~/.zfunc` before `compinit` in `~/.zshrc`)
- bash: `rs-pass completions bash > ~/.local/share/bash-completion/completions/rs-pass`
- fish: `rs-pass completions fish > ~/.config/fish/completions/rs-pass.fish`
- PowerShell: `rs-pass completions powershell | Out-String | Invoke-Expression` in `$PROFILE`; elvish: `rs-pass completions elvish`
- Man page: `rs-pass man | man -l -` (macOS: `rs-pass man > rs-pass.1 && man ./rs-pass.1`)

## Desktop app

| Platform | File | Install |
|---|---|---|
| macOS (Apple silicon, Intel) | `rs-pass_<version>_universal.dmg` | Open, drag rs-pass to Applications |
| Linux x64 | `rs-pass_<version>_amd64.AppImage` | Make executable with `chmod +x` and run. Requires FUSE 2. |
| Debian, Ubuntu | `rs-pass_<version>_amd64.deb` | `sudo apt install ./rs-pass_<version>_amd64.deb` |
| Fedora, openSUSE, RHEL | `rs-pass-<version>-1.x86_64.rpm` | `sudo dnf install ./rs-pass-<version>-1.x86_64.rpm` |
| Linux arm64 | `rs-pass_<version>_aarch64.AppImage`, `rs-pass_<version>_arm64.deb`, or `rs-pass-<version>-1.aarch64.rpm` | Use the matching package for your distribution |
| Windows 11 on ARM | `rs-pass_<version>_arm64_en-US.msi` | Run the installer |
| Windows 10/11 x64 | `rs-pass_<version>_x64_en-US.msi` | Run the installer |

- The public tag workflow requires a Developer ID signature and notarization for macOS. The alternative `rs-pass.app.tar.gz` contains the same universal app. Extract with `tar -xzf rs-pass.app.tar.gz` to preserve permissions. Local or older builds can be unsigned and lack biometric unlock.
- Windows MSI files are unsigned. SmartScreen may warn. Keep system protections enabled and verify the source and checksum before proceeding. [Windows Installer](https://learn.microsoft.com/en-us/windows/win32/msi/productversion) ignores the fourth version field. Check the installed version when switching between candidates and the stable release with the same three numbers.
- Linux desktop packages target the Ubuntu 24.04 generation of glibc or newer. The DEB and RPM pull in WebKitGTK 4.1 and Ayatana AppIndicator for the tray. On Ubuntu 24.04, AppImage users may need `libfuse2t64`.
- The desktop app includes the browser native messaging host; turn on the browser extension in Settings ([browser-extension.md](browser-extension.md)).

Uninstalling the app keeps your vault files.

## Browser extension

Install the matching desktop app. For Chromium and Firefox, enable the browser family in Settings → Browser extension. Both are also bundled with the desktop. After installation, [pair the extension](browser-extension.md#setup) with the running desktop app.

- **Chromium** — extract `rs-pass-chromium.zip` to a permanent folder. In the extensions page enable developer mode and use **Load unpacked** on the folder containing `manifest.json`.
- **Firefox** — in `about:addons`, use the gear menu → **Install Add-on From File…** and choose the Mozilla-signed `rs-pass.xpi`.
- **Safari on macOS 14+** — extract `rs-pass-safari-universal.zip`, move “rs-pass for Safari” to Applications, open it and enable the extension in Safari settings. The companion supports Apple silicon and Intel.

## Mobile

Stable public tag builds include two signed APKs. Release candidates omit them because the Android version code cannot uniquely identify a candidate.

- **Android** — download `rs-pass-android-universal.apk` (32- and 64-bit ARM and x86). Open the verified APK, grant installation permission only to the source you use, then revoke that permission. Updates require a matching signing certificate. A Play build may use a different key. Back up your vault before changing channels.
- **Wear OS** — install `rs-pass-wear-os.apk` on the watch, for example with `adb -s WATCH_SERIAL install -r rs-pass-wear-os.apk` from a paired computer. The standalone watch app generates passphrases. It does not open your vault.
- **iOS, iPadOS and watchOS** — use the App Store when available or an invitation to an active TestFlight build. The iPhone build includes the Apple Watch app. Safari on iPhone and iPad comes with the mobile app. The release page supplies no device IPA, Play AAB or simulator installer.

There is no public store release yet. See [mobile features and requirements](mobile.md).

## Sync server

Choose the **SQLite server** column for the same targets as the CLI. Unpack `rs-pass-server-<target>.tar.xz` (Windows uses `.zip`) and run `./rs-pass-server --help` or `.\rs-pass-server.exe --help`. Separate `rs-pass-server-installer.sh` and `.ps1` installers follow the CLI procedure. The standalone build includes SQLite. [Opening a vault in the browser](server.md#open-a-vault-in-the-browser) requires separate web assets. Check [TLS and upgrade requirements](server.md#tls) before switching clients. See [server configuration, Docker and PostgreSQL builds](server.md#run).

## From source

Install Git and [mise](https://mise.jdx.dev). Review the [pinned tools and tasks](../../mise.toml) before trusting the project in mise. For Linux desktop builds, install the [development packages including WebKitGTK 4.1](../../.github/actions/setup/action.yml#L38-L45) and, for AppImage, [`patchelf`](../../.github/workflows/desktop-release.yml).

These commands install the CLI and build the desktop app from `main`. This is pre-release software without a security audit. Try [combining a shared folder and a server](sync.md#modes) on a fresh vault with fictional data. Keep an independent copy of important passwords.

```sh
git clone --branch main https://github.com/iishabakaev/rs-pass &&
cd rs-pass &&
mise install &&
mise exec -- pnpm install --frozen-lockfile &&
mise exec -- cargo install --locked --path apps/cli &&
mise run desktop:build
```

Look for `rs-pass` in `~/.cargo/bin` and desktop bundles in `target/release/bundle/`. To select one format for your platform, use `mise run desktop:build --bundles deb` (or `appimage`, `rpm`, `msi`, `dmg`). See the [development setup](../../CONTRIBUTING.md).

For a specific release, replace `main` in the clone command with its published tag and follow `docs/product/install.md` and `docs/product/sync.md` from that checkout. Older versions can have different limits. For example, [v0.1.0](../changelog.md#010---2026-10-25) supports only one sync method per vault.
