# Firefox signing

The desktop can distribute a Mozilla-signed XPI for Firefox's **Install Add-on From File…** command. Self-distribution uses Mozilla's `unlisted` channel. Firefox verifies the signature during installation; the add-on then remains installed after browser restart. See [Mozilla's signing overview](https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/).

## Sign the current build

Create [AMO API credentials](https://addons.mozilla.org/developers/addon/api/key/) for the account that owns `rs-pass@rs-pass.dev`. Set `WEB_EXT_API_KEY` and `WEB_EXT_API_SECRET` in the process environment. `AMO_JWT_ISSUER` and `AMO_JWT_SECRET` are accepted aliases. The ignored `mise.local.toml` `[env]` section is also supported. Never commit credentials or pass them in command arguments.

Run `mise run extension:firefox:sign`. The task installs its pinned `web-ext` CLI through mise, builds the Firefox extension, uploads readable sources, submits the add-on to Mozilla, downloads the signed XPI, and validates its payload against the build before saving:

- Cache: `target/extension/firefox/rs-pass.xpi`.
- Desktop resource input: `extension/.output/firefox-mv3/rs-pass.xpi`.

Failed signing or payload checks retain downloaded artifacts under `target/extension/firefox-sign.*` for inspection and recovery; an approved version does not need to be submitted again.

The submitted license is MPL-2.0. `web-ext` 10.8.0 is MPL-2.0 and runs only as a build tool. The API and source upload flags follow [Mozilla's command reference](https://extensionworkshop.com/documentation/develop/web-ext-command-reference/). Mozilla approval can take longer than the command's timeout; check the AMO submission before retrying. A version already submitted to AMO may require increasing the workspace version before a new submission.

## Browser versions

The shipped manifest keeps `0.1.0`. For later releases Chromium and Firefox compare four numeric components. The first three come from the workspace version, each in `0…65535`. The fourth is the candidate number for `-rc.1` through `-rc.65534`, or `65535` for the stable release. Thus `0.2.0-rc.1`, `0.2.0-rc.2` and `0.2.0` install in order as `0.2.0.1`, `0.2.0.2` and `0.2.0.65535`. Chromium displays the workspace version via `version_name`. Firefox shows the numeric version.

The distribution ZIP keeps the name `rs-pass-<workspace-version>-<browser>.zip`, including any RC suffix. Signing removes the previous source ZIP for that workspace version before running WXT and stops if the build fails to produce a fresh archive.

## Readable sources and reproduction

WXT and the [pre-upload check](../../mise-tasks/extension/firefox/stage.mjs) use the same [list of allowed inputs](../../mise-tasks/extension/firefox/inputs.ts). The source ZIP contains that list, the selected extension and `ui/src` files, build configuration, manifests, workspace version, pnpm catalog and lockfile, license notices and this guide. It excludes `.test` and `.spec` modules. The archive is `extension/.output/rs-pass-<workspace-version>-sources.zip`. Sign from a clean checkout. The task requires tracked inputs and AMO metadata matching `HEAD`. It rejects links and unexpected files in the selected trees, then verifies both ZIPs against the files on disk before staging the submission. Review new asset types and locales when updating the list.

To reproduce the Firefox payload from the archive, install Node 24.22.0 and pnpm 12.14.0, then run from its root:

```sh
pnpm install --frozen-lockfile
pnpm --filter @rs-pass/extension build:firefox
```

The resulting payload is in `extension/.output/firefox-mv3`. Signing adds `META-INF` entries and can reformat `manifest.json` without changing its JSON contents.

Extension styles disable automatic Tailwind scanning and use explicit source directories. This keeps unrelated files and installed dependencies from changing the generated CSS between the repository and the source archive.

## Rebuilds and stale packages

`mise run extension:dev` builds both browsers, then stages a cached XPI only if every payload filename matches the current Firefox output. It compares `manifest.json` as JSON so Mozilla's formatting is accepted; every other file must match byte for byte. The check excludes Mozilla's `META-INF` signature entries and the staged `rs-pass.xpi` itself. A missing, malformed, unsigned, or stale cached package is omitted; the unpacked development workflow still works.

The typed `xtask` validator checks ZIP header consistency and duplicate names in the central directory before reading the payload without extracting paths. It rejects duplicate decoded names, unsafe paths, symlinks, missing or extra payload files, byte mismatches, and absent signature metadata. It bounds archive payload size. Firefox verifies the cryptographic signature during installation.

## Releases

The desktop bundle includes the matched XPI beside `manifest.json` under `extension/firefox/`. The GitHub release also includes the same file as a standalone `rs-pass.xpi`.

- Local release. Sign the release version with `mise run extension:firefox:sign` before `mise run release:build`. The build verifies the cached XPI against a fresh Firefox build and compares it byte for byte with the copy inside the finished macOS app. It copies that resource to `target/distrib/rs-pass.xpi`. The `release:publish` task repeats the comparison before pushing the tag.
- GitHub Actions. Configure `WEB_EXT_API_KEY` and `WEB_EXT_API_SECRET` as repository secrets. The [tagged release workflow](tooling.md#release) signs once and attaches the XPI to the draft. A retry verifies the draft XPI or recovers the signing artifact from the same run. Each runner checks the XPI against the signing job’s SHA-256 and validates its contents against the shared Firefox build. The macOS runner checks the bundled XPI before upload. The final job downloads the draft XPI and compares it byte for byte with the desktop archive. Manual runs of the desktop workflow produce development bundles with temporary Firefox installation.

Tagged builds stop when the XPI is missing or differs from the current payload. If Mozilla already signed the version and the release upload failed, download the approved XPI from the AMO developer dashboard. Rebuild Firefox and place the approved file at `target/extension/firefox/rs-pass.xpi`, then run `mise run extension:firefox:stage-release` to validate it. For Actions, attach the validated `rs-pass.xpi` to the [draft for the same tag and commit](release-validation.md#public-release-setup) before retrying. Stop if the draft already has a different XPI.
