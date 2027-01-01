#!/usr/bin/env bash
set -euo pipefail
# WiX rejects a nonnumeric SemVer prerelease. This override only changes the
# internal MSI version. Tauri still names each file with the workspace version.
if [[ $TAURI_BUNDLES == msi ]]; then
  version=$(node -p "require('./apps/desktop/src-tauri/tauri.conf.json').version")
  if [[ $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)-rc\.([1-9][0-9]*)$ ]]; then
    (( BASH_REMATCH[2] < 65535 ))
    mkdir -p target
    printf '{"bundle":{"windows":{"wix":{"version":"%s.%s"}}}}\n' \
      "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" > target/wix-release.json
    exec mise run desktop:build --config "$PWD/target/wix-release.json"
  fi
fi
exec mise run desktop:build
