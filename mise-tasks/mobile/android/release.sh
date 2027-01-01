#!/usr/bin/env bash

fail_release() {
  echo "$1" >&2
  exit 1
}

# Tauri's SemVer mapping is injective only with bounded minor and patch numbers.
release_version() {
  version_name=${RELEASE_TAG#v}
  [[ $RELEASE_TAG == v* && $version_name =~ ^(0|[1-9][0-9]{0,3})[.](0|[1-9][0-9]{0,2})[.](0|[1-9][0-9]{0,2})$ ]] ||
    fail_release 'Expected a stable vX.Y.Z tag with minor and patch below 1000'
  version_code=$((BASH_REMATCH[1] * 1000000 + BASH_REMATCH[2] * 1000 + BASH_REMATCH[3]))
  (( version_code >= 1 && version_code <= 2100000000 )) || fail_release 'Invalid Android versionCode'
}

apk_sha256() {
  [[ -s "$1" && -f "$1" && ! -L "$1" ]] || fail_release 'Expected a regular APK'
  shasum -a 256 < "$1" | cut -d' ' -f1
}

record_apks() {
  local phone wear
  phone=$(apk_sha256 "$1")
  wear=$(apk_sha256 "$2")
  printf 'android-sha256=%s\nwear-sha256=%s\n' "$phone" "$wear" >> "${GITHUB_OUTPUT:?}"
}
