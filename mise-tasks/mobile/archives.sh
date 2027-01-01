#!/usr/bin/env bash

check_archive() {
  local archive=$1 entries path
  shift
  entries=$(unzip -Z1 "$archive") || return 1
  for path in "$@"; do
    if ! grep -Fxq -- "$path" <<< "$entries"; then
      echo "$archive missing $path" >&2
      return 1
    fi
  done
}

check_ipa() {
  local app=Payload/rs-pass.app
  check_archive "$1" \
    "$app/PlugIns/rs-pass-autofill.appex/rs-pass-autofill" \
    "$app/PlugIns/rs-pass-safari.appex/rs-pass-safari" \
    "$app/PlugIns/rs-pass-widget.appex/rs-pass-widget" \
    "$app/Watch/rs-pass-watch.app/rs-pass-watch"
}

check_apk() {
  local flavor=$1 dir apk abi
  local -a libraries=()
  shift
  dir="gen/android/app/build/outputs/apk/$flavor/release"
  apk=$(jq -er --arg variant "${flavor}Release" '
    select(.variantName == $variant and (.elements | length) == 1)
    | .elements[0].outputFile | select(test("^[^/]+[.]apk$"))
  ' "$dir/output-metadata.json") || {
    echo "Expected one release APK in $dir" >&2
    return 1
  }
  for abi in "$@"; do
    libraries+=("lib/$abi/librs_pass_desktop.so" "lib/$abi/libjnidispatch.so")
  done
  check_archive "$dir/$apk" "${libraries[@]}"
}
