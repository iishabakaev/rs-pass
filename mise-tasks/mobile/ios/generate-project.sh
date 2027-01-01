#!/usr/bin/env bash
set -euo pipefail

base=rs-pass-desktop_iOS/rs-pass-desktop_iOS.entitlements
export RS_PASS_IOS_BUILD_NUMBER=${RS_PASS_IOS_BUILD_NUMBER:-${RS_PASS_VERSION:?}}
export RS_PASS_IOS_MULTICAST=${RS_PASS_IOS_MULTICAST:-0}
case "$RS_PASS_IOS_MULTICAST" in
    0) export RS_PASS_IOS_ENTITLEMENTS=$base ;;
    1) export RS_PASS_IOS_ENTITLEMENTS=rs-pass-desktop.xcodeproj/Multicast.entitlements ;;
    *) echo "RS_PASS_IOS_MULTICAST must be 0 or 1" >&2; exit 1 ;;
esac

mkdir -p Externals assets build/Plists
xcodegen generate --quiet
if [[ "$RS_PASS_IOS_MULTICAST" == 1 ]]; then
    cp "$base" "$RS_PASS_IOS_ENTITLEMENTS"
    /usr/libexec/PlistBuddy -c 'Add :com.apple.developer.networking.multicast bool true' "$RS_PASS_IOS_ENTITLEMENTS"
fi
