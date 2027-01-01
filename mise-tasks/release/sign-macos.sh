#!/usr/bin/env bash
# Tag builds must never fall back to an unsigned desktop app.
set +x
set -euo pipefail
: "${ASC_KEY_P8:?Missing Apple key}" "${ASC_KEY_ID:?Missing key ID}" "${ASC_ISSUER_ID:?Missing issuer}"
: "${MATCH_PASSWORD:?Missing match password}" "${MATCH_GIT_PRIVATE_KEY:?Missing deploy key}" "${RS_PASS_MATCH_REPO:?Missing match repo}"
[[ ${RS_PASS_TEAM_ID:-} =~ ^[A-Z0-9]{10}$ ]]
work=$(mktemp -d "$RUNNER_TEMP/desktop-sign.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP
export ASC_KEY_PATH="$work/key.p8"
(umask 077; printf '%s\n' "$ASC_KEY_P8" > "$ASC_KEY_PATH")
unset ASC_KEY_P8
mkdir -p "$HOME/.ssh"
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' >> "$HOME/.ssh/known_hosts"
export RS_PASS_RELEASE_DMG="target/$TAURI_TARGET/release/bundle/dmg/rs-pass_${RELEASE_TAG#v}_universal.dmg"
mise run desktop:build:signed
requirement="anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"$RS_PASS_TEAM_ID\""
for artifact in "target/$TAURI_TARGET/release/bundle/macos/rs-pass.app" "$RS_PASS_RELEASE_DMG"; do
  codesign --verify --strict --all-architectures -R="$requirement" "$artifact"
done
