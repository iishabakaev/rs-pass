# Sourced by the apple:* tasks (docs/tech/apple-signing.md): team, App Store Connect API key,
# match password, fastlane from fastlane/Gemfile.lock.
: "${RS_PASS_TEAM_ID:?Apple team ID}"
: "${ASC_KEY_ID:?App Store Connect API key ID}"
ASC_ISSUER_ID="${ASC_ISSUER_ID:-$(cat "$HOME/.appstoreconnect/issuer_id" 2>/dev/null || true)}"
: "${ASC_ISSUER_ID:?App Store Connect issuer ID (or ~/.appstoreconnect/issuer_id)}"
export ASC_ISSUER_ID
export ASC_KEY_PATH="${ASC_KEY_PATH:-$HOME/.appstoreconnect/AuthKey_$ASC_KEY_ID.p8}"
[ -f "$ASC_KEY_PATH" ] || { echo "ASC_KEY_PATH: no file $ASC_KEY_PATH" >&2; exit 1; }
# Xcode for fastlane and devicectl; the global xcode-select may stay on the Command Line Tools.
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"
export BUNDLE_GEMFILE="$MISE_PROJECT_ROOT/fastlane/Gemfile" BUNDLE_FROZEN=true
export FASTLANE_SKIP_UPDATE_CHECK=1 FASTLANE_HIDE_CHANGELOG=1 FASTLANE_OPT_OUT_USAGE=YES

# Login keychain item rs-pass-match locally; the MATCH_PASSWORD secret in CI.
match_password() {
  if [[ ! ${RS_PASS_MATCH_REPO:-} =~ ^[a-zA-Z0-9]+(-[a-zA-Z0-9]+)*/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ || $RS_PASS_MATCH_REPO == *.git ]]; then
    echo "Set RS_PASS_MATCH_REPO to owner/repo" >&2
    exit 1
  fi
  [ -n "${MATCH_PASSWORD:-}" ] && return
  MATCH_PASSWORD=$(security find-generic-password -s rs-pass-match -a match -w 2>/dev/null) || {
    echo "no match password: login keychain item rs-pass-match (docs/tech/apple-signing.md § Rotation)" >&2
    exit 1
  }
  export MATCH_PASSWORD
}

fastlane() {
  bundle install --quiet
  (cd "$MISE_PROJECT_ROOT" && bundle exec fastlane "$@")
}
