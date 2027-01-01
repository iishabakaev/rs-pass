# Shared by the browser release jobs, never by the local or manual preview builds.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${GITHUB_EVENT_NAME:-} == push && ${GITHUB_REF:-} =~ ^refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[1-9][0-9]*)?$ ]]
[[ ${RUNNER_TEMP:-} == /* && -d $RUNNER_TEMP ]]
export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
version=${GITHUB_REF#refs/tags/v}
readonly output="$MISE_PROJECT_ROOT/target/browser-release"
readonly app_name="rs-pass for Safari.app"
plugin="Contents/PlugIns/rs-pass Safari Extension.appex"
host_path="Contents/MacOS/rs-pass-native-host"

regular_tree() {
  local special
  special=$(find "$1" ! -type d ! -type f -print)
  [[ -z "$special" ]] || { echo "Unexpected link or special file in browser package" >&2; exit 1; }
}

check_universal() {
  [[ -f $1 && -x $1 && -s $1 ]]
  lipo "$1" -verify_arch arm64 x86_64
}

check_safari() {
  local app="${1:-$output}/$app_name" bundle
  local ext="$app/$plugin"
  for bundle in "$app" "$ext"; do
    test "$(plutil -extract CFBundleShortVersionString raw "$bundle/Contents/Info.plist")" = "${version%%-*}"
  done
  check_universal "$app/Contents/MacOS/rs-pass for Safari"
  check_universal "$ext/Contents/MacOS/rs-pass Safari Extension"
  check_universal "$ext/$host_path"
  jq -e --arg version "$version" '
    .manifest_version == 3 and .version == $version and
    (.permissions | contains(["nativeMessaging", "contextMenus"]))
  ' "$ext/Contents/Resources/manifest.json" >/dev/null
}
