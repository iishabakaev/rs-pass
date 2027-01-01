#!/usr/bin/env bash
# Only Firefox and the final announce runner may read or change private drafts.
set -euo pipefail
tag=$GITHUB_REF_NAME
export GH_REPO="$GITHUB_REPOSITORY"
repo="repos/$GITHUB_REPOSITORY"
scripts=$(dirname "${BASH_SOURCE[0]}")
case "$1" in
  prepare) node "$scripts/inventory.mjs" targets "$tag" >/dev/null ;;
  announce) node "$scripts/inventory.mjs" announce "$tag" artifacts ;;
  *) exit 1 ;;
esac
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"

lookup() {
  test "$(gh api "$repo/commits/tags/$tag" --jq .sha)" = "$GITHUB_SHA"
  # A failed lookup must never be treated as an absent draft.
  draft=$(gh api --paginate "$repo/releases?per_page=100" | jq -sc --arg tag "$tag" --arg sha "$GITHUB_SHA" '
    if length == 0 or any(.[]; type != "array") then error("Missing release list") else . end |
    [ .[][] | select(.tag_name == $tag) ] |
    if length == 0 then null
    elif length == 1 and .[0].draft == true and .[0].target_commitish == $sha then .[0] | {id,body}
    else error("Expected one draft for this tag and commit") end')
  if [ "$draft" = null ]; then return; fi
  id=$(jq -er .id <<< "$draft")
  [[ "$id" =~ ^[1-9][0-9]*$ ]]
  assets=$(gh api --paginate "$repo/releases/$id/assets?per_page=100" | jq -esc '
    add | if length == (unique_by(.name) | length) and
      all(.[]; .state == "uploaded" and .size > 0 and (.digest | test("^sha256:[0-9a-f]{64}$")))
    then map({name,digest}) else error("Invalid or duplicate draft assets") end')
}

check_notes() {
  jq -e --argjson plan "$RELEASE_PLAN" --argjson draft "$draft" '
    (($draft.body // "") | rtrimstr("\n")) as $old |
    ["", "Release checks pending.", ($plan.announcement_github_body // ""), (.body // "")] |
    map(rtrimstr("\n")) |
    if index($old) != null then true else error("Review existing draft notes before replacing them") end' "$@" >/dev/null
}

lookup
if [ "$1" = prepare ]; then
  if [ "$draft" = null ]; then
    gh release create "$tag" --draft --verify-tag --target "$GITHUB_SHA" \
      --title "$tag" --notes "Release checks pending."
    lookup
  fi
  printf 'tag=%s\ndraft=%s\n' "$tag" "${id:?Missing draft}" >> "$GITHUB_OUTPUT"
  if jq -e 'any(.[]; .name == "rs-pass.xpi")' <<< "$assets" >/dev/null; then
    gh release download "$tag" --pattern rs-pass.xpi --dir target/extension/firefox
    echo "attached=true" >> "$GITHUB_OUTPUT"
    echo "reuse=true" >> "$GITHUB_OUTPUT"
    exit 0
  fi
  # The XPI must be the first upload. Stop before requesting a new signature.
  jq -e 'if length == 0 then true else error("Unexpected draft assets before Firefox signing") end' <<< "$assets" >/dev/null
  check_notes -n
  if [ -f target/retry-firefox/rs-pass.xpi ]; then
    mkdir -p target/extension/firefox
    cp target/retry-firefox/rs-pass.xpi target/extension/firefox/
    echo "reuse=true" >> "$GITHUB_OUTPUT"
  fi
  exit 0
fi

inventory=$RUNNER_TEMP/inventory.json
validate_draft() {
  test "$draft" != null && test "$id" = "${DRAFT_ID:?Missing draft ID}" || return 1
  jq -e --slurpfile approved "$inventory" '
    ($approved[0].hashes) as $hashes |
    any(.[]; .name == "rs-pass.xpi") and
    all(.[]; .name as $name | ($hashes | has($name)) and .digest == ("sha256:" + $hashes[$name]))' \
    <<< "$assets" >/dev/null
  check_notes "$inventory"
}

validate_draft
gh release download "$tag" --pattern rs-pass.xpi --dir "$RUNNER_TEMP"
tar -xOzf "$(jq -er '.paths["rs-pass.app.tar.gz"]' "$inventory")" \
  rs-pass.app/Contents/Resources/extension/firefox/rs-pass.xpi | cmp "$RUNNER_TEMP/rs-pass.xpi" -
test "$(shasum -a 256 "$RUNNER_TEMP/rs-pass.xpi" | cut -d' ' -f1)" = \
  "$(jq -er '.hashes["rs-pass.xpi"]' "$inventory")"
# Resume partial uploads without deleting anything or clobbering a different build.
pending=$(jq -r --argjson assets "$assets" '
  .paths | to_entries[] | select(.key as $file | all($assets[]; .name != $file)) | .value' "$inventory")
if [ -n "$pending" ]; then
  files=()
  while IFS= read -r path; do files+=("$path"); done <<< "$pending"
  gh release upload "$tag" "${files[@]}"
fi
lookup
validate_draft
jq -e --slurpfile approved "$inventory" 'length == ($approved[0].hashes | length)' <<< "$assets" >/dev/null
jq --argjson plan "$RELEASE_PLAN" '{body, prerelease: $plan.announcement_is_prerelease, draft: false}' \
  "$inventory" > "$RUNNER_TEMP/publish.json"
gh api --method PATCH "$repo/releases/$id" --input "$RUNNER_TEMP/publish.json" --silent
