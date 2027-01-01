#!/usr/bin/env bash
set -euo pipefail
# One tracked package and one release branch. Never push to the caller's ref.
branch=$(jq -er '
  .prs | if . == [] then "skip"
  elif length == 1 then .[0].head_branch | select(startswith("release-plz-"))
  else error("unexpected release PRs") end' "$1")
[ "$branch" != skip ] || exit 0
git fetch origin "refs/heads/$branch"
git switch --detach FETCH_HEAD
mise run release:versions
mise run release:versions --check
mise run fuzz:check
files=(fuzz/Cargo.lock apps/desktop/src-tauri/tauri.conf.json
  apps/desktop/src-tauri/gen/apple/rs-pass-desktop_iOS/Info.plist)
if ! git diff --quiet -- "${files[@]}"; then
  git -c user.name='github-actions[bot]' -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -s -m 'chore: sync app and fuzz versions' -- "${files[@]}"
  git push origin "HEAD:refs/heads/$branch"
fi
