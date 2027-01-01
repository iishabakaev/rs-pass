#!/usr/bin/env bash
# A forced addition can be tracked even if export-ignore hides it from the archive.
set -euo pipefail
private=$(git ls-tree --name-only "${1:-HEAD}" -- hosted mise-tasks/hosted)
if [ -n "$private" ]; then
  echo "Private service files or gitlink in the release tree" >&2
  exit 1
fi
