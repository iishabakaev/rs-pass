#!/usr/bin/env bash
# Refresh the suite's work volume from the staged inputs, preserving only Linux build caches.
set -euo pipefail
rsync -a --delete --exclude=/target --exclude=node_modules /src/ /work/repo/
mise install
pnpm install --frozen-lockfile
exec "$@"
