#!/usr/bin/env bash
set -euo pipefail
bash "$(dirname "${BASH_SOURCE[0]}")/source-tree.sh"
pin=$(sed -n 's/^rust = { version = "\([^"]*\)".*/\1/p' mise.toml)
[[ "$pin" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "Invalid Rust pin in mise.toml" >&2; exit 1; }
rustup toolchain install "$pin" --profile minimal
RUSTUP_TOOLCHAIN="$pin" rustc -Vv | grep -Fx "release: $pin"
echo "RUSTUP_TOOLCHAIN=$pin" >> "$GITHUB_ENV"
