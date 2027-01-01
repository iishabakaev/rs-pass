# Linux image for `mise run e2e:desktop` and `e2e:extension:firefox` (compose.yaml): WebKitGTK,
# WebKitWebDriver, Xvfb, mise, libasound2 (Firefox, downloaded at run time).
# Toolchains come from mise.toml at run time (cached in the home volume), not baked in.
FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac

ARG DEBIAN_FRONTEND=noninteractive
# Tauri libraries: keep in step with .github/actions/setup/action.yml (the CI source of the list).
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl file git pkg-config rsync \
      libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev \
      libsoup-3.0-dev libjavascriptcoregtk-4.1-dev libssl-dev \
      webkit2gtk-driver xvfb libasound2t64 \
    && rm -rf /var/lib/apt/lists/*

# Installer verifies the release checksum.
ARG MISE_VERSION=v2026.10.7
RUN curl -fsSL https://mise.run | MISE_VERSION=${MISE_VERSION} MISE_INSTALL_PATH=/usr/local/bin/mise sh

# E2E builds the Rust app directly and skips the platform bundler.
ENV MISE_YES=1 \
    MISE_DISABLE_TOOLS=tauri-cli \
    MISE_TRUSTED_CONFIG_PATHS=/work/repo \
    PATH=/root/.local/share/mise/shims:${PATH}
WORKDIR /work/repo
COPY entrypoint.sh /usr/local/bin/e2e-entrypoint
ENTRYPOINT ["e2e-entrypoint"]
