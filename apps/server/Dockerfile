# syntax=docker/dockerfile:1
# Build from the repository root: docker build -f apps/server/Dockerfile .
# FEATURES=postgres adds the Postgres backend.

# Toolchain pinned in mise.toml.
FROM rust:1.99.1-bookworm AS build
ARG FEATURES=""
WORKDIR /src
COPY . .
RUN rustup target add wasm32-unknown-unknown
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install --locked wasm-bindgen-cli --version 0.2.129
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p rs-pass-server --features "${FEATURES}" \
    && bash mise-tasks/build/server/web \
    && install -D target/release/rs-pass-server /out/rs-pass-server \
    && mv target/web-vault /out/web-vault \
    && mkdir -p /out/data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/rs-pass-server /usr/local/bin/rs-pass-server
COPY --from=build /out/web-vault /usr/local/share/rs-pass/web-vault
COPY LICENSE /usr/local/share/rs-pass/LICENSE
COPY THIRD_PARTY_NOTICES.md /usr/local/share/rs-pass/THIRD_PARTY_NOTICES.md
COPY --from=build --chown=nonroot:nonroot /out/data /data
ENV RS_PASS_SERVER_LISTEN=0.0.0.0:8080 \
    RS_PASS_SERVER_DATABASE_URL=sqlite:///data/rs-pass-server.sqlite3 \
    RS_PASS_SERVER_WEB_VAULT_ASSETS=/usr/local/share/rs-pass/web-vault
USER nonroot
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD ["/usr/local/bin/rs-pass-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/rs-pass-server"]
CMD ["serve"]
