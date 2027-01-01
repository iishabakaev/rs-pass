# Build the Linux binary first with mise run integration:csi:build.
FROM alpine:3.23
RUN apk add --no-cache ca-certificates
COPY target/csi/rs-pass-csi /usr/local/bin/rs-pass-csi
COPY target/csi/THIRD_PARTY_NOTICES.txt /usr/share/doc/rs-pass-csi/
COPY LICENSE /usr/share/doc/rs-pass-csi/
ENTRYPOINT ["/usr/local/bin/rs-pass-csi"]
