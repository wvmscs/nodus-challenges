# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
# blossom2-rs in a container, for Docker rootless (install.sh).
# Built for each platform on the machine's own architecture, by cross-compilation: no
# emulation (no QEMU). The last stage runs nothing (no RUN): it only copies files.
FROM --platform=$BUILDPLATFORM rust:1.92-slim-bookworm AS build
ARG BUILDARCH
ARG TARGETARCH
COPY xcargo /usr/local/bin/xcargo
# blossom-rs builds xdelta3 with bindgen, which needs libclang.
RUN set -e; \
    case "$TARGETARCH" in \
      amd64) a=x86_64 ;; arm64) a=aarch64 ;; \
      *) echo "unsupported platform: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    echo "$a" > /target-arch; \
    cross=""; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      cross="gcc-$(echo "$a" | tr _ -)-linux-gnu libc6-dev-$TARGETARCH-cross"; \
    fi; \
    apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev ca-certificates $cross \
    && rm -rf /var/lib/apt/lists/*; \
    rustup target add "$a-unknown-linux-gnu"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# The source commit, in the metrics (blossom2_build_info).
ARG SOURCE_COMMIT
RUN xcargo build --release --locked \
    && cp "target/$(cat /target-arch)-unknown-linux-gnu/release/blossom2-rs" /blossom2-rs \
    && mkdir /data

FROM debian:bookworm-slim
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /blossom2-rs /usr/local/bin/blossom2-rs
COPY --from=build --chown=10001:10001 /data /data
# The account blossom (uid 10001), without a RUN: the image's files are only copied. The
# image starts as root; the server (and each command) gives /data to that account, then
# runs as it (RUN_AS).
ENV RUN_AS=10001:10001
# Every interface of the container, IPv6 first; the machine chooses what it publishes.
ENV BLOSSOM2_LISTEN=:8000 BLOSSOM2_DATA=/data HOME=/data
EXPOSE 8000
VOLUME /data
# The server answers as it must (health, preflight, list, metrics): `blossom2-rs check`.
HEALTHCHECK --interval=60s --timeout=15s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/blossom2-rs", "check"]
ENTRYPOINT ["/usr/local/bin/blossom2-rs"]
