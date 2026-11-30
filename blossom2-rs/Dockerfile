# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
# blossom2-rs in a container, for Docker rootless (install.sh).
FROM rust:1.92-slim-bookworm AS build
# blossom-rs builds xdelta3 with bindgen, which needs libclang.
RUN apt-get update \
    && apt-get install -y --no-install-recommends clang libclang-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /data blossom \
    && mkdir -p /data && chown blossom /data
COPY --from=build /src/target/release/blossom2-rs /usr/local/bin/blossom2-rs
USER blossom
# Every interface of the container, IPv6 first; the machine chooses what it publishes.
ENV BLOSSOM2_LISTEN=:8000 BLOSSOM2_DATA=/data
EXPOSE 8000
VOLUME /data
# The server answers as it must (health, preflight, list, metrics): `blossom2-rs check`.
HEALTHCHECK --interval=60s --timeout=15s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/blossom2-rs", "check"]
ENTRYPOINT ["/usr/local/bin/blossom2-rs"]
