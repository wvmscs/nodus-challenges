# Built for each platform on the machine's own architecture, by cross-compilation: no
# emulation (no QEMU). The last stage runs nothing (no RUN): it only copies files.
FROM --platform=$BUILDPLATFORM docker.io/library/rust:1-bookworm AS builder
ARG BUILDARCH
ARG TARGETARCH
ARG CARGO_LOG
COPY contrib/xcargo /usr/local/bin/xcargo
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
    && apt-get install -y cmake protobuf-compiler $cross \
    && rm -rf /var/lib/apt/lists/*; \
    rustup target add "$a-unknown-linux-gnu"
RUN USER=root cargo install cargo-auditable
RUN USER=root cargo new --bin nostr-rs-relay
WORKDIR ./nostr-rs-relay
COPY ./Cargo.toml ./Cargo.toml
COPY ./Cargo.lock ./Cargo.lock
# build dependencies only (caching)
RUN xcargo auditable build --release --locked
# get rid of starter project code
RUN rm src/*.rs

# copy project source code
COPY ./src ./src
COPY ./proto ./proto
COPY ./build.rs ./build.rs

# build auditable release using locked deps; forget the placeholder's build first
# (cargo clean -p does not depend on where cargo puts its intermediate files)
RUN xcargo clean --release -p nostr-rs-relay
# The source commit, in the metrics (nostr_relay_build_info).
ARG SOURCE_COMMIT
RUN xcargo auditable build --release --locked
# What the last stage copies: the program and its empty data folder.
RUN mkdir -p /app/db \
    && cp "target/$(cat /target-arch)-unknown-linux-gnu/release/nostr-rs-relay" /app/

FROM docker.io/library/debian:bookworm-slim

ARG APP=/usr/src/app
ARG APP_DATA=/usr/src/app/db

# Certificates and time zones do not depend on the architecture.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
# The relay runs as uid 1000, as before (the account appuser): the data of an existing
# relay stay its own. The image starts as root; the relay gives its data folder to that
# account, then runs as it (RUN_AS).
COPY --from=builder --chown=1000:1000 /app ${APP}

EXPOSE 8080

ENV TZ=Etc/UTC

ENV RUN_AS=1000:1000
WORKDIR ${APP}

ENV RUST_LOG=info,nostr_rs_relay=info
ENV APP_DATA=${APP_DATA}

# exec: the relay is process 1 and gets the signals itself (SIGTERM to stop, SIGHUP to
# read where it listens again: `docker compose kill -s HUP <service>`).
CMD ["/bin/sh", "-c", "exec ./nostr-rs-relay --db \"$APP_DATA\""]
