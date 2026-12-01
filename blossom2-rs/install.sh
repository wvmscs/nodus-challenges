#!/bin/sh
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs or updates blossom2-rs with Docker rootless, under the account that runs it.
# Never as root. Run again to update: the files and the register are kept.
#
#   BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
#
# Settings (environment):
#   BLOSSOM2_PUBLIC_URL      public address, behind the HTTPS front of the machine (required)
#   BLOSSOM2_IMAGE           image to use (default ghcr.io/wvmscs/blossom2-rs:latest);
#                            if it cannot be fetched, the image is built here
#   BLOSSOM2_PORT            port of the machine for the HTTPS front (default 8000)
#   BLOSSOM2_PUBLISH         where the machine publishes the port of the container, the
#                            administrator's choice, comma-separated (docker -p):
#                            default "[::1]:$BLOSSOM2_PORT,127.0.0.1:$BLOSSOM2_PORT"
#                            (loopback, IPv6 first; without IPv6 in Docker, IPv4 only),
#                            e.g. ":8000" for every interface; "none": not published
#                            (with a Unix socket in the folder of the files)
#   BLOSSOM2_LISTEN          where the server listens in the container (default ":8000";
#                            e.g. "unix:/data/blossom2.sock?mode=660" with
#                            BLOSSOM2_PUBLISH=none: the front uses $BLOSSOM2_DATA/blossom2.sock).
#                            Later, without a restart:
#                            docker exec blossom2 blossom2-rs listen <endpoints>
#   BLOSSOM2_METRICS_LISTEN  where the server gives its metrics in the container
#                            (default: empty, no metrics; e.g. "unix:/data/metrics.sock")
#   BLOSSOM2_DATA            folder of the files and the register (default ~/.blossom2/data)
#   BLOSSOM2_MAX_TOTAL_GB    all the files, at most (default 50)
#   BLOSSOM2_MAX_FILE_MIB    one file, at most (default 32)
#   BLOSSOM2_KEEP_DAYS       days a file is kept (default 14)
#   BLOSSOM2_REGISTER_DAYS   days the register keeps a deposit (default 365)
#   BLOSSOM2_POW_SMALL       proof of work, bits, up to BLOSSOM2_POW_SMALL_MAX_KIB (default 20)
#   BLOSSOM2_POW_LARGE       proof of work, bits, beyond (default 24)
#   BLOSSOM2_TRUSTED_PROXY   addresses whose X-Forwarded-For is read (default *: by
#                            default the port is on the loopback, only the front of the
#                            machine reaches it; set it when you publish elsewhere)
set -eu

if [ "$(id -u)" = 0 ]; then
    echo "blossom2-rs: do not run this as root; run it as the account of the service." >&2
    exit 1
fi
: "${BLOSSOM2_PUBLIC_URL:?give BLOSSOM2_PUBLIC_URL, e.g. https://blossom.example.org}"
IMAGE="${BLOSSOM2_IMAGE:-ghcr.io/wvmscs/blossom2-rs:latest}"
PORT="${BLOSSOM2_PORT:-8000}"
PUBLISH="${BLOSSOM2_PUBLISH:-[::1]:$PORT,127.0.0.1:$PORT}"
DATA="${BLOSSOM2_DATA:-$HOME/.blossom2/data}"
HERE="$(cd "$(dirname "$0")" && pwd)"

if ! command -v docker >/dev/null 2>&1; then
    echo "blossom2-rs: docker not found. Install Docker rootless for this account:" >&2
    echo "  https://docs.docker.com/engine/security/rootless/" >&2
    exit 1
fi
if ! docker info --format '{{.SecurityOptions}}' 2>/dev/null | grep -q rootless; then
    echo "blossom2-rs: this docker is not Docker rootless; it is refused (no root)." >&2
    echo "  https://docs.docker.com/engine/security/rootless/" >&2
    exit 1
fi

mkdir -p "$DATA"
echo "==> Image $IMAGE"
if ! docker pull "$IMAGE" >/dev/null 2>&1; then
    echo "==> Not fetched: build of the image here"
    IMAGE=blossom2-rs:local
    docker build -t "$IMAGE" "$HERE"
fi

if docker container inspect blossom2 >/dev/null 2>&1; then
    echo "==> The container in use stops (the files stay in $DATA)"
    docker rm -f blossom2 >/dev/null
fi
# The arguments -p of docker for the addresses of $1 (comma-separated; "none": none).
publish_args() {
    [ "$1" = none ] && return 0
    old_ifs=$IFS
    IFS=,
    for a in $1; do
        a=$(echo "$a" | tr -d ' ')
        [ -n "$a" ] && printf ' -p %s:8000' "$a"
    done
    IFS=$old_ifs
}

start() {
    # shellcheck disable=SC2046 # one argument per -p, without spaces
    docker run -d --name blossom2 --restart unless-stopped \
        $(publish_args "$1") \
        -v "$DATA:/data" \
        -e BLOSSOM2_LISTEN="${BLOSSOM2_LISTEN:-:8000}" \
        -e BLOSSOM2_METRICS_LISTEN="${BLOSSOM2_METRICS_LISTEN:-}" \
        -e BLOSSOM2_PUBLIC_URL="$BLOSSOM2_PUBLIC_URL" \
        -e BLOSSOM2_MAX_TOTAL_GB="${BLOSSOM2_MAX_TOTAL_GB:-50}" \
        -e BLOSSOM2_MAX_FILE_MIB="${BLOSSOM2_MAX_FILE_MIB:-32}" \
        -e BLOSSOM2_KEEP_DAYS="${BLOSSOM2_KEEP_DAYS:-14}" \
        -e BLOSSOM2_REGISTER_DAYS="${BLOSSOM2_REGISTER_DAYS:-365}" \
        -e BLOSSOM2_POW_SMALL="${BLOSSOM2_POW_SMALL:-20}" \
        -e BLOSSOM2_POW_LARGE="${BLOSSOM2_POW_LARGE:-24}" \
        -e BLOSSOM2_TRUSTED_PROXY="${BLOSSOM2_TRUSTED_PROXY:-*}" \
        "$IMAGE" >/dev/null
}

echo "==> Start for $BLOSSOM2_PUBLIC_URL, published on $PUBLISH"
if ! start "$PUBLISH"; then
    # Docker without IPv6: the IPv4 addresses only, when there are some.
    V4=$(echo "$PUBLISH" | tr ',' '\n' | tr -d ' ' | grep -v '^\[' | paste -sd, -)
    if [ -n "$V4" ] && [ "$V4" != "$PUBLISH" ]; then
        echo "==> IPv6 refused by Docker: published on $V4"
        docker rm -f blossom2 >/dev/null 2>&1 || true
        PUBLISH=$V4
        start "$PUBLISH"
    else
        exit 1
    fi
fi

sleep 3
if docker exec blossom2 blossom2-rs check; then
    echo "==> blossom2-rs answers (published on $PUBLISH)"
else
    echo "==> blossom2-rs does not answer as it must: docker logs blossom2" >&2
fi
echo "Host commands: docker exec blossom2 blossom2-rs --help"
echo "  (block, unblock, blocked, quarantine, register, check, metrics, listen)"
if ! systemctl --user is-enabled docker >/dev/null 2>&1; then
    echo "Note: so that it starts again after a reboot, run 'systemctl --user enable docker'"
    echo "      (and once, by the administrator: 'loginctl enable-linger $(id -un)')."
fi
