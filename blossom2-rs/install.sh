#!/bin/sh
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Installs or updates blossom2-rs with Docker rootless, under the account that runs it.
# Never as root. Run again to update: the files are kept.
#
#   BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./install.sh
#
# Settings (environment):
#   BLOSSOM2_PUBLIC_URL   public address, behind the HTTPS front of the machine (required)
#   BLOSSOM2_PORT         port on 127.0.0.1 for the HTTPS front (default 8000)
#   BLOSSOM2_DATA         folder of the files (default ~/.blossom2/data)
#   BLOSSOM2_MAX_TOTAL_GB all the files, at most (default 50)
#   BLOSSOM2_MAX_FILE_MIB one file, at most (default 32)
#   BLOSSOM2_KEEP_DAYS    days a file is kept (default 14)
set -eu

if [ "$(id -u)" = 0 ]; then
    echo "blossom2-rs: do not run this as root; run it as the account of the service." >&2
    exit 1
fi
: "${BLOSSOM2_PUBLIC_URL:?give BLOSSOM2_PUBLIC_URL, e.g. https://blossom.example.org}"
PORT="${BLOSSOM2_PORT:-8000}"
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
echo "==> Build of the image blossom2-rs"
docker build -t blossom2-rs "$HERE"

if docker container inspect blossom2 >/dev/null 2>&1; then
    echo "==> The container in use stops (the files stay in $DATA)"
    docker rm -f blossom2 >/dev/null
fi
echo "==> Start on 127.0.0.1:$PORT for $BLOSSOM2_PUBLIC_URL"
docker run -d --name blossom2 --restart unless-stopped \
    -p "127.0.0.1:$PORT:8000" \
    -v "$DATA:/data" \
    -e BLOSSOM2_PUBLIC_URL="$BLOSSOM2_PUBLIC_URL" \
    -e BLOSSOM2_MAX_TOTAL_GB="${BLOSSOM2_MAX_TOTAL_GB:-50}" \
    -e BLOSSOM2_MAX_FILE_MIB="${BLOSSOM2_MAX_FILE_MIB:-32}" \
    -e BLOSSOM2_KEEP_DAYS="${BLOSSOM2_KEEP_DAYS:-14}" \
    blossom2-rs >/dev/null

sleep 2
if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    echo "==> blossom2-rs answers on 127.0.0.1:$PORT"
else
    echo "==> blossom2-rs does not answer yet: docker logs blossom2" >&2
fi
if ! systemctl --user is-enabled docker >/dev/null 2>&1; then
    echo "Note: so that it starts again after a reboot, run 'systemctl --user enable docker'"
    echo "      (and once, by the administrator: 'loginctl enable-linger $(id -un)')."
fi
