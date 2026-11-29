#!/bin/sh
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Builds the image for amd64 and arm64 and puts it on ghcr.io, so that install.sh fetches
# it instead of building it. Run by hand by the owner (no GitHub runner), after
# `docker login ghcr.io` with a token that may write packages.
#
#   ./publish-image.sh            # tag latest and the version of Cargo.toml
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${BLOSSOM2_IMAGE_NAME:-ghcr.io/wvmscs/blossom2-rs}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$HERE/Cargo.toml" | head -1)"

docker buildx inspect blossom2 >/dev/null 2>&1 || docker buildx create --name blossom2 >/dev/null
docker buildx build --builder blossom2 \
    --platform linux/amd64,linux/arm64 \
    -t "$IMAGE:latest" -t "$IMAGE:$VERSION" \
    --push "$HERE"
echo "==> $IMAGE:latest and $IMAGE:$VERSION published"
