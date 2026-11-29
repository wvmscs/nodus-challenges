#!/bin/sh
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Checks that an installed blossom2-rs answers as it must, from the machine and from
# outside. One line per check, PASSED or FAILED; exit status 1 if one fails.
#
#   BLOSSOM2_PUBLIC_URL=https://blossom.example.org ./conformite.sh
set -u
: "${BLOSSOM2_PUBLIC_URL:?give BLOSSOM2_PUBLIC_URL, e.g. https://blossom.example.org}"
URL="${BLOSSOM2_PUBLIC_URL%/}"
FAILED=0

line() { # name, expected, obtained
    if [ "$2" = "$3" ]; then
        echo "PASSED  $1"
    else
        echo "FAILED  $1 (expected $2, obtained $3)"
        FAILED=1
    fi
}
code() { # method, path
    curl -s -o /dev/null -w '%{http_code}' -X "$1" --max-time 20 "$URL$2"
}

echo "== From the machine (container blossom2)"
if docker exec blossom2 blossom2-rs check; then :; else FAILED=1; fi

echo "== From outside ($URL)"
line "health"                     200 "$(code GET /health)"
line "upload preflight answers"   200 "$(curl -s -o /dev/null -w '%{http_code}' -I --max-time 20 "$URL/upload")"
line "unknown blob"               404 "$(code GET /0000000000000000000000000000000000000000000000000000000000000000)"
line "list without authorisation" 401 "$(code GET /list/0000000000000000000000000000000000000000000000000000000000000000)"
line "upload without authorisation" 401 "$(code PUT /upload)"
line "metrics not public"         404 "$(code GET /metrics)"
line "status not offered"         404 "$(code GET /status)"
line "mirror not offered"         404 "$(code PUT /mirror)"
line "media not offered"          404 "$(code PUT /media)"
exit "$FAILED"
