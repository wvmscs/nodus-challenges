#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 William VITAL, FR (wvmscs)
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Makes the package of the call server for a Linux x86_64 server without Docker:
#   <out>/nodusretis-call-<version>-linux-x86_64.tar.gz and <out>/SHA256SUMS
# Usage: package/build.sh <out folder>
#
# The archive extracts into ~/.local of an ordinary account (tar -xzf … -C ~/.local):
#   bin/moq-relay, bin/moq            the router and the token checker (moq-dev/moq)
#   bin/nodusretis-call-auth          the access service, Node.js inside (one program)
#   lib/nodusretis-call/libatomic.so.1
#   share/systemd/user/nodusretis-call-{router,checker,auth}.service
#   share/doc/nodusretis-call/        call.env (model of the settings), licences, VERSION
#
# Every download has its SHA-256 written below; the build stops when a sum differs.
# moq-relay and moq: the programs of the moq-dev release when MOQ_*_URL is set, else built
# here from crates.io with cargo-zigbuild, for glibc 2.28 or later (GLIBC_FLOOR), as
# Node.js. A static build (musl) is not possible: moq-uring 0.22.3 does not compile for
# musl (type of msghdr.msg_controllen). Every program is checked: it needs only libc,
# libm, libgcc_s, libdl, libpthread, libstdc++ and libatomic, and no glibc symbol newer
# than GLIBC_FLOOR.
# Needs: curl, tar, xz, sha256sum (Node.js and npm are downloaded);
# to build moq: cargo, cargo-zigbuild and zig; objdump (binutils);
# libatomic.so.1 of this machine (Debian: package libatomic1).
set -euo pipefail

# Node.js: the official program, glibc 2.28 or later (Debian 12: 2.36). Latest LTS.
NODE_VERSION=v26.15.1
NODE_SHA256=382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae
# moq: the versions of the images of servers/compose.call.yaml (nodusretis-org).
MOQ_RELAY_VERSION=0.22.3
MOQ_RELAY_CRATE_SHA256=a0bad77d7e3b92c5b34fc7261336ffa9c8c77d157bf0e5221db8e9534f662a94
MOQ_CLI_VERSION=0.22.4
MOQ_CLI_CRATE_SHA256=cfa97ea1a80f08dc9db4ae36254ec8200bed64a9916d06df6966bba7bd1b353b
# Programs of the moq-dev release (empty: built from crates.io).
MOQ_RELAY_URL=""
MOQ_RELAY_SHA256=""
MOQ_CLI_URL=""
MOQ_CLI_SHA256=""
# The oldest glibc that the programs accept: the one of the Node.js programs.
GLIBC_FLOOR=2.28
TARGET=x86_64-unknown-linux-gnu

here="$(cd "$(dirname "$0")" && pwd)"
app="$(dirname "$here")"
out="$(realpath -m "${1:?usage: package/build.sh <out folder>}")"
version="$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$app/package.json" | head -1)"
[[ -n "$version" ]] || { echo "no version in $app/package.json" >&2; exit 1; }
name="nodusretis-call-$version-linux-x86_64"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
stage="$work/stage"
mkdir -p "$stage/bin" "$stage/lib/nodusretis-call" "$stage/share/systemd/user" \
  "$stage/share/doc/nodusretis-call/licences" "$out"

# fetch <url> <sha256> <file>: download, then check the sum.
fetch() {
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { echo "SHA-256 differs: $1" >&2; exit 1; }
}

# portable <program>: refuse a program that needs another library, or a glibc symbol
# newer than GLIBC_FLOOR.
portable() {
  local libs newest
  libs="$(objdump -p "$1" | awk '/NEEDED/ {print $2}' \
    | grep -Ev '^(libc|libm|libgcc_s|libdl|libpthread|librt|libstdc\+\+|libatomic)\.so\.[0-9]+$|^ld-linux-x86-64\.so\.2$' || true)"
  [[ -z "$libs" ]] || { echo "$1 needs other libraries: $libs" >&2; exit 1; }
  newest="$(objdump -T "$1" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)"
  if [[ -n "$newest" && "$(printf '%s\n%s\n' "$newest" "$GLIBC_FLOOR" | sort -V | tail -1)" != "$GLIBC_FLOOR" ]]; then
    echo "$1 needs GLIBC_$newest, newer than $GLIBC_FLOOR" >&2
    exit 1
  fi
  echo "  $(basename "$1"): glibc ${newest:-none} or later; $(objdump -p "$1" | awk '/NEEDED/ {printf "%s ", $2}')"
}

# moq_program <crate> <version> <crate sha256> <url> <sha256> <program> [cargo options]
moq_program() {
  local crate="$1" ver="$2" csum="$3" url="$4" sum="$5" prog="$6"
  shift 6
  if [[ -n "$url" ]]; then
    echo "== $prog: release program $url"
    fetch "$url" "$sum" "$work/$prog.tar.gz"
    mkdir -p "$work/$prog"
    tar -xzf "$work/$prog.tar.gz" -C "$work/$prog"
    local f
    f="$(find "$work/$prog" -type f -name "$prog" | head -1)"
    [[ -n "$f" ]] || { echo "$prog not found in $url" >&2; exit 1; }
    install -m 0755 "$f" "$stage/bin/$prog"
    find "$work/$prog" -maxdepth 3 -type f -iname 'LICENSE*' -exec cp {} "$stage/share/doc/nodusretis-call/licences/" \;
  else
    echo "== $prog: built from crates.io, $crate $ver, $TARGET"
    fetch "https://static.crates.io/crates/$crate/$crate-$ver.crate" "$csum" "$work/$crate.crate"
    mkdir -p "$work/src"
    tar -xzf "$work/$crate.crate" -C "$work/src"
    (cd "$work/src/$crate-$ver" &&
      CARGO_PROFILE_RELEASE_DEBUG=0 cargo zigbuild --quiet --release --locked --target "$TARGET.$GLIBC_FLOOR" \
        --target-dir "$work/target" --bin "$prog" "$@")
    install -m 0755 "$work/target/$TARGET/release/$prog" "$stage/bin/$prog"
    find "$work/src/$crate-$ver" -maxdepth 1 -type f -iname 'LICENSE*' \
      -exec sh -c 'cp "$1" "$2/$3-$(basename "$1")"' _ {} "$stage/share/doc/nodusretis-call/licences" "$crate" \;
    # The crate holds no licence file: its name, authors, licence and source, as Cargo.toml
    # gives them.
    grep -E '^(name|version|authors|license|repository) = ' "$work/src/$crate-$ver/Cargo.toml" \
      >"$stage/share/doc/nodusretis-call/licences/$crate-NOTICE"
  fi
  portable "$stage/bin/$prog"
}

moq_program moq-relay "$MOQ_RELAY_VERSION" "$MOQ_RELAY_CRATE_SHA256" "$MOQ_RELAY_URL" "$MOQ_RELAY_SHA256" moq-relay
# The token checker only: without the video features of the default set.
moq_program moq-cli "$MOQ_CLI_VERSION" "$MOQ_CLI_CRATE_SHA256" "$MOQ_CLI_URL" "$MOQ_CLI_SHA256" moq --no-default-features

echo "== access service: Node.js $NODE_VERSION inside"
fetch "https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-x64.tar.xz" "$NODE_SHA256" "$work/node.tar.xz"
tar -xJf "$work/node.tar.xz" -C "$work"
nodedir="$work/node-$NODE_VERSION-linux-x64"
cp -r "$app/package.json" "$app/package-lock.json" "$app/tsconfig.json" "$app/src" "$work/"
(
  cd "$work"
  export PATH="$nodedir/bin:$PATH"
  npm ci --quiet --no-audit --no-fund --ignore-scripts
  npx --no-install tsc --noEmit
  # One CommonJS file, then one program with Node.js inside.
  npx --no-install esbuild src/index.ts --bundle --platform=node --format=cjs \
    --target="node${NODE_VERSION#v}" --log-level=warning --outfile=bundle.cjs
  printf '{"main":"bundle.cjs","output":"nodusretis-call-auth","disableExperimentalSEAWarning":true}\n' >sea.json
  node --build-sea sea.json >/dev/null
)
install -m 0755 "$work/nodusretis-call-auth" "$stage/bin/nodusretis-call-auth"
portable "$stage/bin/nodusretis-call-auth"
cp "$nodedir/LICENSE" "$stage/share/doc/nodusretis-call/licences/node-LICENSE"
cp "$app/LICENSE" "$stage/share/doc/nodusretis-call/licences/moq-auth-LICENSE"

# libatomic.so.1: Node.js needs it (ldd); a minimal Debian does not always have it.
# The dynamic loader gives the file it uses (ldd). ldconfig is not in the PATH of a
# user account on Debian.
atomic="$(ldd "$stage/bin/nodusretis-call-auth" | awk '$1 == "libatomic.so.1" && $3 ~ /^\// && !n++ { print $3 }')"
[[ -n "$atomic" ]] || { echo "libatomic.so.1 not found on this machine (Debian: libatomic1)" >&2; exit 1; }
install -m 0644 "$(realpath "$atomic")" "$stage/lib/nodusretis-call/libatomic.so.1"
# GCC runtime library: GPL-3.0 with the GCC Runtime Library Exception.
[[ -f /usr/share/doc/libatomic1/copyright ]] \
  || { echo "/usr/share/doc/libatomic1/copyright not found: the licence of libatomic.so.1 must go with it" >&2; exit 1; }
cp /usr/share/doc/libatomic1/copyright "$stage/share/doc/nodusretis-call/licences/libatomic1-copyright"

install -m 0644 "$here"/nodusretis-call-*.service "$stage/share/systemd/user/"
install -m 0644 "$here/call.env" "$stage/share/doc/nodusretis-call/call.env"
{
  echo "nodusretis-call $version"
  echo "moq-relay $MOQ_RELAY_VERSION ${MOQ_RELAY_URL:-crates.io, $TARGET, glibc $GLIBC_FLOOR}"
  echo "moq $MOQ_CLI_VERSION ${MOQ_CLI_URL:-crates.io, $TARGET, glibc $GLIBC_FLOOR}"
  echo "node $NODE_VERSION"
} >"$stage/share/doc/nodusretis-call/VERSION"

echo "== archive"
tar --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/$name.tar.gz" -C "$stage" .
(cd "$out" && sha256sum "$name.tar.gz" >SHA256SUMS)
sed 's/^/  /' "$stage/share/doc/nodusretis-call/VERSION"
tar -tzvf "$out/$name.tar.gz" | awk '{print "  " $3, $6}'
cat "$out/SHA256SUMS"
