#!/usr/bin/env bash
# Build BoringSSL (host macOS) for each tag and link probe.cc against it.
#   ./build.sh [tag ...]     default: both tags under test
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
TAGS=("${@:-0.20250311.0 0.20261105.0}")
# shellcheck disable=SC2206
TAGS=(${TAGS[@]})

for t in "${TAGS[@]}"; do
  src="$DIR/src-$t"; out="$DIR/build-$t"
  [ -d "$src" ] || git clone -q --depth 1 --branch "$t" https://github.com/google/boringssl.git "$src"
  cmake -S "$src" -B "$out" -G Ninja -DCMAKE_BUILD_TYPE=Release >/dev/null
  ninja -C "$out" ssl crypto >/dev/null
  c++ -std=c++17 -O1 -I"$src/include" "$DIR/probe.cc" "$out/libssl.a" "$out/libcrypto.a" -o "$DIR/probe-$t"
  echo "built probe-$t (API $(grep -m1 -oE 'BORINGSSL_API_VERSION [0-9]+' "$src/include/openssl/base.h"))"
done
