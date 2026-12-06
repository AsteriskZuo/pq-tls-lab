#!/usr/bin/env bash
# Cross-compile ws_tls for Android, linking the SDK's shipped static libraries.
#   ./build-android.sh [abi]      default arm64-v8a
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
WS="$(cd "$DIR/../../.." && pwd)"           # workspace root
CORE="$WS/emclient-linux"; LIBS="$WS/emclient-android/hyphenatechatsdk/libs/${1:-arm64-v8a}"
NDK="${ANDROID_NDK:-$(ls -d "$HOME"/Library/Android/sdk/ndk/* | sort -V | tail -1)}"
case "${1:-arm64-v8a}" in arm64-v8a) T=aarch64-linux-android24;; x86_64) T=x86_64-linux-android24;; esac
CXX="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang++ --target=$T"
mkdir -p "$DIR/build"
$CXX -std=c++17 -O1 -static-libstdc++ \
  -I"$CORE/3rd_party/libwebsockets/include" -I"$CORE/3rd_party/libevent/include" \
  -I"$CORE/3rd_party/boringssl/include" -I"$CORE/include" -I"$CORE/internal/include" \
  "$DIR/ws_tls.cc" "$CORE/src/emembeddedcacerts.cpp" \
  "$LIBS/libwebsockets.a" "$LIBS/libssl.a" "$LIBS/libcrypto.a" \
  "$LIBS/libevent.a" "$LIBS/libevent_core.a" "$LIBS/libevent_pthreads.a" \
  -lz -llog -o "$DIR/build/ws_tls"
echo "built $DIR/build/ws_tls"
