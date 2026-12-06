#!/usr/bin/env bash
# Build ws_tls as an iOS-simulator x86_64 executable, linking the SDK's shipped iOS static libraries
# (emclient-linux ios_build/include: the arm64 slices are device-only, x86_64 is the simulator slice).
# Run it with: xcrun simctl spawn <udid> build/ws_tls-iossim ...   (needs Rosetta on Apple silicon)
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
CORE="$(cd "$DIR/../../.." && pwd)/emclient-linux"; L="$CORE/ios_build/include"
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode26.2.app/Contents/Developer}"
SDK="$(xcrun --sdk iphonesimulator --show-sdk-path)"
mkdir -p "$DIR/build"
xcrun clang++ -arch x86_64 -isysroot "$SDK" -mios-simulator-version-min=16.1 -std=c++17 -O1 \
  -I"$CORE/3rd_party/libwebsockets/include" -I"$CORE/3rd_party/libevent/include" \
  -I"$CORE/3rd_party/boringssl/include" -I"$CORE/include" -I"$CORE/internal/include" \
  "$DIR/ws_tls.cc" "$CORE/src/emembeddedcacerts.cpp" \
  "$L/libwebsockets/libwebsockets.a" "$L/openssl/libssl.a" "$L/openssl/libcrypto.a" \
  "$L/libevent/libevent.a" "$L/libevent/libevent_core.a" "$L/libevent/libevent_pthreads.a" \
  -lz -o "$DIR/build/ws_tls-iossim"
codesign -s - -f "$DIR/build/ws_tls-iossim" >/dev/null 2>&1 || true
echo "built $DIR/build/ws_tls-iossim"
