#!/usr/bin/env bash
# Run ws_tls scenarios.  ./run.sh android [serial]   |   ./run.sh ios <simulator-udid>
# Needs server/run-servers.sh running (8443 self-signed control).
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
GH=$(dig +short github.com | grep -E '^[0-9.]+$' | head -1)
WSIP=$(dig +short im-api-v2.easemob.com | grep -E '^[0-9.]+$' | head -1)
if [ "$1" = android ]; then
  ADB=(adb ${2:+-s "$2"}); LAB=10.0.2.2
  "${ADB[@]}" shell mkdir -p /data/local/tmp/wscheck
  "${ADB[@]}" push -q "$DIR/build/ws_tls" /data/local/tmp/wscheck/ && "${ADB[@]}" shell chmod 755 /data/local/tmp/wscheck/ws_tls
  echo "platform Android $("${ADB[@]}" shell getprop ro.build.version.release | tr -d '\r') (API $("${ADB[@]}" shell getprop ro.build.version.sdk | tr -d '\r'))"
  run() { "${ADB[@]}" shell "cd /data/local/tmp/wscheck && ./ws_tls $1 $2 $3 /data/local/tmp/wscheck" 2>&1 | grep -E 'connect=|SSL error'; }
else
  export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode26.2.app/Contents/Developer}"; LAB=127.0.0.1
  mkdir -p /tmp/wscheck-ios
  echo "platform iOS simulator $(xcrun simctl list devices | grep "$2" | sed 's/^ *//')"
  run() { xcrun simctl spawn "$U" "$DIR/build/ws_tls-iossim" $1 $2 $3 /tmp/wscheck-ios 2>&1 | grep -E 'connect=|SSL error'; }
  U=$2
fi
echo "# 1 real server, correct host";                         run "$WSIP" 443 im-api-v2.easemob.com
echo "# 2 other server's valid cert (github), expected host is im-api-v2.easemob.com"; run "$GH" 443 im-api-v2.easemob.com
echo "# 3 same, expected host is an IP (DNS config with ip)"; run "$GH" 443 39.107.10.65
echo "# 4 control: github with its own name";                run "$GH" 443 github.com
echo "# 5 self-signed lab cert";                              run "$LAB" 8443 localhost
