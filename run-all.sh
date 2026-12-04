#!/usr/bin/env bash
# Run every client against fresh servers and save client-side + server-side (ClientHello) results.
#   ./run-all.sh [boringssl] [ios] [android]     default: all
# Android needs running emulators; set ANDROID_SERIALS="emulator-5554 emulator-5560".
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
R="$DIR/results"; mkdir -p "$R"
WHAT="${*:-boringssl ios android}"
srv() { "$DIR/server/run-servers.sh" "$@"; }

srv restart >/dev/null
if [[ $WHAT == *boringssl* ]]; then
  for p in "$DIR"/boringssl/probe-*; do
    t=${p##*/probe-}
    "$DIR/boringssl/run.sh" "$t" > "$R/boringssl-$t-client.txt"
    srv collect "$R/boringssl-$t-clienthello.txt"; echo "boringssl $t done"
  done
fi
if [[ $WHAT == *ios* ]]; then
  for v in ${IOS_VERSIONS:-26.3.1 26.1}; do
    "$DIR/ios/run.sh" "iPhone 17 Pro" "$v" > "$R/ios-$v-client.txt"
    srv collect "$R/ios-$v-clienthello.txt"; echo "ios $v done"
  done
fi
if [[ $WHAT == *android* ]]; then
  for s in ${ANDROID_SERIALS:-$(adb devices | awk 'NR>1 && $2=="device"{print $1}')}; do
    api=$(adb -s "$s" shell getprop ro.build.version.sdk | tr -d '\r')
    timeout 180 "$DIR/android/run.sh" "$s" > "$R/android-$api-client.txt"
    srv collect "$R/android-$api-clienthello.txt"; echo "android API $api done"
  done
fi
srv stop
