#!/usr/bin/env bash
# Run the Android hostname check on an emulator via app_process.
#   ./run.sh [adb-serial]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
PLATFORM_JAR="$SDK/platforms/android-36/android.jar"
D8="$SDK/build-tools/36.0.0/d8"
SERIAL="${1:-$(adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')}"
ADB=(adb -s "$SERIAL")
rm -rf "$DIR/build" && mkdir -p "$DIR/build/classes"
javac -source 11 -target 11 -cp "$PLATFORM_JAR" -d "$DIR/build/classes" "$DIR/src/HostCheck.java" 2>&1 | grep -v 'warning' || true
"$D8" --min-api 24 --lib "$PLATFORM_JAR" --output "$DIR/build" "$DIR"/build/classes/*.class
"${ADB[@]}" shell rm -rf /data/local/tmp/hostcheck
"${ADB[@]}" shell mkdir -p /data/local/tmp/hostcheck
"${ADB[@]}" push -q "$DIR/build/classes.dex" /data/local/tmp/hostcheck/hostcheck.dex
for d in "$DIR"/../core/out/*/; do "${ADB[@]}" push -q "${d%/}" /data/local/tmp/hostcheck/; done
"${ADB[@]}" shell "CLASSPATH=/data/local/tmp/hostcheck/hostcheck.dex app_process /system/bin HostCheck /data/local/tmp/hostcheck"
