#!/usr/bin/env bash
# Build Probe.java into a dex and run it on an emulator via app_process (no APK, no Gradle).
#   ./run.sh [adb-serial]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
PLATFORM_JAR="$SDK/platforms/android-36/android.jar"
D8="$SDK/build-tools/36.0.0/d8"
SERIAL="${1:-$(adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')}"
ADB=(adb -s "$SERIAL")

rm -rf "$DIR/build" && mkdir -p "$DIR/build/classes"
javac -source 11 -target 11 -cp "$PLATFORM_JAR" -d "$DIR/build/classes" "$DIR/src/Probe.java" 2>&1 | grep -v 'warning' || true
"$D8" --min-api 21 --lib "$PLATFORM_JAR" --output "$DIR/build" "$DIR"/build/classes/*.class
mv "$DIR/build/classes.dex" "$DIR/build/probe.dex"

"${ADB[@]}" shell mkdir -p /data/local/tmp/pqlab
"${ADB[@]}" push -q "$DIR/build/probe.dex" /data/local/tmp/pqlab/
for f in "$DIR"/../server/certs/*-ca.der; do "${ADB[@]}" push -q "$f" /data/local/tmp/pqlab/; done
"${ADB[@]}" shell "CLASSPATH=/data/local/tmp/pqlab/probe.dex app_process /system/bin Probe /data/local/tmp/pqlab"
