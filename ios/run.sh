#!/usr/bin/env bash
# Run the URLSession probe on an iOS simulator (default: newest available iPhone).
#   ./run.sh ["<simulator name>"] [OS version]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$DIR/Tests/PQProbeTests/certs"
cp "$DIR"/../server/certs/*-ca.der "$DIR/Tests/PQProbeTests/certs/"

NAME="${1:-$(xcrun simctl list devices available | grep -m1 -oE 'iPhone [^(]+' | sed 's/ *$//')}"
OS="${2:-}"
DEST="platform=iOS Simulator,name=$NAME${OS:+,OS=$OS}"
echo "destination: $DEST"

cd "$DIR"
xcodebuild test -scheme PQProbe-Package -destination "$DEST" 2>&1 | tee "$DIR/last-run.log" | grep 'PQLAB|' | sed 's/.*PQLAB|//' || true
echo "(full log: ios/last-run.log)"
