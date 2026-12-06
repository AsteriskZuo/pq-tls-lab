#!/usr/bin/env bash
# Run the iOS hostname check on a simulator.
#   DEVELOPER_DIR=... ./run.sh "<simulator name>" [OS version]
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
rm -rf "$DIR/Tests/HostCheckTests/chains"
mkdir -p "$DIR/Tests/HostCheckTests/chains"
for d in "$DIR"/../core/out/*/; do
  n=$(basename "$d"); mkdir -p "$DIR/Tests/HostCheckTests/chains/$n"; cp "$d"/*.der "$DIR/Tests/HostCheckTests/chains/$n/"
done
DEST="platform=iOS Simulator,name=$1${2:+,OS=$2}"
echo "destination: $DEST"
cd "$DIR"
xcodebuild test -scheme HostCheck-Package -destination "$DEST" 2>&1 | tee "$DIR/last-run.log" | grep 'HOSTCHECK|' | sed 's/.*HOSTCHECK|//' || true
