#!/usr/bin/env bash
# Download a BoringSSL release tarball in parallel byte ranges with per-part resume
# (the link here is slow and drops connections), verify it, then unpack to src-<tag>/.
#   ./fetch.sh <tag> [parts]
set -uo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
t="$1"; N="${2:-16}"
src="$DIR/src-$t"; work="$DIR/.dl-$t"; out="$DIR/$t.tar.gz"
url="https://github.com/google/boringssl/releases/download/$t/boringssl-$t.tar.gz"
[ -f "$src/include/openssl/base.h" ] && { echo "ok $t (already)"; exit 0; }

size=$(curl -sSIL "$url" | awk 'tolower($1)=="content-length:"{v=$2} END{print v+0}' | tr -d '\r')
[ "$size" -gt 0 ] || { echo "FAILED $t: no size"; exit 1; }
mkdir -p "$work"; chunk=$(( (size + N - 1) / N ))

fetch_part() { # index
  local k=$1 s=$(( $1 * chunk )) e=$(( ($1 + 1) * chunk - 1 )); [ $e -ge $size ] && e=$((size - 1))
  local want=$(( e - s + 1 )) f="$work/part$1"
  while :; do
    local have=$(stat -f %z "$f" 2>/dev/null || echo 0)
    [ "$have" -ge "$want" ] && return 0
    curl -sS -L --max-time 120 -r $((s + have))-$e "$url" >> "$f" 2>/dev/null
    sleep 1
  done
}
for k in $(seq 0 $((N - 1))); do fetch_part "$k" & done
wait

: > "$out"; for k in $(seq 0 $((N - 1))); do cat "$work/part$k" >> "$out"; done
[ "$(stat -f %z "$out")" -eq "$size" ] && gzip -t "$out" || { echo "FAILED $t: bad archive"; exit 1; }
mkdir -p "$src" && tar -xzf "$out" -C "$src" --strip-components 1 && rm -rf "$out" "$work" && echo "ok $t"
