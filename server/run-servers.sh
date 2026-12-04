#!/usr/bin/env bash
# Start one OpenSSL test server per scenario. Each logs a full handshake trace,
# so the client's ClientHello (supported_groups / signature_algorithms) is visible.
#
#   ./run-servers.sh start | stop | restart | status | collect <out-file>
# `collect` writes the ClientHello summary to <out-file>, then restarts with empty logs.
set -euo pipefail

OPENSSL="${OPENSSL:-/opt/homebrew/bin/openssl}"
DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS="$DIR/certs"
LOGS="$DIR/logs"
PIDS="$DIR/.pids"

# port  name            cert     extra s_server args
SCENARIOS=(
  "8443 rsa2048         rsa2048 "
  "8444 p256            p256    "
  "8445 p521-tls13      p521    -tls1_3"
  "8446 p521-tls12      p521    -tls1_2"
  "8447 mldsa44         mldsa44 -tls1_3"
  "8448 mldsa65         mldsa65 -tls1_3"
  "8449 mldsa87         mldsa87 -tls1_3"
  "8450 pqkex-only      rsa2048 -tls1_3 -groups X25519MLKEM768"
)

start() {
  mkdir -p "$LOGS"; : > "$PIDS"
  for s in "${SCENARIOS[@]}"; do
    read -r port name cert extra <<<"$s"
    # shellcheck disable=SC2086
    # `script -F` gives s_server a pty and flushes the log on every write
    nohup script -q -F "$LOGS/$port-$name.log" "$OPENSSL" s_server -accept "$port" -naccept 1000 \
      -cert "$CERTS/$cert-leaf.pem" -key "$CERTS/$cert-leaf.key" \
      -www -trace $extra </dev/null >/dev/null 2>&1 &
    echo "$! $port $name" >> "$PIDS"
  done
  sleep 1; status
}

stop() {
  # killing `script` does not stop its child, so match the s_server processes of this lab
  pkill -f "s_server -accept [0-9]+ .*$CERTS/" 2>/dev/null || true
  [ -f "$PIDS" ] && while read -r pid _ _; do kill "$pid" 2>/dev/null || true; done < "$PIDS"
  rm -f "$PIDS"
}

status() {
  [ -f "$PIDS" ] || { echo "not running"; return; }
  while read -r pid port name; do
    if kill -0 "$pid" 2>/dev/null; then echo "up   $port $name"; else echo "DOWN $port $name (see logs/$port-$name.log)"; fi
  done < "$PIDS"
}

restart() { stop; sleep 1; rm -f "$LOGS"/*.log; start; }

collect() { "$DIR/client-hello.py" > "$1"; restart >/dev/null; }

"${1:-status}" "${@:2}"
