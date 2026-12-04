#!/usr/bin/env bash
# Run every scenario with each built probe, in default and pq mode, plus X.509-only checks.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
CERTS="$DIR/../server/certs"

# port:cert
SCENARIOS=(8443:rsa2048 8444:p256 8445:p521 8446:p521 8447:mldsa44 8448:mldsa65 8449:mldsa87 8450:rsa2048)
NAMES=(rsa2048 p256 p521-tls13 p521-tls12 mldsa44 mldsa65 mldsa87 pqkex-only)

# usage: run.sh [tag ...]   (default: every built probe)
PROBES=()
if [ $# -gt 0 ]; then for t in "$@"; do PROBES+=("$DIR/probe-$t"); done; else PROBES=("$DIR"/probe-*); fi
for probe in "${PROBES[@]}"; do
  t=${probe##*/probe-}
  echo "##### BoringSSL $t"
  for i in "${!SCENARIOS[@]}"; do
    port=${SCENARIOS[$i]%%:*}; cert=${SCENARIOS[$i]##*:}
    for mode in default pq; do
      printf "  %-11s %-7s " "${NAMES[$i]}" "$mode"
      "$probe" tls localhost "$port" "$CERTS/$cert-ca.pem" "$mode" || true
    done
  done
  echo "  -- X.509 only (parse + chain verify, no TLS)"
  for cert in rsa2048 p256 p521 mldsa44 mldsa65 mldsa87; do
    printf "  %-11s " "$cert"
    "$probe" cert "$CERTS/$cert-leaf.pem" "$CERTS/$cert-ca.pem" || true
  done
done
