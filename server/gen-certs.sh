#!/usr/bin/env bash
# Generate one self-signed CA + one server cert per algorithm.
# CA and leaf use the same algorithm so a chain is "pure" (e.g. ML-DSA end to end).
set -euo pipefail

OPENSSL="${OPENSSL:-/opt/homebrew/bin/openssl}"
OUT="$(cd "$(dirname "$0")" && pwd)/certs"
SAN="DNS:localhost,IP:127.0.0.1,IP:10.0.2.2"

mkdir -p "$OUT"
"$OPENSSL" version

gen_key() { # name algo-args...
  local name=$1; shift
  "$OPENSSL" genpkey "$@" -out "$OUT/$name.key" 2>/dev/null
}

for alg in rsa2048 p256 p521 mldsa44 mldsa65 mldsa87; do
  case $alg in
    rsa2048) args=(-algorithm RSA -pkeyopt rsa_keygen_bits:2048) ;;
    p256)    args=(-algorithm EC -pkeyopt ec_paramgen_curve:P-256) ;;
    p521)    args=(-algorithm EC -pkeyopt ec_paramgen_curve:P-521) ;;
    mldsa44) args=(-algorithm ML-DSA-44) ;;
    mldsa65) args=(-algorithm ML-DSA-65) ;;
    mldsa87) args=(-algorithm ML-DSA-87) ;;
  esac

  gen_key "$alg-ca" "${args[@]}"
  "$OPENSSL" req -x509 -new -key "$OUT/$alg-ca.key" -days 30 \
    -subj "/CN=pq-tls-lab $alg CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out "$OUT/$alg-ca.pem"

  gen_key "$alg-leaf" "${args[@]}"
  "$OPENSSL" req -new -key "$OUT/$alg-leaf.key" -subj "/CN=localhost" -out "$OUT/$alg-leaf.csr"
  "$OPENSSL" x509 -req -in "$OUT/$alg-leaf.csr" -CA "$OUT/$alg-ca.pem" -CAkey "$OUT/$alg-ca.key" \
    -CAcreateserial -days 30 -out "$OUT/$alg-leaf.pem" \
    -extfile <(printf "subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$SAN") 2>/dev/null
  rm -f "$OUT/$alg-leaf.csr"

  # DER copies for mobile clients
  "$OPENSSL" x509 -in "$OUT/$alg-ca.pem" -outform DER -out "$OUT/$alg-ca.der"
  printf "%-8s %s\n" "$alg" "$("$OPENSSL" x509 -in "$OUT/$alg-leaf.pem" -noout -text | grep -m1 'Signature Algorithm' | xargs)"
done

# All CAs in one bundle (used by clients that take a PEM bundle)
cat "$OUT"/*-ca.pem > "$OUT/all-ca.pem"
echo "certs written to $OUT"
