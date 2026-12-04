#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="${TMPDIR:-/tmp}/sparkx509-mldsa-smoke"
export ALR_NON_INTERACTIVE=1
export NO_COLOR=1
mkdir -p "$WORK"

CONF="$WORK/openssl.cnf"
cat > "$CONF" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no

[dn]
CN = pq.localhost
O = SPARKx509 PQ Smoke
C = US

[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
subjectAltName = DNS:pq.localhost,IP:127.0.0.1
EOF

for alg in ML-DSA-44 ML-DSA-65 ML-DSA-87; do
  openssl req -x509 -newkey "$alg" -nodes -days 365 \
    -keyout "$WORK/$alg.key" -out "$WORK/$alg.crt" -config "$CONF" >/dev/null 2>&1
  openssl x509 -in "$WORK/$alg.crt" -outform DER -out "$WORK/$alg.der"
done

(
  cd "$DIR"
  alr -n --no-tty build
  bin/smoke_mldsa "$WORK/ML-DSA-44.der" "$WORK/ML-DSA-65.der" "$WORK/ML-DSA-87.der"
)
