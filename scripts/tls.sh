#!/usr/bin/env bash
# Local TLS material for the A<->G channel (and the recovery courier): a throwaway CA,
# a server certificate for G (127.0.0.1 / localhost) and client certificates for A and
# for the recovery tool. The CA key is deleted after issuance.  Usage: tls.sh <dir> [--force]
set -euo pipefail
DIR=${1:-keys/tls}
if [ -f "$DIR/ca.pem" ] && [ "${2:-}" != "--force" ]; then echo "$DIR exists"; exit 0; fi
mkdir -p "$DIR"
cd "$DIR"
umask 077
EC=(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)
openssl req -x509 "${EC[@]}" -keyout ca.key -out ca.pem -days 825 -subj "/CN=IBTC local CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
issue() {  # name, CN, extensions
  openssl req "${EC[@]}" -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
  printf "%b" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -out "$1.pem" \
    -days 825 -extfile "$1.ext" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
issue guard ibtc-guard "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature"
issue agent ibtc-agent-A "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature"
issue courier ibtc-recovery-courier "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature"
rm -f ca.key ca.srl
echo "TLS material in $DIR (CA key discarded)"
