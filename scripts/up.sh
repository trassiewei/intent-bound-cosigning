#!/usr/bin/env bash
# Start every trust domain as a local process (ports per SPEC 「服务与端口」).
set -euo pipefail
cd "$(dirname "$0")/.."
SC=sidecar/target/release/sidecar
PY=.venv/bin/python
mkdir -p run
[ -f keys/agent/key_package.json ] || { echo "run 'make keys' first" >&2; exit 1; }
[ -f keys/tls/ca.pem ] || ./scripts/tls.sh keys/tls

start() {  # name, command...
  local name=$1; shift
  if [ -f "run/$name.pid" ] && kill -0 "$(cat "run/$name.pid")" 2>/dev/null; then
    echo "$name already running"; return
  fi
  "$@" >"run/$name.log" 2>&1 &
  echo $! >"run/$name.pid"
  echo "started $name (pid $!)"
}

wait_http() {
  for _ in $(seq 100); do curl -sf "$1" >/dev/null && return 0; sleep 0.1; done
  echo "timeout waiting for $1" >&2; exit 1
}

start guard-sidecar $SC serve --role guard --key keys/guard/key_package.json --pubkey keys/pubkey_package.json --port 8101
start agent-sidecar $SC serve --role agent --key keys/agent/key_package.json --pubkey keys/pubkey_package.json --port 8201
wait_http http://127.0.0.1:8101/pubkey
wait_http http://127.0.0.1:8201/pubkey
# G: public HTTP on 8100 (did:web, approval pages) + mutual TLS on 8110 (A and ceremonies)
start guard env IBTC_TLS_DIR=keys/tls $PY -m guard.serve
start agent-signer env IBTC_GUARD_URL=https://127.0.0.1:8110 IBTC_TLS_DIR=keys/tls \
  $PY -m uvicorn agent_signer.main:app --host 127.0.0.1 --port 8200 --log-level warning
start airline $PY -m uvicorn agents.merchant:airline --host 127.0.0.1 --port 8301 --log-level warning
start hotel $PY -m uvicorn agents.merchant:hotel --host 127.0.0.1 --port 8302 --log-level warning
start evil-merchant $PY -m uvicorn agents.merchant:evil --host 127.0.0.1 --port 8303 --log-level warning
start spoof-merchant $PY -m uvicorn agents.merchant:spoof --host 127.0.0.1 --port 8304 --log-level warning
wait_http http://127.0.0.1:8100/.well-known/did.json
wait_http http://127.0.0.1:8200/docs
for p in 8301 8302 8303 8304; do wait_http http://127.0.0.1:$p/health; done
# P0.2: register K_U's public key with G (idempotent).
curl -sf -X POST http://127.0.0.1:8100/v1/device -H 'content-type: application/json' \
  -d "{\"pubkey_hex\":\"$(cat keys/ku_pub.hex)\"}" >/dev/null
echo "up: guard :8100 (+mTLS :8110)  guard-sidecar :8101  agent-signer :8200  agent-sidecar :8201  airline :8301  hotel :8302  evil :8303  spoof :8304"
