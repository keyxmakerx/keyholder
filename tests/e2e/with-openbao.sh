#!/usr/bin/env bash
# Runs the browser tests with a throwaway OpenBao 2.7.3 dev server, laid out by
# deploy/openbao/setup.sh, so lending.spec.mjs can approve and take back real loans, and a second, uninitialised
# OpenBao that first-run.spec.mjs sets up from the wizard. Without this wrapper both files skip themselves.
#
#   tests/e2e/with-openbao.sh [playwright args]
#
# Needs docker and curl. Leaves nothing running unless KEEP=1.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
name=kh-e2e-openbao
port=18210
root=root
OPENBAO=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9

cleanup() {
  [[ "${KEEP:-}" == 1 ]] && return
  docker rm -f "$name" "$name-fresh" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

id=$(docker create "$OPENBAO"); docker cp "$id:/usr/bin/bao" "$work/bao" >/dev/null; docker rm "$id" >/dev/null
docker rm -f "$name" "$name-fresh" >/dev/null 2>&1 || true
docker run -d --name "$name" -p "127.0.0.1:$port:8200" \
  -v "$repo/tests/vault-probe/dev-audit.hcl:/openbao/config/audit.hcl:ro" \
  -e BAO_DEV_ROOT_TOKEN_ID=$root "$OPENBAO" >/dev/null
addr=http://127.0.0.1:$port
for _ in $(seq 30); do curl -sf "$addr/v1/sys/health" >/dev/null && break; sleep 1; done
mkdir -m 700 "$work/vault"
BAO="$work/bao" BAO_ADDR=$addr BAO_TOKEN=$root "$repo/deploy/openbao/setup.sh" --token-out "$work/vault/token" >/dev/null

# Not a dev server: in-memory storage, the dev audit devices, and nobody has initialised it.
printf 'storage "inmem" {}\nlistener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_disable = true\n}\ndisable_mlock = true\n' \
  > "$work/fresh.hcl"
cat "$repo/tests/vault-probe/dev-audit.hcl" >> "$work/fresh.hcl"; chmod 644 "$work/fresh.hcl"
docker run -d --name "$name-fresh" -p "127.0.0.1:$((port + 1)):8200" -v "$work/fresh.hcl:/fresh.hcl:ro" "$OPENBAO" \
  server -config=/fresh.hcl >/dev/null
fresh=http://127.0.0.1:$((port + 1))
for _ in $(seq 30); do curl -s "$fresh/v1/sys/seal-status" | grep -q '"initialized":false' && break; sleep 1; done

cd "$repo/tests/e2e"
KH_E2E_VAULT_ADDR=$addr KH_E2E_VAULT_TOKEN_FILE=$work/vault/token KH_E2E_FRESH_VAULT_ADDR=$fresh \
  npx playwright test --trace off "$@"
