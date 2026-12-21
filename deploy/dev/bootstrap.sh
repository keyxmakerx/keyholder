#!/usr/bin/env sh
# Initialises, unseals and lays out the dev stack's OpenBao, and writes Keyholder's token to
# deploy/secrets/vault-token. THROWAWAY STACKS ONLY: it keeps the single unseal key and the root
# token in deploy/dev/.state/, which a real install must never do.
set -eu
deploy=$(cd "$(dirname "$0")/.." && pwd)
state=$deploy/dev/.state
mkdir -p "$state" "$deploy/secrets"
chmod 700 "$state" "$deploy/secrets"
export BAO_ADDR=${BAO_ADDR:-https://127.0.0.1:8200} BAO_CACERT=${BAO_CACERT:-$deploy/tls/ca.crt}
bao_in() { docker compose -f "$deploy/compose.yaml" exec -T openbao bao "$@"; }

for _ in $(seq 30); do
  curl -s --cacert "$BAO_CACERT" "$BAO_ADDR/v1/sys/health?sealedcode=200&uninitcode=200" >/dev/null && break
  sleep 1
done

if [ ! -s "$state/init.json" ]; then
  umask 077
  bao_in operator init -key-shares=1 -key-threshold=1 -format=json > "$state/init.json"
fi
key=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' "$state/init.json")
root=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"])' "$state/init.json")
bao_in operator unseal "$key" >/dev/null
printf '%s' "$root" > "$state/root-token"

set --
[ -e "$deploy/secrets/vault-token" ] || set -- "$@" --token-out "$deploy/secrets/vault-token"
[ -e "$deploy/secrets/observer-token" ] || set -- "$@" --observer-token-out "$deploy/secrets/observer-token"
[ -e "$deploy/secrets/snapshot-token" ] || set -- "$@" --snapshot-token-out "$deploy/secrets/snapshot-token"
BAO_TOKEN=$root "$deploy/openbao/setup.sh" "$@"
# A throwaway stack run without root cannot chown the tokens to the container's user (65532), so make them
# readable by everyone on this host instead. The container mounts the whole folder, so its user must be able to
# enter that too.
if [ "$(id -u)" = 0 ]; then
  chown 65532:65532 "$deploy/secrets"
else
  chmod 0711 "$deploy/secrets"
  chmod 0444 "$deploy"/secrets/*-token
fi
echo "unsealed and laid out; tokens are in deploy/secrets/ (vault-token, observer-token, snapshot-token)"
