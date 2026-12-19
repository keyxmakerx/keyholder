#!/usr/bin/env bash
# Probes the OpenBao behaviour that decision 0001 relies on.
#
# Run against a throwaway dev server only:
#   bao server -dev -dev-root-token-id=root -dev-listen-address=127.0.0.1:8200
#   BAO_ADDR=http://127.0.0.1:8200 tests/vault-probe/probe.sh
#
# Exits non-zero if any expectation fails.
set -euo pipefail

: "${BAO_ADDR:=http://127.0.0.1:8200}"
ROOT="${BAO_ROOT_TOKEN:-root}"
API="$BAO_ADDR/v1"
FAIL=0

req() { # req TOKEN METHOD PATH [JSON] -> prints HTTP status, body to $BODY_FILE
  local token=$1 method=$2 path=$3 data=${4:-}
  BODY_FILE=$(mktemp)
  curl -sS -o "$BODY_FILE" -w '%{http_code}' -H "X-Vault-Token: $token" -X "$method" \
    ${data:+-d "$data"} "$API/$path"
}
body() { cat "$BODY_FILE"; }
json() { python3 -c "import json,sys; d=json.load(open('$BODY_FILE')); print($1)"; }
expect() { # expect NAME WANT GOT
  if [[ "$2" == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: want $2, got $3"; FAIL=1; fi
}
mint() { # mint TOKEN PATH JSON -> sets TOK and ACC
  req "$1" POST "$2" "$3" >/dev/null
  TOK=$(json 'd["auth"]["client_token"]'); ACC=$(json 'd["auth"]["accessor"]')
}
uses() { req "$ROOT" POST auth/token/lookup-accessor "{\"accessor\":\"$1\"}" >/dev/null; json 'd["data"]["num_uses"]'; }

# --- layout (what the owner's setup script would do) ---
req "$ROOT" POST sys/mounts/kv '{"type":"kv","options":{"version":"2"}}' >/dev/null
# Keep one version only, so a loan cannot read a value from before a rotation.
req "$ROOT" POST kv/config '{"max_versions":1}' >/dev/null
req "$ROOT" GET sys/auth >/dev/null
TOKEN_AUTH=$(json 'd["token/"]["accessor"]')
policy() { python3 -c 'import json,sys; print(json.dumps({"policy": sys.stdin.read()}))'; }
req "$ROOT" PUT sys/policies/acl/kh-loan-read "$(policy <<P
path "kv/data/kh/{{identity.entity.aliases.$TOKEN_AUTH.name}}" {
  capabilities      = ["read"]
  denied_parameters = { "version" = [] }
}
P
)" >/dev/null
req "$ROOT" POST auth/token/roles/kh-loan '{"allowed_policies":["kh-loan-read"],"disallowed_policies":["root","default"],"allowed_entity_aliases":["k_*"],"token_type":"service","orphan":true,"renewable":false,"token_no_default_policy":true,"token_explicit_max_ttl":"24h"}' >/dev/null
req "$ROOT" PUT sys/policies/acl/keyholder "$(policy <<'P'
path "auth/token/create/kh-loan"  { capabilities = ["update"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "auth/token/revoke-accessor" { capabilities = ["update"] }
path "kv/data/kh/*"               { capabilities = ["create", "update"] }
path "kv/metadata/kh/*"           { capabilities = ["delete", "list"] }
P
)" >/dev/null
mint "$ROOT" auth/token/create '{"policies":["keyholder"],"no_default_policy":true,"ttl":"1h"}'; KH=$TOK

echo "== Keyholder's own token"
expect "writes a key"                    200 "$(req "$KH" POST kv/data/kh/k_a '{"data":{"value":"A"}}')"
req "$KH" POST kv/data/kh/k_b '{"data":{"value":"B"}}' >/dev/null
expect "cannot read a key"               403 "$(req "$KH" GET kv/data/kh/k_a)"
expect "cannot write a policy"           403 "$(req "$KH" PUT sys/policies/acl/kh-loan-x "$(echo 'path "*" {capabilities=["read"]}' | policy)")"
expect "cannot ask the role for root"    400 "$(req "$KH" POST auth/token/create/kh-loan '{"policies":["root"],"entity_alias":"k_a"}')"
expect "cannot use an alias outside k_*" 400 "$(req "$KH" POST auth/token/create/kh-loan '{"entity_alias":"admin"}')"

echo "== A loan token for k_a"
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","num_uses":3,"ttl":"10m","meta":{"loan":"L1"}}'
expect "starts with 3 uses"              3   "$(uses "$ACC")"
expect "lookup by accessor uses none"    3   "$(uses "$ACC")"
expect "reads k_a"                       200 "$(req "$TOK" GET kv/data/kh/k_a)"
expect "cannot read k_b"                 403 "$(req "$TOK" GET kv/data/kh/k_b)"
expect "the denied read used one"        1   "$(uses "$ACC")"
expect "last use works"                  200 "$(req "$TOK" GET kv/data/kh/k_a)"
expect "spent token is refused"          403 "$(req "$TOK" GET kv/data/kh/k_a)"
expect "spent token's accessor is gone"  400 "$(req "$ROOT" POST auth/token/lookup-accessor "{\"accessor\":\"$ACC\"}")"

echo "== Loan token shape"
req "$ROOT" POST kv/data/kh/k_a '{"data":{"value":"A2"}}' >/dev/null
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","type":"batch","num_uses":3,"ttl":"10m"}'
req "$ROOT" POST auth/token/lookup-accessor "{\"accessor\":\"$ACC\"}" >/dev/null
expect "a request for a batch token gets a service token" service "$(json 'd["data"]["type"]')"
expect "an old version is refused"       403 "$(req "$TOK" GET 'kv/data/kh/k_a?version=1')"
expect "the current version is readable" 200 "$(req "$TOK" GET kv/data/kh/k_a)"
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","num_uses":0,"ttl":"48h"}'
expect "TTL is capped at the role's 24h" 86400 "$(req "$ROOT" POST auth/token/lookup-accessor "{\"accessor\":\"$ACC\"}" >/dev/null; json 'd["data"]["creation_ttl"]')"
expect "the role does not cap uses (0 = unlimited); detection must" 0 "$(uses "$ACC")"

echo "== Alias names are case-insensitive (so key ids must be lower-case only)"
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"K_A","num_uses":3,"ttl":"5m"}'
expect "alias K_A binds to k_a's entity and reads k_a" 200 "$(req "$TOK" GET kv/data/kh/k_a)"

echo "== Take-back"
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","num_uses":5,"ttl":"10m"}'
expect "revoke by accessor"              204 "$(req "$KH" POST auth/token/revoke-accessor "{\"accessor\":\"$ACC\"}")"
expect "revoked token is refused"        403 "$(req "$TOK" GET kv/data/kh/k_a)"

echo "== Hostile alias names fail closed"
# HashiCorp Vault 1.21 treats a '*' that reaches a path through the template as a glob, so a loan
# with the alias 'k_*' reads every key there (Vault 2.2 and OpenBao 2.7 refuse it). Keyholder never
# sends such an alias, because key ids are 'k_' plus a lower-case ULID. Set
# KH_PROBE_ALIAS_GLOB_KNOWN=1 to report that case without failing.
for alias in 'k_*' 'k_a/../k_b' 'k_a/x'; do
  mint "$KH" auth/token/create/kh-loan "{\"entity_alias\":\"$alias\",\"num_uses\":3,\"ttl\":\"5m\"}"
  got=$(req "$TOK" GET kv/data/kh/k_b)
  if [[ "$got" != 200 ]]; then
    echo "ok   alias $alias cannot read k_b ($got)"
  elif [[ "$alias" == 'k_*' && "${KH_PROBE_ALIAS_GLOB_KNOWN:-}" == 1 ]]; then
    echo "known alias $alias reads k_b on this server: key ids must stay strict"
  else
    expect "alias $alias cannot read k_b" "not 200" "$got"
  fi
done

echo "== A policy attached to a key's entity widens every loan of that key (the drift check must catch it)"
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","num_uses":3,"ttl":"5m"}'
req "$ROOT" POST auth/token/lookup-accessor "{\"accessor\":\"$ACC\"}" >/dev/null; EID=$(json 'd["data"]["entity_id"]')
req "$ROOT" POST "identity/entity/id/$EID" '{"policies":["keyholder"]}' >/dev/null
mint "$KH" auth/token/create/kh-loan '{"entity_alias":"k_a","num_uses":3,"ttl":"5m"}'
expect "loan token now writes k_b" 200 "$(req "$TOK" POST kv/data/kh/k_b '{"data":{"value":"X"}}')"
req "$ROOT" POST "identity/entity/id/$EID" '{"policies":[]}' >/dev/null

echo "== Name-scoped policy delegation is root (why Keyholder never writes policies)"
req "$ROOT" PUT sys/policies/acl/kh-delegator "$(policy <<'P'
path "sys/policies/acl/kh-loan-*"     { capabilities = ["create", "update"] }
path "auth/token/create/kh-delegated" { capabilities = ["update"] }
P
)" >/dev/null
req "$ROOT" POST auth/token/roles/kh-delegated '{"allowed_policies_glob":["kh-loan-*"],"orphan":true}' >/dev/null
mint "$ROOT" auth/token/create '{"policies":["kh-delegator"],"no_default_policy":true,"ttl":"1h"}'; DEL=$TOK
req "$DEL" PUT sys/policies/acl/kh-loan-evil "$(echo 'path "*" { capabilities = ["create","read","update","delete","list","sudo"] }' | policy)" >/dev/null
mint "$DEL" auth/token/create/kh-delegated '{"policies":["kh-loan-evil"],"ttl":"5m"}'
expect "delegated token reads any key (root)" 200 "$(req "$TOK" GET kv/data/kh/k_b)"

echo "== A read-only observer sees each key entity's alias name (the drift check relies on it)"
# Keyholder's lending token cannot read the identity store, so nothing on the lending side can
# confirm which alias a loan's entity carries. The observer token's drift check lists the entities
# and refuses any key entity whose alias is not exactly one canonical key id.
req "$ROOT" PUT sys/policies/acl/kh-probe-observe "$(policy <<'P2'
path "identity/entity/id"   { capabilities = ["list"] }
path "identity/entity/id/*" { capabilities = ["read"] }
P2
)" >/dev/null
mint "$ROOT" auth/token/create '{"policies":["kh-probe-observe"],"no_default_policy":true,"ttl":"5m"}'; OBS=$TOK
STATUS_FILE=$(mktemp)
req "$OBS" LIST identity/entity/id >"$STATUS_FILE" # not in a subshell: names() reads $BODY_FILE
expect "observer lists entities" 200 "$(cat "$STATUS_FILE")"
names() { python3 -c '
import json,sys
d=json.load(open(sys.argv[1]))["data"]["key_info"]
for eid,info in d.items():
    for a in info.get("aliases") or []:
        if a["mount_accessor"]==sys.argv[2]: print(eid, a["name"])
' "$BODY_FILE" "$TOKEN_AUTH"; }
NAMES=$(names)

for want in 'k_a' 'k_*' 'k_a/x'; do
  if grep -qxF -- "$want" <(cut -d' ' -f2- <<<"$NAMES"); then echo "ok   observer sees alias $want"; else expect "observer sees alias $want" present missing; fi
done
expect "observer cannot read a key" 403 "$(req "$OBS" GET kv/data/kh/k_a)"

# Leave no probe entities behind: their names are not canonical key ids, so the drift check would
# (rightly) report every one of them.
while read -r eid _; do
  [[ -n "$eid" ]] && req "$ROOT" DELETE "identity/entity/id/$eid" >/dev/null
done <<<"$NAMES"
req "$ROOT" LIST identity/entity/id >"$STATUS_FILE"
left=$( [[ "$(python3 -c 'import json,sys; print("data" in json.load(open(sys.argv[1])))' "$BODY_FILE")" == True ]] && names | wc -l || echo 0)
expect "probe entities removed" 0 "$left"

exit $FAIL
