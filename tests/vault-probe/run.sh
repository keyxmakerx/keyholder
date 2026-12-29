#!/usr/bin/env bash
# Starts a throwaway vault in Docker, lays it out with deploy/openbao/setup.sh, and runs probe.sh
# and the kh-vault integration tests against it. CI runs this once per target.
#
#   tests/vault-probe/run.sh openbao      # OpenBao 2.7.3 dev server with declared audit devices
#   tests/vault-probe/run.sh vault-1.21   # HashiCorp Vault 1.21 dev server
#   tests/vault-probe/run.sh vault-2      # HashiCorp Vault 2.x dev server
#   tests/vault-probe/run.sh compose      # deploy/compose.yaml: OpenBao on Raft with TLS
#
# Needs docker, curl, python3 and cargo. Leaves nothing running unless KEEP=1.
set -euo pipefail

target=${1:?target}
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
name=kh-probe-$target
port=18200
root=root
export KH_PROBE_ALIAS_GLOB_KNOWN= KH_TEST_WEAK_VAULT= KH_TEST_RAFT=

OPENBAO=openbao/openbao:2.7.3@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9
VAULT_1_21=hashicorp/vault:1.21@sha256:4e33b126a59c0c333b76fb4e894722462659a6bec7c48c9ee8cea56fccfd2569
VAULT_2=hashicorp/vault:2.2.2@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6

cleanup() {
  local failed=$?
  # The vault's own words, without its audit log on stdout, are often the only hint when a check fails.
  if [[ $failed != 0 && $target == compose ]]; then
    docker compose -f "$repo/deploy/compose.yaml" logs --no-log-prefix openbao 2>&1 | grep -v '^{' | tail -40 >&2 || true
  elif [[ $failed != 0 ]]; then
    docker logs "$name" 2>&1 | grep -v '^{' | tail -40 >&2 || true
  fi
  [[ -n "${mirror:-}" ]] && kill "$mirror" 2>/dev/null
  [[ "${KEEP:-}" == 1 ]] && return
  docker rm -f "$name" "$name-fresh" >/dev/null 2>&1 || true
  if [[ "$target" == compose ]]; then
    # down -v destroys the stack, so its unseal state and tokens are useless now too.
    docker compose -f "$repo/deploy/compose.yaml" down -v >/dev/null 2>&1 || true
    rm -rf "$repo/deploy/dev/.state" "$repo/deploy/secrets"
  fi
  rm -rf "$work"
}
trap cleanup EXIT

# The CLI for setup.sh comes out of the same pinned image as the server.
cli_from() { # cli_from IMAGE PATH-IN-IMAGE NAME
  local id; id=$(docker create "$1"); docker cp "$id:$2" "$work/$3" >/dev/null; docker rm "$id" >/dev/null
}

case $target in
  openbao)
    cli_from "$OPENBAO" /usr/bin/bao bao; export BAO="$work/bao"
    docker run -d --name "$name" -p "127.0.0.1:$port:8200" \
      -v "$repo/tests/vault-probe/dev-audit.hcl:/openbao/config/audit.hcl:ro" \
      -e BAO_DEV_ROOT_TOKEN_ID=$root "$OPENBAO" >/dev/null
    addr=http://127.0.0.1:$port
    audit_cmd="docker exec $name cat /openbao/logs/audit.log && docker logs $name 2>&1" ;;
  vault-1.21|vault-2)
    image=$VAULT_1_21; [[ $target == vault-2 ]] && image=$VAULT_2
    [[ $target == vault-1.21 ]] && export KH_PROBE_ALIAS_GLOB_KNOWN=1 KH_TEST_WEAK_VAULT=1
    cli_from "$image" /bin/vault vault; export BAO="$work/vault"
    docker run -d --name "$name" -p "127.0.0.1:$port:8200" -e VAULT_DEV_ROOT_TOKEN_ID=$root "$image" >/dev/null
    addr=http://127.0.0.1:$port
    audit_cmd="docker exec $name cat /openbao/logs/audit.log && docker logs $name 2>&1" ;;
  compose)
    cli_from "$OPENBAO" /usr/bin/bao bao; export BAO="$work/bao"; PATH="$work:$PATH"
    "$repo/deploy/dev/make-tls.sh"
    docker compose -f "$repo/deploy/compose.yaml" up -d openbao
    "$repo/deploy/dev/bootstrap.sh"
    addr=https://127.0.0.1:8200
    export BAO_CACERT=$repo/deploy/tls/ca.crt CURL_CA_BUNDLE=$repo/deploy/tls/ca.crt KH_TEST_VAULT_CA=$repo/deploy/tls/ca.crt
    root=$(cat "$repo/deploy/dev/.state/root-token")
    cp "$repo/deploy/secrets/vault-token" "$work/lending"; cp "$repo/deploy/secrets/observer-token" "$work/observer"
    cp "$repo/deploy/secrets/snapshot-token" "$work/snapshot"; export KH_TEST_RAFT=1
    compose="docker compose -f $repo/deploy/compose.yaml"
    audit_cmd="$compose exec -T openbao cat /openbao/logs/audit.log && $compose logs openbao" ;;
  *) echo "unknown target $target" >&2; exit 2 ;;
esac

for _ in $(seq 30); do curl -sf "$addr/v1/sys/health" >/dev/null && break; sleep 1; done

# The single unseal key, for the unseal test: dev servers print it, the compose stack's bootstrap keeps it.
if [[ $target == compose ]]; then
  unseal_key=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' "$repo/deploy/dev/.state/init.json")
else
  # A dev server answers health checks about 0.1 s before it prints the key, so wait for it.
  for _ in $(seq 100); do
    unseal_key=$(docker logs "$name" 2>&1 | sed -n 's/^Unseal Key: //p' | head -1)
    [[ -n $unseal_key ]] && break
    sleep 0.1
  done
fi
[[ -n $unseal_key ]] || { echo "no unseal key found for $target" >&2; exit 1; }

if [[ $target == vault-* ]]; then
  # Vault accepts audit devices through the API; match the layout's two devices, with the file where OpenBao has it.
  docker exec -u 0 "$name" sh -c 'mkdir -p /openbao/logs && chown vault:vault /openbao/logs'
  VAULT_ADDR=$addr VAULT_TOKEN=$root "$BAO" audit enable -path=file file file_path=/openbao/logs/audit.log \
    hmac_accessor=false >/dev/null
  VAULT_ADDR=$addr VAULT_TOKEN=$root "$BAO" audit enable -path=stdout file file_path=stdout >/dev/null
fi
if [[ $target != compose ]]; then
  BAO_ADDR=$addr BAO_TOKEN=$root "$repo/deploy/openbao/setup.sh" \
    --token-out "$work/lending" --observer-token-out "$work/observer" --snapshot-token-out "$work/snapshot"
fi

echo "== probe.sh against $target"
BAO_ADDR=$addr BAO_ROOT_TOKEN=$root bash "$repo/tests/vault-probe/probe.sh"
# probe.sh rewrites the layout with its own copies; put the real one back.
BAO_ADDR=$addr BAO_TOKEN=$root "$repo/deploy/openbao/setup.sh" >/dev/null

echo "== kh-vault integration tests against $target"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_ROOT_TOKEN=$root \
  KH_TEST_VAULT_TOKEN_FILE=$work/lending KH_TEST_VAULT_OBSERVER_TOKEN_FILE=$work/observer \
  KH_TEST_VAULT_SNAPSHOT_TOKEN_FILE=$work/snapshot \
  cargo test --locked -p kh-vault --test real_vault -- --test-threads=1

echo "== kh-lend over the real vault against $target"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_TOKEN_FILE=$work/lending \
  cargo test --locked -p kh-lend --test real_vault -- --test-threads=1

echo "== the kh CLI against kh-server over the real vault against $target"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_TOKEN_FILE=$work/lending \
  cargo test --locked -p kh-cli --test real_server

echo "== git and kh through the broker over the real vault against $target"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_TOKEN_FILE=$work/lending \
  cargo test --locked -p kh-cli --test broker

echo "== kh-server drift check and unseal against $target"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_ROOT_TOKEN=$root KH_TEST_VAULT_UNSEAL_KEY=$unseal_key \
  KH_TEST_VAULT_TOKEN_FILE=$work/lending KH_TEST_VAULT_OBSERVER_TOKEN_FILE=$work/observer \
  cargo test --locked -p kh-server --test real_vault -- --test-threads=1

echo "== the audit match against $target"
# The test follows a live copy of the vault's audit file, which only the vault's own user can read here.
case $target in
  openbao) docker exec "$name" tail -n +1 -F /openbao/logs/audit.log > "$work/audit.log" 2>/dev/null & ;;
  compose) $compose exec -T openbao tail -n +1 -F /openbao/logs/audit.log > "$work/audit.log" 2>/dev/null & ;;
  *) docker exec "$name" tail -n +1 -F /openbao/logs/audit.log > "$work/audit.log" 2>/dev/null & ;;
esac
mirror=$!
sleep 6 # what the tests above did must be old by the time this one starts looking
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_ROOT_TOKEN=$root KH_TEST_VAULT_TOKEN_FILE=$work/lending \
  KH_TEST_VAULT_AUDIT_FILE=$work/audit.log \
  cargo test --locked -p kh-server --test audit_match
sleep 6
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_VAULT_TOKEN_FILE=$work/lending \
  KH_TEST_VAULT_AUDIT_FILE=$work/audit.log \
  cargo test --locked -p kh-noleak --test broker_audit
kill "$mirror" 2>/dev/null || true; mirror=

echo "== no-leak scenario against $target, including the vault's audit log"
KH_REQUIRE_VAULT=1 KH_TEST_VAULT_ADDR=$addr KH_TEST_AUDIT_CMD=$audit_cmd \
  KH_TEST_VAULT_TOKEN_FILE=$work/lending KH_TEST_VAULT_OBSERVER_TOKEN_FILE=$work/observer \
  cargo test --locked -p kh-noleak --test vault -- a_real_vault_round_trip

if [[ $target == compose ]]; then
  echo "== audit devices wrote the use header"
  docker compose -f "$repo/deploy/compose.yaml" exec -T openbao grep -q '"x-keyholder-use"' /openbao/logs/audit.log
  echo "ok   audit log has X-Keyholder-Use"
  echo "== Keyholder's user can read the audit file, and not write it"
  # The same user, group and read-only mount as the keyholder service in deploy/compose.yaml.
  as_keyholder=(docker run --rm --user 65532:65532 --group-add 1000 --cap-drop ALL -v keyholder_bao-audit:/vault-audit:ro
    --entrypoint sh "$OPENBAO" -c)
  "${as_keyholder[@]}" 'head -c 1 /vault-audit/audit.log' | grep -q '{'
  ! "${as_keyholder[@]}" 'echo >> /vault-audit/audit.log' 2>/dev/null
  echo "ok   readable and read-only"
fi

echo "== first-run setup from the wizard against a new, uninitialised $target"
# A second server of the same kind that nobody has initialised: the wizard initialises it, lays it out, writes the
# three tokens and revokes root (crates/kh-server/tests/vault_init.rs).
fresh=$name-fresh; fport=18201; fresh_ca=; fresh_kind=openbao
printf 'storage "inmem" {}\nlistener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_disable = true\n}\ndisable_mlock = true\n' > "$work/fresh.hcl"
case $target in
  openbao)
    cat "$repo/tests/vault-probe/dev-audit.hcl" >> "$work/fresh.hcl"; chmod 644 "$work/fresh.hcl"
    docker run -d --name "$fresh" -p "127.0.0.1:$fport:8200" -v "$work/fresh.hcl:/fresh.hcl:ro" "$OPENBAO" \
      server -config=/fresh.hcl >/dev/null
    faddr=http://127.0.0.1:$fport ;;
  vault-1.21|vault-2)
    chmod 644 "$work/fresh.hcl"; fresh_kind=vault
    docker run -d --name "$fresh" -p "127.0.0.1:$fport:8200" -v "$work/fresh.hcl:/fresh.hcl:ro" "$image" \
      server -config=/fresh.hcl >/dev/null
    faddr=http://127.0.0.1:$fport ;;
  compose)
    # The deployed configuration: Raft, TLS and the declared audit devices.
    docker run -d --name "$fresh" -p "127.0.0.1:$fport:8200" --user 100:1000 -e SKIP_CHOWN=1 \
      -v "$repo/deploy/openbao/config.hcl:/openbao/config/config.hcl:ro" -v "$repo/deploy/tls:/openbao/tls:ro" \
      --tmpfs /openbao/file:uid=100,gid=1000 --tmpfs /openbao/logs:uid=100,gid=1000 --tmpfs /tmp \
      "$OPENBAO" bao server -config=/openbao/config/config.hcl >/dev/null
    faddr=https://127.0.0.1:$fport; fresh_ca=$repo/deploy/tls/ca.crt ;;
esac
for _ in $(seq 30); do
  curl -s ${fresh_ca:+--cacert "$fresh_ca"} "$faddr/v1/sys/seal-status" | grep -q '"initialized":false' && break
  sleep 1
done
KH_REQUIRE_VAULT=1 KH_TEST_FRESH_VAULT_ADDR=$faddr KH_TEST_FRESH_VAULT_CA=$fresh_ca KH_TEST_FRESH_VAULT_KIND=$fresh_kind \
  cargo test --locked -p kh-server --test vault_init
