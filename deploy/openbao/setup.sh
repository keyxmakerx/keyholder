#!/usr/bin/env sh
# Creates the vault layout Keyholder needs (decision 0001). Run it once, as the vault's
# owner, with an admin token that Keyholder never sees. Running it again is safe: it rewrites the
# same policies and role.
#
#   BAO_ADDR=https://bao.example:8200 BAO_CACERT=ca.pem BAO_TOKEN=<admin token> \
#     deploy/openbao/setup.sh --token-out /path/outside/data/vault-token
#
# --token-out FILE           also create Keyholder's lending token (policies keyholder, kh-self) and
#                            write it to FILE, mode 0600. FILE must not exist, and must not be inside
#                            Keyholder's data directory: the token is also the key to the token files.
# --observer-token-out FILE  also create the observer token (policy kh-observe) for the drift check.
# --snapshot-token-out FILE  also create the backup token (policy kh-snapshot) for Raft snapshots.
# BAO=vault         use HashiCorp Vault's CLI instead of bao.
#
# The audit devices are not created here: OpenBao only accepts them in the server configuration
# (see deploy/openbao/config.hcl). This script checks that at least one exists.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
BAO=${BAO:-bao}
token_out=
observer_out=
snapshot_out=
while [ $# -gt 0 ]; do
  case $1 in
    --token-out) token_out=$2; shift 2 ;;
    --observer-token-out) observer_out=$2; shift 2 ;;
    --snapshot-token-out) snapshot_out=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
# Both CLIs read their own variable names; accept either.
: "${BAO_ADDR:=${VAULT_ADDR:-}}"; : "${BAO_TOKEN:=${VAULT_TOKEN:-}}"
[ -n "$BAO_ADDR" ] && [ -n "$BAO_TOKEN" ] || { echo "set BAO_ADDR and BAO_TOKEN" >&2; exit 2; }
export BAO_ADDR BAO_TOKEN VAULT_ADDR="$BAO_ADDR" VAULT_TOKEN="$BAO_TOKEN"
[ -n "${BAO_CACERT:-}" ] && export VAULT_CACERT="$BAO_CACERT"

say() { printf '%s\n' "$*"; }

if ! "$BAO" read sys/mounts/kv >/dev/null 2>&1; then
  say "enabling KV version 2 at kv/"
  "$BAO" secrets enable -path=kv -version=2 kv >/dev/null
fi

# One version per key, so no loan can read a value from before a rotation. A new KV v2 mount upgrades
# itself for a moment after it is enabled and refuses writes until then, so wait for it.
tries=0
until err=$("$BAO" write kv/config max_versions=1 2>&1 >/dev/null); do
  tries=$((tries + 1))
  case $err in
    *"Upgrading from non-versioned to versioned"*) [ "$tries" -lt 30 ] && { sleep 1; continue; } ;;
  esac
  printf '%s\n' "$err" >&2
  exit 1
done

accessor=$("$BAO" read -field=accessor sys/auth/token)
case $accessor in *[!A-Za-z0-9_]*|'') echo "unexpected token auth accessor" >&2; exit 1 ;; esac

say "writing policies kh-loan-read, keyholder, kh-self, kh-observe, kh-snapshot"
sed "s/@TOKEN_AUTH_ACCESSOR@/$accessor/" "$here/policies/kh-loan-read.hcl" | "$BAO" policy write kh-loan-read - >/dev/null
"$BAO" policy write keyholder "$here/policies/keyholder.hcl" >/dev/null
"$BAO" policy write kh-self "$here/policies/kh-self.hcl" >/dev/null
"$BAO" policy write kh-observe "$here/policies/kh-observe.hcl" >/dev/null
"$BAO" policy write kh-snapshot "$here/policies/kh-snapshot.hcl" >/dev/null

say "writing token role kh-loan"
"$BAO" write auth/token/roles/kh-loan @"$here/roles/kh-loan.json" >/dev/null

say "auditing the X-Keyholder-Use header in plain text"
"$BAO" write sys/config/auditing/request-headers/X-Keyholder-Use hmac=false >/dev/null

if ! "$BAO" audit list 2>/dev/null | grep -q .; then
  say "WARNING: no audit device is enabled. Declare them in the server configuration." >&2
fi

# make_token FILE NAME POLICY... : a periodic orphan token. It never expires while it is renewed
# (renew-self is in kh-self, kh-observe and kh-snapshot), and renewing keeps the same token, so the token files
# stay readable.
make_token() {
  out=$1 name=$2; shift 2
  [ -e "$out" ] && { echo "$out exists; refusing to overwrite it" >&2; exit 1; }
  say "creating the $name token in $out"
  flags=
  for p in "$@"; do flags="$flags -policy=$p"; done
  # shellcheck disable=SC2086
  (umask 077; "$BAO" token create -orphan -no-default-policy $flags -period=168h \
    -display-name="$name" -field=token > "$out")
  # The Keyholder container runs as 65532:65532 and compose bind-mounts this file as it is, so that user must
  # be able to read it. Root can hand it over; anyone else is told how.
  if [ "$(id -u)" = 0 ]; then
    chown 65532:65532 "$out" && chmod 0400 "$out"
  else
    say "  run: sudo chown 65532:65532 $out  (the container's user must be able to read it)"
  fi
}
[ -n "$token_out" ] && make_token "$token_out" keyholder keyholder kh-self
[ -n "$observer_out" ] && make_token "$observer_out" kh-observer kh-observe
[ -n "$snapshot_out" ] && make_token "$snapshot_out" kh-snapshot kh-snapshot
say "done"
