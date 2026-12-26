# kh

`kh` is the client AI agents use to ask Keyholder for a key, wait for a person to approve, and use the key
without seeing it. It follows the agent API in [`docs/api/openapi.yaml`](../../docs/api/openapi.yaml).

## Settings

| Setting | Flag | Environment | Default |
| --- | --- | --- | --- |
| server | `--server` | `KH_URL` | none |
| token file | `--token-file` | `KH_TOKEN_FILE` | `$XDG_CONFIG_HOME/keyholder/token` |
| token | | `KH_TOKEN` | read from the token file |
| CA file | `--ca-file` | `KH_CA_FILE` | the Mozilla roots |

`KH_URL` must be Keyholder's own origin (its `KEYHOLDER_ORIGIN`): the server refuses any other host name with
421, even one that reaches it. The token file must be mode 0600. `kh run` removes all four variables from the command's environment.

## Commands

```sh
kh whoami                      # this identity, its ceiling, paused or not
kh status                      # open and recent requests and loans
kh request forgejo-ci-token --for 2h --uses 5 --why "Push the release tag for v0.4.1"
kh request --new --service "Grafana on the lab network" --kind api-key --access read-only \
   --for 1h --uses 2 --why "Export the uptime dashboards for the backup"
kh wait r_…                    # exit 0 approved, 3 not approved, 4 still pending
kh cancel r_…
kh return l_…
kh used l_… "Pushed the release tag" "Checked the build"   # what it was for, if you like
kh report l_… --note "The forge answered 401 unauthorized to the push"
kh request forgejo-ci-token --for 1h --uses 5 --why "…" --retry-of r_…   # after a person invites a retry
kh run forgejo-ci-token --why "Push the release tag for v0.4.1" -- git push origin v0.4.1
kh get deploy-key --why "Copy the deploy key for the rsync job" --to-file ./deploy_key
```

`--for` takes 1m to 24h: the vault refuses tokens shorter than a minute and caps loans at a day.

`kh report` ends the loan and tells the person its key did not work; a person may then invite one retry,
which `--retry-of` uses. The note is refused if it looks like it holds a secret: a known token prefix, a PEM
block, `password=…`-style text, or a long run of letters and digits.

Add `--json` to any command for one JSON object per result.

`kh run` puts a single value in `KH_SECRET` (or `--env NAME`). A login sets `NAME_USERNAME` and
`NAME_PASSWORD`. An `env` key sets the variables it holds, except `PATH`, `LD_*`, `DYLD_*` and `kh`'s own.

`kh get` writes a new file with mode 0600 and refuses a path that already exists. With `--field` it writes one
field of a login; without it, a login is written as a JSON object.

## What it promises, and what it does not

- **No command prints a value**, and there will never be one.
- **Plain HTTP only to loopback or private ranges** (`127/8`, `10/8`, `172.16/12`, `192.168/16`, `100.64/10`,
  `::1`, `fc00::/7`). Every address a name resolves to must be private, and the connection is pinned to them.
  No proxies, no redirects, no retries.
- **No use is spent on a command that cannot start**: the program is found, or the file is created, before the
  value is asked for. A read is never retried, because a timed-out read may already have spent its use.
- **The client checks its own SHA-256** against the builds the server publishes before `run` and `get`, and
  sends it with every read.
- **Output masking** replaces the value, each field, each `.env` value and each line of a multi-line value
  with `[masked by kh]`, also when the command writes it in pieces. Values shorter than 4 characters are not
  masked.

Masking and the self-hash check are conveniences, not controls (spec 6.4 and the threat model). A command
that has a value can print it in any form, and a modified client can skip any check it likes. What limits a
hijacked agent is on the server and in the vault.

## Tests

- `tests/cli.rs` runs the binary against a mock built from the contract (`tests/common/mock.rs`).
- `tests/real_server.rs` runs it against the real kh-server, set up and approved through kh-testkit's
  software passkey. It uses kh-testkit's fake vault, or a real one when `KH_TEST_VAULT_ADDR` is set:
  `tests/vault-probe/run.sh` does that for OpenBao and both HashiCorp Vault versions in CI.
