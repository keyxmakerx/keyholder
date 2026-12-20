# Running Keyholder's vault

Keyholder gets its own OpenBao instance (threat model, rule 2). **OpenBao is the recommended server.** HashiCorp
Vault 2 works too; Vault 1.x is refused unless you turn on `allow_weak_vault` (see below). This folder holds
everything for it:

| Path | What it is |
| --- | --- |
| `compose.yaml` | OpenBao 2.7.1, pinned by digest, on Raft storage with TLS; the Keyholder service (not published yet) |
| `openbao/config.hcl` | the server configuration, with the two audit devices Keyholder's drift check expects |
| `openbao/policies/*.hcl`, `openbao/roles/kh-loan.json` | the vault layout from decision 0001; Keyholder compiles these same files in and compares the vault with them |
| `openbao/setup.sh` | the owner's one-time layout script, run with an admin token Keyholder never sees |
| `dev/make-tls.sh`, `dev/bootstrap.sh` | a throwaway CA, and init plus unseal for a development stack |

## Development stack

```sh
deploy/dev/make-tls.sh
docker compose -f deploy/compose.yaml up -d openbao
deploy/dev/bootstrap.sh
```

`bootstrap.sh` needs the `bao` CLI on your `PATH`. It keeps the unseal key and root token in `deploy/dev/.state/`,
which is fine for a throwaway stack and wrong for anything else. The two Keyholder tokens land in
`deploy/secrets/`. All three folders are git-ignored.

`tests/vault-probe/run.sh compose` does all of this, runs the probe and the integration tests, and tears it down.

## A real install

1. Use certificates from your own CA. Keyholder trusts only the CA file you give it, not the system roots.
2. Change the `127.0.0.1` port bindings to your private network or mesh address. Never a public one.
3. Start OpenBao and initialise it yourself, with as many key shares as you want people:
   `bao operator init -key-shares=3 -key-threshold=2`. Keep the shares and the root token offline.
4. Unseal, then run the layout script with an admin token:

   ```sh
   BAO_ADDR=https://<vault>:8200 BAO_CACERT=ca.crt BAO_TOKEN=<admin> \
     deploy/openbao/setup.sh --token-out /srv/keyholder-secrets/vault-token \
                             --observer-token-out /srv/keyholder-secrets/observer-token \
                             --snapshot-token-out /srv/keyholder-secrets/snapshot-token
   ```

5. The Keyholder container runs as user `65532:65532`, and compose mounts the token files as they are on the host,
   so that user must be able to read them. `setup.sh` does this itself when it runs as root. Otherwise run
   `sudo chown 65532:65532 /srv/keyholder-secrets/*-token && sudo chmod 0400 /srv/keyholder-secrets/*-token`.
   If it can't read the token, Keyholder stops at start with "the vault token file cannot be read".
6. Revoke the root token (`bao token revoke <root>`). Generate a new one with the unseal shares when you need one.

The vault comes back **sealed after every restart**, including image updates. Keyholder lends nothing until a
person unseals it.

### The three tokens

| Token | Policies | Used for |
| --- | --- | --- |
| lending | `keyholder`, `kh-self` | writing keys, minting loans through `kh-loan`, take-back by accessor, its own renewal, sealing for "Shut it all down" |
| observer | `kh-observe` | the hourly layout and drift check, read-only |
| backup | `kh-snapshot` | scheduled Raft snapshots into the snapshot folder, nothing else |

All three are periodic orphan tokens (7-day period) that Keyholder renews. Keep all three files **outside** Keyholder's
data directory: the lending token is also the key that encrypts the loan token files in `/data`, so a copy of `/data`
alone reads nothing. Keyholder refuses to start if any token file is inside it.

The observer and backup tokens are optional. Without the observer token (`KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE`)
Keyholder runs, but nothing checks the vault for drift, and the Now page says so until you add it.

### Drift

With the observer token, Keyholder compares the vault with the layout `setup.sh` made once at start (after the
vault is unsealed) and then every hour: the policies, the `kh-loan` role, the `kv/` mount, the audit devices and
every key's identity entity. Any difference records a `vault.drift` event, alerts every channel, and **halts lending
and reading**. The Now page shows what differs. Put the vault back (re-running `setup.sh` restores the layout),
then press "I checked the vault" and confirm with your passkey. If the difference is still there, the next check
halts lending again within a minute.

Replacing the lending token (not renewing it) makes existing token files unreadable. Their loans can still be taken
back, because that needs only the accessor in Keyholder's database.

### Backups

Keyholder takes a Raft snapshot on a schedule with the backup token, into `KEYHOLDER_SNAPSHOT_DIR` (`/snapshots`
in the compose file), every `KEYHOLDER_SNAPSHOT_EVERY_HOURS` (default 24), and keeps the newest
`KEYHOLDER_SNAPSHOT_KEEP` (default 14). Old ones are removed only after a new one succeeds. A failed snapshot records
`vault.snapshot_failed` and alerts. Point your backup tool at that folder, not at `/data`. A snapshot
is encrypted by the vault: restoring one (`bao operator raft snapshot restore`) needs the unseal keys, so keep
those apart from the backups.

### Audit devices

OpenBao accepts audit devices only in the server configuration. `config.hcl` declares a local file and a copy on
stdout for your log driver to ship off the host. If you add or change one, the drift check reports it until
Keyholder's expected layout says the same. If every audit device fails, OpenBao refuses requests, so this fails
closed.

### HashiCorp Vault

Vault 2.x passes the same tests as OpenBao (see decision 0001), so the same layout works there with `BAO=vault`.
Enable the audit devices with `vault audit enable` instead of the configuration file.

Vault 1.x (tested on 1.21) treats a `*` that reaches a path through the loan policy template as a glob: a loan
for the alias `k_*` would read every key. Keyholder never sends such an alias, but on 1.x that check inside
Keyholder is the only guard, so Keyholder refuses to start on a server below version 2 unless `allow_weak_vault`
is set, and the drift check reports it.
