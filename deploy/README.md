# Running Keyholder's vault

Keyholder gets its own OpenBao instance (threat model, rule 2). **OpenBao is the recommended server.** HashiCorp
Vault 2 works too; Vault 1.x is refused unless you turn on `allow_weak_vault` (see below). This folder holds
everything for it:

| Path | What it is |
| --- | --- |
| `compose.yaml` | OpenBao 2.7.3, pinned by digest, on Raft storage with TLS; the Keyholder service, its broker (not published yet) and its watcher |
| `claude-code/` | the watcher with Claude Code in it, which you build yourself (see "The AI review") |
| `openbao/config.hcl` | the server configuration, with the two audit devices Keyholder's drift check expects |
| `openbao/policies/*.hcl`, `openbao/roles/kh-loan.json` | the vault layout from decision 0001; Keyholder compiles these same files in and compares the vault with them |
| `openbao/setup.sh` | the owner's one-time layout script, run with an admin token Keyholder never sees |
| `dev/make-tls.sh`, `dev/bootstrap.sh` | a throwaway CA, and init plus unseal from the command line for a development stack |

## Development stack

```sh
deploy/dev/make-tls.sh
docker compose -f deploy/compose.yaml up -d openbao
deploy/dev/bootstrap.sh
```

`bootstrap.sh` needs the `bao` CLI on your `PATH`. It keeps the unseal key and root token in `deploy/dev/.state/`,
which is fine for a throwaway stack and wrong for anything else. The three Keyholder tokens land in
`deploy/secrets/`. All three folders are git-ignored. To run Keyholder on those tokens, start it with
`KEYHOLDER_SECRETS=./secrets docker compose -f deploy/compose.yaml --profile app up -d`.

To try the web route instead, skip `bootstrap.sh`: start both services with no `KEYHOLDER_SECRETS`, and the setup
wizard initialises the new vault (see below).

`tests/vault-probe/run.sh compose` does all of this, runs the probe and the integration tests, and tears it down.

## A real install

1. Use certificates from your own CA. Keyholder trusts only the CA file you give it, not the system roots.
2. Change the `127.0.0.1` port bindings to your private network or mesh address. Never a public one.
3. Set the vault up, from the web (the default) or from the command line.

### From the web: the setup wizard

Start both services with nothing else done: `docker compose -f deploy/compose.yaml --profile app up -d`. OpenBao
starts uninitialised, and Keyholder sees `KEYHOLDER_SECRETS_DIR` (`/run/keyholder-secrets`, a named volume) with no
tokens in it yet, so it starts in setup mode. Get a setup code with `docker exec -it keyholder keyholder setup-code`,
open Keyholder, and step 1 of the wizard is **Set up the vault**:

1. Pick how many unseal keys to make and how many open the vault (3 and 2 by default). With more than one key,
   at least 2 must be needed, so one lost sheet does not open the vault.
2. Keyholder initialises the vault and shows the keys on a sheet you can print. It never writes them anywhere.
   Give them to different people or keep them in different places.
3. In the same step Keyholder unseals the vault and, with its first call, trades the init root token for one that
   lives at most 15 minutes and cannot be renewed, revoking the init token. With that short token, held in memory
   only, it lays the vault out exactly as `setup.sh` does, makes its three tokens, writes them to the secrets volume
   (owner-only files), and revokes it, checking that the vault no longer takes it. Each step is an event in the
   audit trail; no key or token is.
4. Press "I saved them" and type back the key it asks for, picked at random. Until you do, the keys stay in memory
   and on the page, so a closed tab loses nothing; once you do, Keyholder forgets them, restarts in place with its
   tokens, and the wizard goes on to the owner's passkey.

If a step fails after the vault is initialised, the page still shows the keys and lists what is left. **Try again**
repeats the remaining steps with the short root token still in memory; **Stop** revokes it. If Keyholder stops in
between, the short token dies on its own within 15 minutes: make a new root token with your unseal keys
(`bao operator generate-root`) and finish with `setup.sh` below. Only a crash in the very first call after init can
leave the long-lived init root token valid; revoke it by its accessor with the new root token.

The wizard only initialises a vault nobody has initialised. It is open only before the owner exists, and only to the
browser that entered the setup code.

### From the command line: `setup.sh`

1. Start OpenBao and initialise it yourself, with as many key shares as you want people:
   `bao operator init -key-shares=3 -key-threshold=2`. Keep the shares and the root token offline.
2. Unseal, then run the layout script with an admin token:

   ```sh
   BAO_ADDR=https://<vault>:8200 BAO_CACERT=ca.crt BAO_TOKEN=<admin> \
     deploy/openbao/setup.sh --token-out /srv/keyholder-secrets/vault-token \
                             --observer-token-out /srv/keyholder-secrets/observer-token \
                             --snapshot-token-out /srv/keyholder-secrets/snapshot-token
   ```

3. Point compose at that folder: `KEYHOLDER_SECRETS=/srv/keyholder-secrets docker compose ... up -d`. The Keyholder
   container runs as user `65532:65532` and reads the files as they are on the host, so that user must be able to
   read them. `setup.sh` does this itself when it runs as root. Otherwise run
   `sudo chown 65532:65532 /srv/keyholder-secrets/*-token && sudo chmod 0400 /srv/keyholder-secrets/*-token`.
   The folder is mounted whole, so that user must own it as well: `sudo chown 65532:65532 /srv/keyholder-secrets`.
   If it can't read the token, Keyholder stops at start with "the vault token file cannot be read".
4. Revoke the root token (`bao token revoke <root>`). Generate a new one with the unseal shares when you need one.

Outside compose, the token files can also be named one by one with `KEYHOLDER_VAULT_TOKEN_FILE`,
`KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE` and `KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE`; each wins over the file of the same
role in `KEYHOLDER_SECRETS_DIR` (`vault-token`, `observer-token`, `snapshot-token`). The secrets folder must not be
inside the data directory.

### Unsealing

The vault comes back **sealed after every restart**, including image updates. Keyholder lends nothing until a
person unseals it. When it is sealed, the Now page shows an unseal form: enter one key at a time, each confirmed
with a passkey tap that signs the vault's address and the progress so far. Keyholder sends each key once to the
vault and never keeps it. `bao operator unseal` works as well.

### Optional: unattended restarts with a static seal

If restarts must not wait for a person, OpenBao's static seal unseals the vault itself from a 32-byte key it reads
at start ([OpenBao docs](https://openbao.org/docs/configuration/seal/static/)):

```hcl
seal "static" {
  current_key_id = "20261220-1"
  current_key    = "file:///openbao/unseal/unseal-20261220-1.key"
}
```

The trade-off is plain: the key sits beside the vault, so anyone who gets the vault host's disk, or the volume
holding that key and a copy of the Raft data, can open every key Keyholder lends. A Shamir seal makes a stolen disk
useless without the people who hold the keys. Use the static seal only where the vault host is as well guarded as
the keys themselves, keep the key file on a different volume from the Raft data and from every backup, and rotate it
with `previous_key`. A vault with an auto seal gets recovery keys instead of unseal keys at init, which the wizard
does not handle yet: initialise such a vault from the command line and use `setup.sh`. Shamir stays the default.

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

### The audit match

Keyholder reads the vault's own audit file (`KEYHOLDER_VAULT_AUDIT_FILE`) and compares it with what was approved.
Every key read must be a use Keyholder recorded in the minute before it, made with that loan's own token, and every
loan token made must belong to a loan. Anything else **halts lending**, alerts every channel, and shows on the Now
page: which key was read, when, from which address and with whose token. A loan's stolen token is revoked at once.
So is a loan token nobody asked for.

If you can't explain what it shows, someone may hold Keyholder's vault token. Halting does not lock them out:
press "Shut it all down", replace the vault token, and replace the values of the keys named. Reading a key yourself
with the vault's own tools shows up the same way. Acknowledge it with your passkey and lending goes on.

It needs three things, which the compose file and `config.hcl` already have:

- the audit file mounted read-only where Keyholder can see it, with the rotated files beside it;
- read access for Keyholder's user: `mode = "0640"` on the audit device, and the vault's group (`group_add`);
- `hmac_accessor = "false"` on the file device. An accessor names a token and cannot use it. Values and tokens
  stay hashed.

Coming from an earlier version, copy the `file/` block of `config.hcl` into yours and restart the vault. The Now page
says "Vault reads are not checked" until the match runs. Once it has run, it also halts if the file can't be read for
two minutes, or if a loan never appears in it: a check that sees nothing must not look like a clean one.

**Rotating the file.** Rename it, then tell the vault to reopen it. Keep the newest renamed file uncompressed and in
the same folder until the next rotation:

```sh
docker compose -f deploy/compose.yaml exec openbao mv /openbao/logs/audit.log /openbao/logs/audit.log.1
docker compose -f deploy/compose.yaml kill -s HUP openbao
```

Keyholder reads the renamed file to its end first, also when it was down meanwhile. Don't empty the file in place
(logrotate's `copytruncate`): entries can be lost. Keyholder then alerts, and the Now page says which part was missed
until you confirm with your passkey that you have seen it. That alone does not halt lending, and neither does
restarting the vault.

Restoring an older copy of Keyholder's database halts lending once if a key was read after the copy was made, because
the copy has no record of those reads.

### The outside copy of the event log

Keyholder's event log is chained, so an edit in the middle shows. Two things a chain can't show by itself: the newest
events cut off, or the whole log rewritten. For that, a small receiver on **another machine** keeps the log's anchors:
event numbers and hashes, never the events. Keyholder sends one within a minute of any new event, and compares its
whole log with every anchor at each start and once a day.

Where you run it decides what it is worth. **It must not share a machine or an account with Keyholder:**

- not the Keyholder host, the vault host, or a virtual machine on the same hypervisor;
- not a machine that the Keyholder host can log in to, or that the same admin password, SSH key or Ansible user opens;
- not a folder on a NAS that the Keyholder host mounts.

A Raspberry Pi with its own login, or a small server elsewhere on your mesh, is enough. One receiver serves one
Keyholder.

1. Make the shared key once, and put the same file on both machines, readable by user 65532 only. On the Keyholder
   host keep it outside `/data`, so a backup of the data folder doesn't carry it.

   ```sh
   openssl rand -hex 32 > anchor-key
   sudo chown 65532:65532 anchor-key && sudo chmod 0400 anchor-key
   ```

2. On the other machine, run the receiver from the same image, by digest:

   ```sh
   docker run -d --name keyholder-anchors --init --restart unless-stopped \
     --read-only --cap-drop ALL --security-opt no-new-privileges:true \
     -p <its private address>:8099:8099 \
     -v kh-anchors:/data -v "$PWD/anchor-key:/run/anchor-key:ro" \
     ghcr.io/keyxmakerx/keyholder@sha256:<digest> \
     anchor-log --key-file /run/anchor-key
   ```

   Let only Keyholder reach port 8099. Plain HTTP is fine on a private network: both sides sign every message with the
   key, and hashes are not secret.

3. In Keyholder's service, set `KEYHOLDER_ANCHOR_URL` to that machine and mount the key file (both are in
   `compose.yaml`, commented out), then restart it. Settings shows when the copy last confirmed an event.

| What you see | What it means |
| --- | --- |
| **Lending halts**, "Keyholder's own event log is not the one it was" | Events were cut off, changed or rewritten since they were sent, or an older copy of the database was restored. The Now page says where the two differ. |
| Alert: the outside copy can't be reached | It has been away for 15 minutes. Lending goes on, and new events are not protected until it is back. |
| Alert: the outside copy lost an anchor | The receiver no longer has something it confirmed. Look at that machine. Lending goes on. |

If you restored a backup of Keyholder yourself, the halt is expected: run `keyholder restored` (see "Backing up and
restoring Keyholder"), then acknowledge this one with your passkey. That starts a
new run of anchors. The old ones stay in the receiver's file, `anchors.jsonl`, and so does the point where the new run
began. If you did not restore anything, press "Shut it all down" and find out who can write to Keyholder's database.

`keyholder verify` makes the same comparison by hand.

**If you audit the receiver's file**, look at every change of `epoch`. It stays there forever, and each one must match
an `anchor.restarted` event in Keyholder's log, whose `proof` names the passkey approval (`anchor.ack`). A new epoch
without one means someone with the shared key started it, not an owner. Someone who has broken into Keyholder has that
key, and can write a false event too. So also ask yourself whether you did confirm it with your passkey at that time.
What the outside copy can and can't show then is in the [threat
model](../docs/threat-model.md#what-someone-inside-keyholder-can-do-to-the-outside-copy).

The receiver writes a warning to its own log when a new run starts. To hear of it from a machine that Keyholder can't
touch, have something there watch for it:

```sh
docker logs keyholder-anchors 2>&1 | grep "started a new run of anchors"
```

### The AI review

Keyholder's fixed rules look at what your AIs do, and need nothing from you. You can also have an AI read it once an
hour. That is optional, and off until you connect a service. It only tells you what it finds. It will miss things: nobody
has measured how many, and the AI that it watches can try to fool it.

**What leaves your server:** which programs ran and when, and most names of folders and files, with names of people,
machines and keys, addresses and values replaced. Keys, file contents and what programs printed are never sent. Under
**Findings** you can look at such a copy before you connect anything, and afterwards at the exact text of every review.

1. Start the watcher. It is a container of its own that reaches neither the vault nor Keyholder's port:

   ```sh
   docker compose -f deploy/compose.yaml --profile app --profile watcher up -d
   ```

2. Open **Findings**, then **connect one of your choice**, and pick how it is connected:

| Choice | What you need | Who gets the copy |
| --- | --- | --- |
| Anthropic (Messages API) | a key from the Claude Console, made for this alone and with a spending limit | Anthropic |
| OpenAI and services that work like it | that service's `https` address, a key and the name of a model | that service. One of your own is fine too, on a private address |
| Claude Code on this server | Claude Code in the watcher's container, signed in by you, as below | Anthropic. It counts towards your Claude plan |

Keyholder tries the service with made-up lines before it connects it. One of them is bad, and the model has to point at
it. The key is kept in the watcher's own volume, `kh-watcher-key`, and in nothing else. If your service's certificate is
from a CA of your own, mount the CA's certificate and set `KEYHOLDER_WATCHER_CA_FILE`, as `compose.yaml` shows.

**Claude Code on this server.** Keyholder's image doesn't have Claude Code in it. You build a small image that takes it
from Anthropic's own package source and checks Anthropic's signing key, and then sign in yourself:

```sh
alias kw='docker compose -f deploy/compose.yaml -f deploy/claude-code/compose.yaml --profile app --profile watcher'
CLAUDE_CODE_VERSION=2.1.352-1 kw build watcher
kw run --rm -it --entrypoint claude watcher auth login
kw up -d
```

You choose the version of Claude Code. Without `CLAUDE_CODE_VERSION`, or with one that isn't there any more, the build
stops and lists those there are, the newest first. It prints the version that it installed. If you run a release, put
`KEYHOLDER_IMAGE=ghcr.io/keyxmakerx/keyholder@sha256:<digest>` in front as well.

- The login is in a volume of its own, `kh-watcher-claude`. Keyholder never reads it or shows it. Use this login for
  nothing else.
- For each review, Claude Code is started with no tools, no settings, no MCP servers and an empty folder. It has to say
  that it has none, and is stopped if it doesn't or if it uses one. It gets the same copy as any other service, and adds
  a few facts of its own, such as the date and the version of the server's Linux.
- It never updates by itself. Now and then, build again with a newer version and `--no-cache --pull`, and start it again.
- **Disconnect** on the page stops the reviews, but doesn't delete this login. For that, run
  `kw run --rm --entrypoint claude watcher auth logout`.

**To see how well a model does**, the watcher can try it on made-up records, some of which are bad. This costs money at
the service, or counts towards your plan. Without `--go` it only says how much it would send:

```sh
docker compose -f deploy/compose.yaml --profile watcher exec watcher keyholder-watcher measure
```

**To stop it all**, press **Disconnect**, or stop the container. Disconnect while the container runs: the watcher deletes
the service's key itself, a few seconds later. If you stopped the container first, the key stays in `kh-watcher-key`
until it runs again. Deleting the key at the service works in any case. The fixed rules go on. What the service already got, it
keeps by its own terms.

### Backing up the vault

Keyholder takes a Raft snapshot on a schedule with the backup token, into `KEYHOLDER_SNAPSHOT_DIR` (`/snapshots`
in the compose file), every `KEYHOLDER_SNAPSHOT_EVERY_HOURS` (default 24), and keeps the newest
`KEYHOLDER_SNAPSHOT_KEEP` (default 14). Old ones are removed only after a new one succeeds. A failed snapshot records
`vault.snapshot_failed` and alerts. While the vault is sealed or unreachable, a snapshot that is due waits, and is taken
about 30 seconds after the vault is unsealed. Point your backup tool at that folder. A snapshot
is encrypted by the vault: restoring one (`bao operator raft snapshot restore`) needs the unseal keys, so keep
those apart from the backups.

### Backing up and restoring Keyholder

The vault's snapshots hold the keys. Everything else is in Keyholder's own data folder, `/data`: people, passkeys, AI
identities and their limits, machines, and the whole history. The database in it holds no key, no password and no AI
token, only their hashes, but it does show who may do what. Keep a backup of it as private as the machine itself, and
never in the same place as the vault token: together they open the loan token files.

**To back up**, stop Keyholder and copy the folder. Don't copy it while Keyholder runs: the copy may be damaged.

```sh
mkdir -m 700 -p keyholder-backups
docker compose -f deploy/compose.yaml --profile app stop keyholder
docker compose -f deploy/compose.yaml --profile app cp -a keyholder:/data "./keyholder-backups/$(date +%F)"
docker compose -f deploy/compose.yaml --profile app start keyholder
```

If the database file is deleted or replaced while Keyholder runs, Keyholder alerts you and stops, so that nothing more is
written to the old file.

**To restore**, put the copy into an empty volume, so nothing of the newer database stays beside it. The second command
deletes Keyholder's current data for good. Copy that aside first, as above, if you may still need it.

```sh
docker compose -f deploy/compose.yaml --profile app rm -sf keyholder
docker volume rm keyholder_kh-data
docker compose -f deploy/compose.yaml --profile app create keyholder
docker compose -f deploy/compose.yaml --profile app cp -a ./keyholder-backups/2026-12-25/. keyholder:/data
docker compose -f deploy/compose.yaml --profile app start keyholder
```

An older copy still trusts what you took away after it was made: AI tokens you revoked, passkeys and machines you
removed, a recovery code you used, an AI you paused. So **after every restore**, unseal the vault if it is sealed, and run:

```sh
docker exec -it keyholder keyholder restored
```

It lists the passkeys and then the machines in this copy, and you type the numbers of those that should no longer work. Then it ends every AI
token, loan and waiting request, pauses every AI, and signs everyone out. A recovery code that was used or replaced since
the backup stops working too. Afterwards, look through each AI's limits, the rules of each machine and where each key may be sent,
since your changes to those are gone as well. Then give each AI a new token and resume it.

Keyholder notices most restores by itself. Within seconds of any event it notes in the vault how far its log goes, and it
compares the two at each start. If the database is older, it refuses every AI, every machine and every approval, alerts, and says so on
the Now page until you run the command. If you see that and did not restore anything, someone changed Keyholder's
database: find out who can write to it.

| It can't notice | What to do |
| --- | --- |
| A restore of the vault and Keyholder together, such as a snapshot of the whole machine: then both are equally old | Run `keyholder restored` yourself |
| A copy made before 0.2.0-beta.4 first ran, put back with a vault from before that too | Run `keyholder restored` yourself |
| What happened while the vault was sealed or away, if Keyholder never reached it again before the restore | Run `keyholder restored` yourself |

After a restart, Keyholder makes the comparison before it lets anyone approve. The vault has to be unsealed for that, so
root commands and lent folders wait for it as well, and an SSH visit that was open ends.

### Audit devices

OpenBao accepts audit devices only in the server configuration. `config.hcl` declares a local file and a copy on stdout
for your log driver to ship off the host. If you add one, or change where one writes, the drift check reports it until
Keyholder's expected layout says the same. It also reports options that would take entries out of the log or put values
in it, such as `log_raw`; `mode` and `hmac_accessor` are yours to set. If the file is somewhere else in your vault, name
it in `KEYHOLDER_VAULT_AUDIT_FILE_IN_VAULT`. If every audit device fails, OpenBao refuses requests, so this fails
closed.

### HashiCorp Vault

Vault 2.x passes the same tests as OpenBao (see decision 0001), so the same layout works there with `BAO=vault`.
Enable the audit devices with `vault audit enable` instead of the configuration file, at `file/` and `stdout/`, with the
options that `config.hcl` has. If your `file_path` is another one, set `KEYHOLDER_VAULT_AUDIT_FILE_IN_VAULT` to it.

Vault 1.x (tested on 1.21) treats a `*` that reaches a path through the loan policy template as a glob: a loan
for the alias `k_*` would read every key. Keyholder never sends such an alias, but on 1.x that check inside
Keyholder is the only guard, so Keyholder refuses to start on a server below version 2 unless `allow_weak_vault`
is set, and the drift check reports it.
