# 0007: Delivering a secret to a service, not to the AI

- Status: accepted (2026-12-25)
- Date: 2026-12-25
- Planned for 0.2.0-beta.4, after SSH access (decision 0006).

## Context

An AI that deploys an app often has to give the app a secret: a database password, an API key for a payment
service. Today the owner copies it in by hand, or the AI would need the value, which the rule of this project forbids:
no stored value is ever handed to an agent.

A delivery puts one key's value in one place on one machine, where one service can read it and the AI's account
can't. The AI can ask for it, the owner approves it with a passkey, and the root helper (decision 0003) does the work.

## Decision in short

- **Only deliveries that the owner listed in the machine's rules can be asked for**, and a new one waits for
  `sudo kh-hostd policy accept` at the console, like every rule that allows more.
- **The value goes from the vault to the helper**, through the broker, sealed to a key that only the helper holds.
  It never passes through Keyholder's server, or in the clear through a reverse proxy in between.
- **The helper writes it where only the service can read it**, as a systemd credential by default.
- **It is refused when the AI could reach the value anyway**: when the service runs as the AI's account, or the AI
  can change what the service runs, how it is started, or where the value is kept.
- **Every read of the delivered file by anyone but the service is recorded and alerts the owner.**
- **Take back** removes the value from the machine. A rotated key is delivered again, with the owner's passkey.

## Asking

```sh
kh deliver db-password --why "The site needs the new database password"
kh deliver list
```

The AI names a key it may ask for and a delivery from the machine's list. The answer is the place where the service
finds it, never the value. `kh deliver` waits for the answer like `kh sudo`, with the same messages and exit codes.

## The machine's list

```json
"accounts": { "agent": { "identity": "i_…", "deliveries": ["site-db"] } },
"deliveries": {
  "site-db": {
    "key": "k_…",
    "key_name": "db-password",
    "service": "site.service",
    "to": { "as": "credential", "name": "db_password" },
    "restart": false
  }
}
```

Deliveries are listed like tasks: once for the machine, and by name for each account that may ask. The key counts by its
id, so giving another key the same name changes nothing. A key that holds a login delivers its password only.

For a service that can't read systemd credentials, `to` is a file:

```json
"to": { "as": "file", "path": "/etc/site/db-password", "reader": { "group": "www-data" } }
```

`reader` is a `user`, who then owns the file with mode `0400`, or a `group`, with root as the owner and mode `0440`. It
can't be root or an AI's account. The file can't lie straight in `/`, `/etc` or `/var`, in a place that belongs to the
system, or in a folder that may be lent. The helper also refuses to replace a file that it didn't write itself. Services
that the machine stands on, such as the SSH server, systemd's own and the helper, can't be named.

Every change but two waits for the console, and the old form stays in force meanwhile, so that a service doesn't lose
its value over a rule that nobody has accepted yet. Taking a delivery away, or its restart, applies at once.

## Where the value goes

**As a systemd credential.** The helper writes the value to `/etc/keyholder/credstore/<name of the rule>`, root's, mode `0400`, in a
folder that only root can enter. It adds a drop-in to the unit with `LoadCredential=<credential>:<that path>`, and
reloads systemd. This needs systemd 247. systemd gives the service its own copy under `$CREDENTIALS_DIRECTORY`, readable
only by the service's user, on a file system that isn't swapped out, and never in the environment, where
`/proc/<pid>/environ`, crash reports and child processes would see it. Where `systemd-creds` can encrypt with the
machine's key or TPM, the helper uses `LoadCredentialEncrypted=` and stores only the encrypted form. That needs systemd
250. On a systemd older than 247 a credential is refused, and the answer names the version found and the one needed.

**As a file**, only where the owner chose it: written through a handle opened with no links and no other mounts, as for
folders, with the owner and mode above, and replaced by rename so that no half-written file is ever read.

The helper restarts the service only when the rule says so. Otherwise it says that the service needs a restart.

## Refused, whatever the list says

The helper checks these when the request is made, again right before it writes, and every 30 seconds while the
delivery stands. If one becomes true later, the value is removed and the owner is alerted. Only while it can't tell, such
as when the owner has changed the unit and not yet reloaded systemd, it waits up to 5 minutes first.

- The service runs as the AI's account, one of its subuid ranges, or with a group that an AI's account is in. The same
  goes for its processes, if it runs now: a unit can say one user and its program become another.
- **The service shares its user.** It needs one of its own: another unit that systemd has loaded names the same user, also
  one that doesn't run now, or a process of that user is outside the service's cgroup, such as a login or a cron job. For a
  file, the same goes for its reader: nothing else may run as that user, or with that group. The answer names the unit or
  the process. A service that runs as root is left out, since root reads everything.
- The service has `DynamicUser=`. Its user changes and could be one of the AI's, and the helper couldn't tell its reads
  from others'. A unit that starts its program with `sudo`, `su` or the like is refused for the same reason.
- **The AI can change what the service does at start**: it can write the unit file or a drop-in, or the folder where one
  could be added, the program in `ExecStart=` and the others, a folder on their paths, an `EnvironmentFile=`, the
  `WorkingDirectory=`, or a file the unit names with `ReadWritePaths=` or the like. The helper reads the unit as systemd
  shows it (`systemctl show`, and `busctl` for the credentials it has, which the first can't print) and checks each
  path, as `kh sudo` checks programs, and every path in the arguments and the environment. It looks through everything
  in the folder that the service works in and next to its scripts, because one module that the AI owns is enough. More
  than 100,000 files there can't be checked, and are refused.
- The unit was changed since systemd read it, or systemd knows it under another name.
- For a file: a reader that is an AI's account or root, a group that an AI's account is in, or a user who shares a group
  with one. The console refuses such a rule outright, and the helper looks again before each write. The reader must also
  be the one the service runs as, or the service starts as root.
- The AI can write anywhere on the path to the credential store or to a `file` target, or the target is inside a
  folder that is lent to an AI.
- The service runs inside a container, or under another service manager, where the helper can't see who reads it.
- The service is a user service (`systemctl --user`).
- The AI's account has sudo, or a group that amounts to root. That is already refused by decision 0003.

## What the owner sees and signs

The helper writes a **delivery document**: version, host id, one-time number, identity, policy serial, the rule's name,
the key's id and name, the service, the user and groups it runs as, its program and unit with their owners, where the
value goes, whether the service restarts, and the warnings below. The step-up is `delivery.approve`, with the
document in its terms. The helper builds the terms itself and checks the signature with the keys it stored, as for
root runs.

The card warns, in this order:

1. **An AI that controls what the service does with its input can make it reveal the value.** For example, an app with
   a debug page, or one that writes its settings to a log. A delivery fits a service that the AI deploys but doesn't
   write. The card says so every time.
2. The service listens on a port that the AI's account can reach. That is normal, and is why warning 1 matters.
3. The service restarts when the value arrives.

## How the value travels

1. The approval makes no token. The helper checks the owner's signature and the machine first, and only then does its
   network process ask the broker for the delivery, with the machine's `khh_` token. The signed document holds an X25519
   public key that the helper made for this one delivery.
2. The broker asks Keyholder, which checks that the delivery is approved, not yet fetched, less than 15 minutes old and
   still in the rules, and that nothing is paused or shut down. Only now does Keyholder mint a loan token for that one
   key, as for the broker, that can read once and lives at most two minutes. So no token exists for a delivery that the
   helper refuses, and one that is made lives for seconds. The delivery counts as fetched before the token is made.
3. The broker reads the value with the loan token and seals it to that public key (HPKE: X25519, HKDF-SHA256 and
   ChaCha20-Poly1305, no other choice). The machine's id, the delivery's id and the whole signed document are bound in, so
   the answer fits no other delivery. The value is padded to a multiple of 1 KiB first, so the answer's size says little
   about its length. It answers once.
4. Only the helper's root process holds the private key. It opens the value, writes it, wipes its copies and forgets
   the key. The private key is only ever in its memory. If the helper restarts first, or the fetch fails, the request has
   failed and the AI has to ask again. Nothing is tried twice.

So the value never passes through Keyholder's server, or through its proxy in the clear, and is never in its database,
logs, events or answers. The vault's audit log shows the read, and the audit match ties it to the approved delivery. A
read that isn't tied to one raises the usual alarm.

That loan is a loan like any other to the vault's side of Keyholder, so the audit match, taking back and crash recovery
cover it. To agents it doesn't exist. Its holder is a fixed identity of Keyholder's own, which the database lets nobody
rename, pause or give a token, and the database refuses a delivery's loan for any other holder, or any other loan for
this one. So even a list that forgot to leave these loans out could not hand one to an AI.

That doesn't protect the key from a hacked server. It makes the loan tokens, so it could read the key from the vault
itself, as it could without deliveries. The audit match alerts on such a read. It runs inside Keyholder, so whoever
controls the server could silence it, but not the copy of the vault's audit log that is kept on another host.

The broker gets the machine's token, so Keyholder can't say where that goes. The machine keeps the broker's address, which
the owner accepts at the console together with the first rule that delivers something, or with
`sudo kh-hostd trust broker` after it moved. What Keyholder answers is only a
hint: if it names another address, the delivery is refused and that is logged. The address is `https` only, its
certificate has to come from the authority that the machine pinned for Keyholder, and redirects aren't followed.

## While it stands

- The helper puts an audit rule on the stored file, and on the `file` target, for reads by anyone but root and the
  service's user. Such a read alerts the owner, at most once an hour for each user.
- The delivery shows on the machine's page and on Now, with **Take back**.
- **Rotating the key** in Keyholder lists the deliveries of the old value. Each is delivered again when the owner
  approves it, in one passkey step for all of them. The old value is removed.

## When the key changes

1. Replacing the value asks every machine that has the old one, over its waiting call. No AI takes part, and no brake
   counts it. The machine checks the service and the account as for a new request, makes a new one-time key and writes a
   new delivery document. If it refuses, the owner sees why and the old value stays.
2. The page lists each machine, service and key on a line of its own, then what each machine found, what changed there
   since the last approval, and the SHA-256 of its document.
3. One step-up, `delivery.renew`, covers all that are ready, 64 at most. It signs the key's id and the sorted list of
   those hashes. Each helper builds the terms itself, and delivers only if its own document's hash is in the list and the
   key is the document's. It never takes this signature for an AI's own request.
4. The rest is as above. The new value takes the old one's place, and until it is written the old one stays. If the
   writing fails after it took that place, for example because systemd's drop-in can't be written, both are gone and the page
   says so.

Each document is good for 15 minutes, counted by the machine's own clock since its start, also while it sleeps. After
that, or after a restart, the helper has forgotten the one-time key, so an old signature is worth nothing. A machine that
is off for longer isn't asked any more, and the owner can ask it again from the page.

## Taking it back

On **Take back**, a removed rule, a paused or removed identity, "Shut it all down", or a removed machine, the helper
deletes the stored value and the drop-in, reloads systemd, and says that a running service still holds the value in
memory until it restarts. Ending what a service already knows is not possible, so the page says to rotate the key
when that matters.

Deliveries stand until they are taken back: a service needs its secret for as long as it runs. They don't end with
recording, because the AI gains nothing from a stored value it can't read. A read that recording would have seen is
the one thing missed meanwhile, so the page shows that recording was off. They also stand while Keyholder can't be reached or
the helper doesn't run, since the service may have to start again meanwhile.

Without Keyholder, `sudo kh-hostd delivery end <id>|all` at the machine removes them.

The helper also removes a value by itself when its file was moved, or when more users could read it than the rule says. While it
runs it holds on to the file, so it empties the value wherever it went. If the folder was moved while the helper didn't run, it
says that something is left, and names the folder's number in its journal. Once the owner has looked and removed the value,
`kh-hostd delivery end <id>` counts it as gone. A new delivery of that rule waits until then.

## Keyholder's side

| Thing | Names |
| --- | --- |
| Migrations | 0090-0099 |
| Ids | `d_` |
| Step-up | `delivery.approve`, and `delivery.renew` after the key changed. Taking back needs no passkey |
| Events | `delivery.requested`, `delivery.refused`, `delivery.approved`, `delivery.declined`, `delivery.fetched`, `delivery.written`, `delivery.read_by_other`, `delivery.removed`, `delivery.stuck`, `delivery.renew_asked` |
| Broker | `POST /deliveries/{id}`, machine token only, answers once |

No answer to an agent holds the value, its hash or its length. The no-leak suite gets a marker value delivered and
checks every answer, log and database row, the broker's log and the helper's files other than the target.

## What this doesn't stop

- **A service that does what the AI tells it to.** See warning 1. This is the main limit, and the card says it.
- **What the service does with the value**, such as sending it on, logging it, or keeping it in memory after Take back.
- **A hacked server or broker that sends a value of its own.** Anyone can seal to a public key, so the helper can't tell
  that value from the right one. The drop-in and the alerts still show what was delivered, for whom and when.
- **Root on the machine**, or an approved root command, which can read it.
- **Backups of the machine**, which hold the stored value. With `LoadCredentialEncrypted=` they hold only the
  encrypted form.

## Alternatives

| Alternative | Why not |
| --- | --- |
| An environment variable in the unit | other processes of the same user, crash reports and children see it; systemd advises against it |
| Keyholder's server sends the value | puts values in the one process that is meant never to hold them |
| The machine reads the vault itself | gives every machine a path to the vault and a vault token |
| The AI writes the file with a value it never sees, through a pipe | the AI can read any pipe it holds |
| Fetch the value every time the service starts | needs the vault up for every restart, and a token on the machine that can read again |

## Build order

1. Policy rules, the delivery document and its checks in `kh-core`.
2. Migration 0090, Keyholder's request flow and the broker's endpoint, with the sealing and the no-leak scenario.
3. `kh-hostd`: the checks on the unit, writing nothing.
4. `kh-hostd`: writing credentials and files, the audit rule, take back, and `kh deliver`.
5. The pages, delivering again after a rotation, and the guide, then a run on a real machine with systemd.
