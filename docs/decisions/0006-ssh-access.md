# 0006: Letting an AI into another machine over SSH

- Status: accepted (2026-12-25)
- Date: 2026-12-25
- Planned for 0.2.0-beta.4. It builds on the root helper (decision 0003), folder access (0004) and recording (0005).

## Context

An AI that works on one machine sometimes needs to look at, or work on, another. The usual way is an SSH key that lies
on the AI's machine and works forever. This note lets an AI in the way a folder is lent: one AI, one account on one
machine, for a set time, after a tap on a passkey.

## Decision in short

- The AI makes its own key pair. The private key never leaves its machine, and Keyholder only ever sees the public one.
- The AI asks with `kh ssh`. The owner sees the machine, the account and the minutes, and approves with a passkey.
- `kh-hostd` **on the target machine** verifies the passkey itself. Then it writes the AI's public key, with an end
  time, into a file that the SSH server reads for that account only.
- **The key is pinned in the machine's rules**, which the owner accepts at that machine's console. A hacked Keyholder
  that got a tap signed still can't let in a key of its own.
- At the end the key is taken out and **every process of the account is ended**. The SSH server doesn't do that itself.
- The account is only for visits. Outside a visit nothing may run under it. It follows the rules that accounts follow
  today: no sudo, no ranges of extra uids, recorded, and nothing starts unrecorded.
- There are no certificates and no signing key. "Alternatives" says why.

## The AI's key

`kh ssh key` makes an Ed25519 key pair on the AI's machine, readable by the AI's account only, sends the public key to
Keyholder, and prints its fingerprint. The key has no passphrase, since nobody is there to type one. By itself it opens
nothing.

The owner adds it to the target's section of the rules:

```json
"accounts": {
  "visitor": {
    "identity": "i_…",
    "ssh": { "key": "ssh-ed25519 AAAA…", "max_minutes": 120, "from": ["192.0.2.10"] }
  }
}
```

`from` is optional and names the addresses that the AI may connect from. A new `ssh` entry, another key, a longer
time, and a wider or missing `from` are widening, and wait for `sudo kh-hostd policy accept` on the target. That
command shows the fingerprint and asks the owner to compare it with what `kh ssh key` shows on the AI's machine. This
is the one moment in which a hacked Keyholder could slip in another key, so the comparison matters.

A new key pair has to be accepted again on every machine. No visit is longer than 24 hours, whatever the rules say, and
the helper checks that itself.

## Asking

```sh
kh ssh web --for 30m --why "find out why the site is slow" -- uptime
kh ssh web                      # a shell, in the visit that is open
kh ssh list
kh ssh done s_…
```

1. `kh` sends the request to Keyholder. Keyholder passes it to the helper on the target, which already asks for work
   every few seconds. No port is opened for this, and Keyholder never connects to the target.
2. The helper checks that the rules allow it, then writes a **visit document**: version, host id, one-time number,
   account and uid, identity, policy serial, the fingerprint of the pinned key, `from`, and the minutes asked for.
3. The owner sees it and approves. The step-up is `ssh.approve`. Its terms hold the action, the owner's person id, the
   visit document, and the minutes, which the owner may shorten.
4. The helper builds the terms itself, verifies the signature with the keys it stored, checks everything again, and
   opens.
5. The helper reports the public host keys of its SSH server. `kh` writes them to a file of its own and starts the
   system's `ssh` with that file, with strict checking, with only this key, and without the AI's other SSH settings. So
   the AI is never asked whether it trusts a machine. The same settings file serves `scp`, `rsync` and Git.

The AI connects to the target directly. Keyholder doesn't carry the connection and can't read it.

`kh` connects to the machine's name in Keyholder, or to the address given with `--at`, which it remembers. A wrong
address does no harm: whoever answers there needs the host key that the helper reported. `kh` takes the account, the port
and the host keys apart before it writes them, so a Keyholder that was broken into can't add a setting for `ssh` that
runs a program on the AI's machine. With `--json`, `kh` starts nothing and names the settings file.

Messages, exit codes and waiting are those of `kh folder`. A request waits 15 minutes. An account has one visit at a
time, so everything that runs under it belongs to that visit.

## An account only for visits

An account with an `ssh` entry is a **visiting account**. These have to hold at
`kh-hostd ssh setup`, before each visit, and every 30 seconds during one:

- everything decision 0003 asks of an AI's account: no sudo, no root-like groups, and so on;
- no range in `/etc/subuid` or `/etc/subgid`, as for folders;
- its password can't be used, and no second account has the same uid;
- it isn't allowed to linger (`loginctl enable-linger`), which would keep its programs running with nobody logged in;
- recording is ready for it.

**Outside a visit, nothing runs under it.** The helper looks every few seconds, ends what it finds, and tells the owner
(`ssh.stray`). This covers what the settings of the SSH server can't: a cron entry that the AI left behind, a login
that was just under way when the visit ended, or a second SSH server on the machine. The helper's own recording probe is
known by its cgroup and left alone.

So an account that an AI lives in can't be a visiting account. `kh-hostd ssh setup` refuses it if anything runs under
it, and names what does. Nothing is ended under an account that wasn't set up.

A visiting account may have tasks and folders in the rules as well. Using them from inside a visit needs a `kh_` token
on the target, as today. This note doesn't change that.

## The SSH server's settings

`sudo kh-hostd ssh setup`, at the console, writes one file, `/etc/ssh/sshd_config.d/00-keyholder.conf`. The helper's
service never writes there. For each visiting account the file has:

```text
Match User visitor
  AuthorizedKeysFile /run/kh-hostd/ssh/%u
  AuthorizedKeysCommand none
  TrustedUserCAKeys none
  AuthorizedPrincipalsFile /run/kh-hostd/ssh/no-certificates
  AuthenticationMethods publickey
  PubkeyAuthentication yes
  PasswordAuthentication no
  KbdInteractiveAuthentication no
  HostbasedAuthentication no
  GSSAPIAuthentication no
  PermitEmptyPasswords no
  DisableForwarding yes
  PermitTunnel no
  PermitUserRC no
```

So the account's own `~/.ssh/authorized_keys` counts for nothing. Without a visit the file in `/run` doesn't exist,
and nobody gets in. `no-certificates` never exists, which refuses every certificate. (`none` there means the opposite
of what it seems to, see "Verified".) The SSH server reads the key file with the account's rights, so the account can
read it, but only root can write it. It holds nothing secret.

### Keeping the owner's own access

The owner must never be locked out by this. So:

- **Only `Match User` blocks with the exact names of visiting accounts** are written. Nothing outside a block, and no
  other file is changed. If `sshd_config` doesn't include the folder, setup stops and prints the line to add.
- Before it writes, setup notes the effective settings (`sshd -T -C user=…`) of root and of every account that can log
  in. After writing it checks the whole configuration with `sshd -t` and compares. **If anything differs for anyone
  but the visiting accounts, it puts the old state back** and says what differed.
- Then it reloads the server. **It never restarts it**, so open sessions go on. A server that is started by a socket and
  isn't running needs no reload.
- Then it connects to the server and waits for its greeting. If none comes, it puts the old file back and reloads again,
  or starts the server if the reload ended it.
- Last, it tries the lock for real, with a key made for this: refused without a line, let in with one, refused again.
- **An account that the rules no longer name stays in the file, and so stays shut.** During a visit an AI can write to
  the account's own `authorized_keys`, which would count from then on. `kh-hostd ssh release <account>` shows the keys
  that would get in, asks, and takes the account out of the file, with the same checks. `kh-hostd ssh remove` does that
  for all accounts, one question each, and takes the file away once none is left. If an account isn't let go when the
  helper is removed from the machine, the file stays, and nobody gets in to that account.

### Before each visit

The helper asks for the effective settings of the account with `sshd -T -C user=<account>` and compares every line
above. The first value wins in these files, so another file can override ours. **If one line differs, nothing is
opened**, and the answer names the setting. `kh-hostd doctor` shows the same, and also:

- `AllowUsers`, `AllowGroups` and their opposites, if they keep the account out. The helper doesn't change them;
- another SSH server that it knows of, such as Dropbear or one built into a VPN, since the settings don't reach it;
- a server whose settings file is newer than its last reload.

**OpenSSH 9.1 or newer is needed.** The end time in a key line exists since 7.7, but only since 9.1 can it be given in
UTC. Before, it is in the machine's own time zone, and is an hour off or ambiguous when the clocks change. The helper
reads the version from the greeting of the running server, not from the installed file. An older one, or another SSH
server, is refused with a message that names the version it found and the one it needs. This leaves out Ubuntu 22.04,
which has 8.9, and RHEL, Rocky and Alma 9 before 9.8, which have 8.7.

## Opening

1. The account's checks must say yes. What runs under the account is ended, and then recording's `ready(account)` must
   say yes. That order, because recording starts a program under the account to see that it is recorded.
2. The helper writes the visit to a root-only file: what was signed, and the end.
3. It asks Keyholder once more. Nothing opens without its yes, so Keyholder knows of every visit.
4. It writes the key file under another name and renames it, so that it is never half there:

   ```text
   restrict,pty,from="192.0.2.10",expiry-time="20261225143000Z" ssh-ed25519 AAAA…
   ```

   The time is in UTC. `restrict` turns off everything that is or will be an extra, and `pty` gives back the terminal.
5. It tells Keyholder, and the time starts.

No forwarding of ports, agents, displays or tunnels is possible, by the key line and again by the settings. The first
version has no way to allow it. A visit that needs to reach a service behind the target can use the broker, or a program
on the target.

## Ending

A visit ends at the end of its time, on `kh ssh done`, "Take back", a pause, "Shut it all down", a removed machine, a
change of the rules that takes the entry away, a failed account check, or `sudo kh-hostd ssh end <visit>|all`. It also
ends, and isn't opened again, when recording stops or when Keyholder can't be reached for 5 minutes. A folder can be
closed and opened again, but a program that was ended can't.

1. **Remove the key file.** From here on nobody new gets in. This is all the revocation there is, and it works at once.
2. **End every process of the account**, with the same code that ends them for folders: all at one stroke, then look
   again, until nothing is left. This ends the SSH sessions too, since the server runs a process under the account for each. A login
   that had passed the key check just before step 1 shows up in one of the next looks.
3. Tell Keyholder, with the reason. If something can't be ended, such as a process stuck in the kernel, the visit
   stays on the owner's page as `ssh.stuck`, and the helper goes on trying.

The helper counts by `CLOCK_BOOTTIME`, which nobody can set. The SSH server goes by the wall clock. Whichever comes
first closes the door.

Every 3 seconds the helper also ends what runs under a visiting account that has no visit, and removes a key file that
belongs to no visit. It does this only for accounts that the rules name for SSH **and** that `kh-hostd ssh setup` has
set up, so programs of an account that is in use aren't ended before the owner has set it up. Keyholder hears of it as
`ssh.stray`, at most every 10 minutes for one account. The owner gets a message at most once an hour for a machine.

**If the helper stops or crashes,** `kh-hostd ssh close` in `ExecStopPost` does steps 1 and 2. If even that doesn't run,
the server refuses new logins from the end time on by itself, and the helper ends what is left when it starts again.
**After a restart of the machine** `/run` is empty and every visit is over.

## When the target is offline

- **When the AI asks:** a machine that Keyholder hasn't heard from for 5 minutes gets no requests. `kh ssh` says so at
  once, and the owner gets no card.
- **Between asking and approving:** the owner's tap is kept for what is left of the 15 minutes. The helper opens only if
  it fetches the tap in that time, and otherwise nothing happens. The page says "waiting for the machine", not "open".
- **While the tap waits,** a helper that starts again no longer knows the document it wrote, so the visit isn't opened
  and the AI has to ask again.
- **During a visit:** "Take back" can't reach it. The page says "not taken back yet", and until when at the latest. On
  its own the helper ends the visit after 5 minutes without Keyholder, or at the end time if that is sooner.

## Parts

One module of the root process, `kh-hostd/src/ssh/`, with no new crate and no unsafe code. The network process gets a
few more fixed messages. The helper doesn't speak SSH itself. It reads the output of `sshd -T`, one line of greeting,
and public keys, each with a size limit and a parser that accepts only what it knows. Public keys are taken apart and
written anew, so that no text of the AI reaches the key file.

## Keyholder's side

| Thing | Names |
| --- | --- |
| Migrations | 0080 public keys of the AIs, 0081 requests and visits. 0082 to 0089 are kept for this work |
| Ids | `s_` |
| Step-up | `ssh.approve` |
| Events | `ssh.key_set`, `ssh.requested`, `ssh.checked` (with the hash of the visit document), `ssh.refused`, `ssh.approved`, `ssh.declined`, `ssh.cancelled`, `ssh.expired`, `ssh.opened`, `ssh.recalled`, `ssh.ended` (with the reason), `ssh.stuck`, `ssh.stray` |
| Agent API | under `/api/v1/ssh`, with the AI's `kh_` token |
| Host API | under `/api/v1/root/ssh`, with the machine's `khh_` token. An agent's `kh_` token gets a 401 there |

- Requests count towards the same flood and decline brakes as the others.
- The Now page lists open visits beside open loans, each with "Take back". So do the AI's page and the machine's page.
- The AI's timeline shows what ran during a visit under that visit.
- The rules page fills in the key that the AI showed last. For each new key it shows the fingerprint and asks whether
  `kh ssh key` shows the same, before the passkey. The machine's console asks again.
- If the AI makes a new key, the machine's page says that it doesn't match the rules any more.
- Keyholder holds no private key for any of this, so nothing new goes into the vault, and its vault token gets no new
  right. Existing installs need no change there.
- All new routes for agents and machines go into the no-leak suite in the pull request that adds them.

## What this doesn't stop or show

- **What the account may do anyway.** It can read every file that "everyone" can read, and use the target's network. No
  forwarding stops the easy ways to hop on from there, not a program that the AI brings along.
- **What was seen counts as seen.** The end of a visit ends access, not knowledge.
- **A stolen private key** works for whoever has it, while a visit is open. `from` narrows that to the AI's address.
- **Files copied with `scp` or `sftp` aren't listed**, and neither is what a shell does by itself, such as `echo` into a
  file. Decision 0005 records the programs that are started. Files are recorded only in lent folders.
- **What the AI leaves behind** in its home and in `/tmp` stays for the next visit.
- **Work handed to a service** that acts for the account goes on after the visit.
- **A hacked Keyholder** can point `kh` to another machine, with that machine's host keys. The AI would then type into
  the wrong machine. It can't get into the right one that way, since a login is signed for one connection only. With
  a tap it can open a visit too, but only for the pinned key.
- **Root on the target** can change all of it, as everywhere.
- **The first seconds** of a stray process, before the next look.

## Verified

Tested with OpenSSH 9.6p1 on Ubuntu 24.04 on 2026-12-25, with stand-in accounts:

| Test | Result |
| --- | --- |
| A `Match User` block in an included file, and the effective settings of another account | unchanged, and that account could log in before and after each reload |
| The same setting in a file that is read earlier | **overrides ours**, so the effective settings have to be checked |
| Log in with a key from the account's own `~/.ssh/authorized_keys` | refused |
| Log in with the key in the file under `/run`, and with another key | let in, and refused |
| Forward a port, in both directions | refused |
| Log in after `expiry-time` | refused |
| A session that is open when the key line goes | **goes on** |
| A program put in the background with `setsid nohup` | outlives the session, with the same login uid and audit session |
| End all processes by uid | the session ends too, and nothing is left |
| Reload the server | open sessions go on |
| Start the server with a relative path to its settings, then reload | it ends. So setup looks whether the server still answers |
| A certificate for the account, with `AuthorizedPrincipalsFile none` in the block | **let in**. With a path that doesn't exist: refused |
| A certificate from the same signing key for a different key pair | **let in** |
| A session that is open when its certificate ends | **goes on** |
| Ask for the key and a certificate of the same key, as two proofs | the server refuses the second use of the key |

The block above was tested as it stands. With it, a certificate was refused even though the server's own settings
trusted its signing key, and a key line with another address in `from` was refused too. `PermitUserEnvironment` can't be
set in a `Match` block, so it stays as the owner has it. If it is on, the account can change the environment of its own
sessions only.

## What others do

- **Teleport**, in its mode for plain OpenSSH servers, gives users short certificates and has the server trust its
  signing key. Recording then happens in its proxy, which takes the connection apart. Here the target records, so
  nothing in the middle can read along.
- **Smallstep** gives certificates that last hours and relies mostly on their end for revocation. That fits many people
  and many machines. Here a visit must also end early, and end what runs.
- **Trust in certificates has been a place for mistakes.** Teleport had a bypass through certificates nested in each
  other ([CVE-2025-49825](https://github.com/gravitational/teleport/security/advisories/GHSA-8cqv-pj7f-pwpc)).
  OpenSSH had one in how it compares names in certificates
  ([CVE-2026-35414](https://www.openwall.com/lists/oss-security/2026/04/02/3)).

We take from them the end time inside what the server checks, and host keys that the client gets beforehand. The code is
our own.

## Alternatives

| Alternative | Why not |
| --- | --- |
| A certificate for each visit, signed by the vault's SSH engine | It was the first plan. Any key that the vault signs for a visit gets in, so a hacked Keyholder could sign one of its own while a visit is open. To prevent that, the server would have to start a program of ours at each login. Sessions outlive certificates, so the helper has to end them either way. It also needs a wider vault token, and a new setup step with an admin token on every install. What it adds, that a locked vault stops new visits, is so already: without Keyholder nothing opens |
| Keyholder makes the key pair for each visit | Then Keyholder has a private key and hands it to an AI |
| A proxy that all SSH goes through | It could record more, but it could also read everything, and it would hold keys to every machine |
| `AuthorizedKeysCommand`, which asks the helper at each login | More code between the network and a login, for what a file does |
| A new account for each visit | Accounts, homes and uids would pile up, and the rules name accounts |
| Close the sessions but leave other programs | An AI could keep a program running after its time |
| Allow forwarding for some machines | Can come later. It would be widening, and show on the card |

## Build order

Each step is its own pull request, with its part of the threat model and the documentation:

1. The rules: the `ssh` entry, what counts as widening, the visit document and its terms, `kh ssh key`, and the public
   keys in Keyholder.
2. `kh-hostd ssh setup`, `remove`, and `doctor`'s part. **The test keeps a session of the owner open and logs in as the
   owner again and again, through setup, reloads, broken files, a visit, its end and removal. One refused login fails
   the test.** A server that reads its settings again closes its port for some milliseconds, as after every reload, and
   only that may make the owner try twice.
3. Opening and ending in the helper, the look for stray processes, and what happens after a crash or a restart. Tested
   as root with a real SSH server.
4. The server's flow, `kh ssh`, and the no-leak suite.
5. The pages: the card, the Now page, the timeline, and fields for the `ssh` entry on the rules page.
6. A run from end to end on two machines, with a real vault and real recording, and with the target offline.
