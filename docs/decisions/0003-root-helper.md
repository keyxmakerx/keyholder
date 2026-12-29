# 0003: Root through a helper that checks the passkey itself

- Status: accepted (2026-12-21)
- Date: 2026-12-21
- Decided by the owner, 2026-12-21: root is owner-defined named tasks. Anything else is refused, unless the owner
  allows that AI identity to ask for one-off exact commands. No timed root.

## Context

An agent sometimes needs root on a machine. Lending it a sudo password hands it the password. The first redesign
let an agent ask for any exact command, minus a list of banned ones. The second review showed ordinary commands,
such as `tar -xf site-assets.tar -C /`, that add a root user without matching any list. It also showed that a
helper which takes Keyholder's word for an approval makes a break-in at Keyholder root on every machine.

This note covers the design, with the findings of the security review of 2026-12-21 folded in. The threat
model changes in the pull requests that build each part.

## Decision in short

`kh-hostd` is a small root-owned service on each machine. `kh sudo` talks to it over a local socket. The helper runs
something as root only when all of these hold, and it checks each one itself:

1. The calling account was added at this machine's console, and has no other way to root that the helper can see.
2. A policy signed by the owner's passkey, and accepted at this machine's console, allows that identity this task or
   one-off commands.
3. The owner's passkey signed the exact run, which the helper wrote and which works once.
4. Keyholder has recorded that the run is starting.

If any check fails or can't be made, nothing runs.

## The agent needs its own account

This is a requirement, and the setup page shows it first. The agent runs under a separate account with no sudo and no
group that amounts to root. **An agent started from the owner's own login can't use `kh sudo`.** Such an agent could
plant a fake `sudo`, read the terminal, and collect the owner's password. For the same reason, the owner never types
their password in a session that the agent's account can reach.

## Who is trusted with what

| Part | Trusted to | Not trusted to |
| --- | --- | --- |
| Agent, `kh sudo` | ask | describe the command, name its own identity, or say what was approved |
| Keyholder | show the card, carry the signature, keep the record, refuse | add an account or a passkey, widen what a machine allows, or start a run |
| `kh-hostd` | state the facts, verify, run, report | choose what may run |
| Owner's passkey | sign one run, or one version of the policy | show that the owner saw the true terms |
| The machine's console | add accounts and passkeys, accept a wider policy | |

**A hacked Keyholder can get any tap signed.** It is the site the passkey belongs to, and a passkey prompt shows the
site's name, not the terms. It can turn the owner's next tap, even a login, into a signature over a new policy, a new
passkey or a waiting run. So a signature alone never widens what a machine allows. That also takes someone typing at
that machine as root.

What a hacked Keyholder can still do:

- alone: refuse, delay, or keep an old policy alive. It can't start a run, because only an account pinned at the
  machine can ask the helper for one;
- together with a hijacked agent: run any task already accepted on that machine, with any input that task allows. If
  one-off commands are accepted there, the two together are root on it.

## Enrolment

1. In the web app the owner names the machine and confirms with a passkey (`host.enrol`). Keyholder shows a one-time
   code that lasts 15 minutes.
2. On the machine the owner runs `sudo kh-hostd enrol https://keyholder.example` with their own sudo, and types the
   code at a prompt. It is never an argument, so it stays out of the process list and shell history.
3. The code holds 80 random bits and is never sent. Both sides use it as an HMAC key: the helper proves it knows the
   code, and Keyholder's answer (host id, origin, passkey domain and the owner's passkey **public** keys) carries an
   HMAC that the helper checks. The host token `khh_` is derived from the code and a random number from each side, so
   it isn't sent during enrolment either. Someone on the network can't swap the keys.
4. The helper pins the CA that issued Keyholder's certificate, or one given with `--ca`. The system's CA list alone is
   not enough afterwards. A change of CA is confirmed at the console with `kh-hostd trust ca`.
5. It prints fingerprints of the passkeys and the CA. The owner compares them with the web app, and with any machine
   enrolled before, then types `yes`.
6. The owner adds the agent's account with `sudo kh-hostd account add <name>`.

Everything is stored readable by root only. The root process hands the host token to the unprivileged network process
when it starts it, so no file that other accounts can open holds it (see "Two processes"). Keyholder keeps the code until it is used or expires, and then only a hash of the host token.

If Keyholder is already hacked during the first enrolment, the web app's fingerprint is no help. Comparing with an
earlier machine is.

**Accounts are pinned at the console.** A policy can narrow the list, never extend it.

**Passkeys added later** need both a signature by a key the helper already trusts (`host.trust`) and
`sudo kh-hostd trust accept` at the machine, which prints the new fingerprint. Removing a key needs neither, because
it only takes access away. After `reset-owner`, no old key remains, so each machine is enrolled again. Only owners'
keys are trusted, not approvers'.

**PIN or biometric.** The helper always requires user verification, even when `keyholder no-pin` is set.

**Account checks.** The helper refuses an account, when it is added and again before every run, if:

- it is uid 0;
- it, or the live calling process, is in `sudo`, `wheel`, `admin`, `root`, `docker`, `lxd`, `incus`, `incus-admin`,
  `libvirt`, `disk`, `shadow`, `kmem`, `staff`, `lxc`, `microk8s` or `snap_microk8s`. The owner can add groups to this list, not remove them;
- `sudo -l -U` says anything except that it may not run sudo, or `/etc/doas.conf` names it or its groups;
- any of these can't be determined.

`adm` and `systemd-journal` don't amount to root, but their members read the system journal. That is why no command
output may ever reach it (see "Running it").

It can't see every route to root, such as a polkit rule or a setuid program. The setup page says so, and
`kh-hostd doctor` lists them for the owner.

## The policy

One policy covers the whole install. For each machine it holds a **section**:

- which identity each pinned account belongs to;
- which tasks each identity may ask for, and whether it may ask for one-off commands (off by default);
- the task definitions, and additions to the alarm list.

Saving it takes one passkey tap (`root.policy`). The signed terms hold a serial number and the SHA-256 of every
machine's section. The helper gets that signed list and its own section only, so one machine doesn't learn about
the others. It reads the section only after the signature and hash check out, and refuses a serial lower than the
highest it has seen. Keyholder checks the same policy before a card exists. The helper checks it again.

**Widening waits for the console.** The helper compares a new section with the one in force. Removing a task, an
identity, an account or a permission, shortening a timeout and adding an alarm entry all take effect at once. Anything
else is widening, including any other change to a task. It waits until the owner runs `sudo kh-hostd policy accept` on
that machine, which prints the difference. The first policy waits too. The first version has no setting to turn this
off.

This replaces the separate `identity.root_ceiling` and `never_list.change` step-ups in the plan. One document gives
one diff to read and one thing for the helper to verify.

A hacked or unreachable Keyholder can withhold a removal. `sudo kh-hostd policy show` prints what is in force, and
`sudo kh-hostd policy drop` removes all of it without Keyholder. The machine page shows the serial each helper last
reported.

## Named tasks

```json
{
  "name": "restart-site",
  "title": "Restart a website",
  "program": "/usr/bin/systemctl",
  "args": ["restart", "{unit}"],
  "inputs": { "unit": { "type": "choice", "values": ["nginx.service", "site.service"] } },
  "timeout_secs": 60
}
```

The agent runs `kh sudo restart-site unit=nginx.service --why "…"`.

- The program is an absolute path. There is no shell, and no way to add arguments.
- An input fills a whole argument, or follows fixed text (`--unit={unit}`). It never splits into two.
- Input types:
  - `choice`, from a list;
  - `int`, with a range. When it fills a whole argument it can't be negative, since `-1` would be an option;
  - `name`: letters, digits, `.`, `_`, `@` and `-`, not starting with `-` or `.`, at most 64 characters;
  - `file`, described below.

  There are no custom patterns, because a loose pattern is an easy mistake to make.
- Environment variables and the working directory are fixed in the task. Variables that can load code or change how a
  program is read are refused, such as `LD_*`, `PYTHON*`, `NODE_OPTIONS`, `BASH_ENV`, `IFS`, `LESSOPEN`, `KUBECONFIG`
  and `AWS_*`. `env_allowed` in `kh-core` holds the whole list. The editor refuses them, and so does the helper.
- Shells and interpreters with inline code are refused, and the editor warns about programs that can start others.
- For each task the editor asks: "Does this run or install anything the AI can change?" See the limits below.

**Every run needs a tap**, for tasks too. A task makes the card short and safe to read; it doesn't remove the
person. Letting chosen tasks run without a tap would be a separate decision for the owner.

## One-off commands

Only for an identity whose signed policy allows them:

```sh
kh sudo --once --file conf=./app.conf --why "…" -- /usr/bin/install -m 644 {conf} /etc/app/app.conf
```

- `kh` reads the file with the agent's own permissions and sends the bytes. The helper never opens a path for the
  agent, so it can't be used to read files the agent can't.
- The helper writes the bytes to a root-only folder. The card shows the full contents, and the command uses that copy.
  Editing the original later changes nothing.
- Input files must be valid text, at most 64 KiB each and 128 KiB together. The same rule covers a task's `file` input.
- If any other argument contains a path that the calling account could change, or that lies in a folder it could
  change, the request is refused with a hint to use `--file`. The command runs in `/`, and relative paths are
  checked from there.
- Shells, and interpreters with inline code, are refused.
- The card warns when the program is known to start other programs or unpack files (`tar`, `find`, `env`, `apt`,
  `systemctl` and so on).

**What this doesn't catch:** a file named inside another file, such as a unit file that points into the agent's
folder. One-off commands rest on the person reading the card. That is why they are off by default.

## What can't be shown isn't accepted

This holds for tasks and one-off commands alike:

- Every argument, input, file name, environment value and file is refused if it holds a control, zero-width or
  text-direction character. Files may hold newlines and tabs.
- The card shows every argument whole, one per line, and nothing is shortened. All arguments together are at most
  4,000 characters. More is refused, not cut.
- The card is the most valuable page to attack, because it puts the agent's text beside the approve button. It
  carries no script beyond the passkey call, and gets its own tests with hostile input.

## Programs that aren't what they seem

- **Many tools in one file.** With busybox or a single-file coreutils, `install` and `sh` are the same file with the
  same hash. The helper sets `argv[0]` to the name that was asked for, the card shows that name and the real path, and
  the refusal of shells and interpreters looks at the name.
- **Links.** `editor` may be Vim, and `linux64` is `setarch`. So the refusals, the alarm list and the card's warnings
  apply to the name that was asked for and to the real file's name. Keyholder checks both, and so does the helper. The
  rules editor knows only the name, so a task whose program turns out to be a refused one fails when it is asked for.
- **Scripts.** A script's interpreter must pass the same ownership checks and is hashed too. `#!/usr/bin/env` is
  refused, and so is an interpreter line that holds inline code.

## The alarm list

The list covers creating or changing accounts, groups and passwords; sudoers and PAM; SSH access; and the helper's
own files. A match raises an alert, counts towards pausing the identity, and refuses the request without a card.

The list is not what makes this safe, and no other rule may rely on it. The allow-list does that. Refusing on a match
costs nothing: the owner can still run such a command with their own sudo. The owner can add entries. The built-in
ones can't be removed.

## What the owner signs

The helper, not Keyholder, writes a **run document**. It is JSON with a fixed field order and holds:

- version, host id, and a one-time number of 32 random bytes;
- account name and uid, identity id, and policy serial;
- task name, or `one-off`;
- the program's name as asked for, resolved path and SHA-256, and its interpreter's if it is a script;
- every argument, the working directory and the environment;
- the name, size and SHA-256 of every input file;
- the timeout.

Keyholder stores it unchanged and shows it on the card. The passkey signs `SHA-256(domain, terms hash, nonce)` as it
does today. The terms of `root.approve` hold the action, the owner's person id and the run document, and nothing the
helper doesn't already know.

The helper then checks, with the keys it stored:

1. it builds the expected terms itself, from its own run document, and derives the challenge from their hash. It never
   reads terms sent by Keyholder;
2. the signed challenge is that one, and the origin and passkey domain are the stored ones;
3. the signature is valid, by a trusted owner key, with user verification;
4. the run is still waiting, and is no more than 15 minutes old by `CLOCK_BOOTTIME`, which keeps counting while a
   laptop sleeps.

Waiting runs live only in the helper's memory. A restart forgets them, so an old approval can never be replayed.

The code that builds terms and verifies proofs moves from `kh-server` to a small crate, `kh-proof`, which both use.
Two copies could drift apart.

## Two processes

The network stays away from root. `kh-hostd` is two processes:

- **`kh-hostd-net`**, under its own unprivileged account, holds the host token and does all the TLS, HTTP and JSON
  work with Keyholder.
- **`kh-hostd`**, as root, has no network access. It owns the agent's socket, writes run documents, verifies
  signatures and runs programs. The two exchange small messages with fixed fields and a length limit on each.

A break-in at the network process gives what a hacked Keyholder has, on that one machine: it can lie about what was
recorded, but it can't start a run without the owner's signature.

The root process still reads two things that Keyholder can influence: the browser's signed client data, which is part
of every passkey signature, and a policy section, after its signature is checked. Both have size limits. Every parser
in the root process, and the agent's socket, gets a fuzz target.

## Running it

1. The helper asks Keyholder to record the start. Keyholder refuses if the identity is paused, everything is shut
   down, the vault's log shows a use that nobody approved, its event log doesn't match the copy outside, or the run
   isn't approved. No recorded start, no run.
2. It checks the account and the program again. The file, and every folder on its real path, must belong to root and be
   writable by nobody else, counting POSIX ACLs as well as mode bits. Programs on network or FUSE file systems, or on
   one the account can mount, are refused. The SHA-256 must match the run document.
3. It marks the run as spent, and writes the run document and the signed approval to a root-only, append-only log on the
   machine. If that fails, nothing runs. The result is added afterwards, so the machine holds its own evidence.
4. It starts the program from the file handle it hashed, not from the path, in a new cgroup of its own.
5. The environment holds only a fixed `PATH`, `HOME=/root`, `LANG` and the task's own variables. Standard input is
   empty, and there is no terminal.
6. When the program exits, or at the timeout (5 minutes by default, 1 hour at most), it ends everything left in that
   cgroup with `cgroup.kill`. This needs cgroup v2 and Linux 5.14; enrolment refuses a machine without them.
7. It reports the exit code, the duration, and the length and SHA-256 of the output. If the report can't be
   delivered, it is kept on disk and retried, and the helper starts nothing else until it gets through.

One root command runs at a time per machine.

**Output.** The agent gets the exit code only, for tasks and one-off commands alike. Harmless-looking commands such as
`systemctl show` can print other services' secrets, and no list of such commands can be complete. The first version
has no setting to return output. The full output, up to 10 MiB, goes to a file on the machine that only root can read,
kept for a limited time (see "Logs on the machine"). None of it goes to the helper's own standard output or the system
journal.

## When something can't be reached

`kh sudo` never hangs without a word. It prints a line at once, then one for each stage:

- **Can't reach the helper or Keyholder:** it ends at once.
- **Connected, but no answer:** it ends after 5 seconds.
- **"Waiting for approval":** shown only after Keyholder confirms that it holds the request.

It names which part failed, in fixed words, and exits with a code of its own (120 to 124). A command may use
the same numbers, so `--json` also says which it was. An agent can tell a failure from the command's exit code, a refusal
and a decline.

## Logs on the machine

The helper keeps two things, both readable by root only: the log of runs and approvals, and the output of each run.

- The log rotates by size. The newest files are kept, up to 64 MiB in all by default. The owner can change that at the
  console. Keyholder's own events remain the full record.
- Output is kept for 90 days, or until all output together passes 1 GiB by default. Then the oldest goes first.
- If the log can't be written, nothing runs, so a full disk stops root commands. The helper warns before that: when the
  file system has less than 5% or 512 MiB free, `kh-hostd doctor` says so, Keyholder gets a `host.low_disk` event, and
  the machine's page shows it.

## Commands for the owner

These run at the machine's console, as root:

| Command | Does |
| --- | --- |
| `kh-hostd enrol`, `account add`, `account remove` | set the machine up |
| `kh-hostd group add`, `group remove` | change the owner's additions to the groups that amount to root |
| `kh-hostd policy show`, `accept`, `drop` | see, widen or remove what is allowed. `accept` is one command that shows the difference and asks for `yes` |
| `kh-hostd trust accept` | accept a new passkey |
| `kh-hostd trust ca` | pin another CA, after Keyholder's certificate moved to one |
| `kh-hostd doctor` | repeat the account checks, list setuid programs and polkit rules for the owner to look at, and check free disk space |

A recovery page covers lost passkeys, a policy that Keyholder withholds, and a Keyholder that is gone.

## Keyholder's side

Root requests get their own tables, since `requests` and `loans` need a key.

| Thing | Names |
| --- | --- |
| Migrations | 0020 hosts and enrolment codes, 0021 policies and sections, 0022 root requests, input files and runs, 0023 drops an unused column, 0103 keeps enrolment codes sealed |
| Ids | `h_` host, `x_` root request |
| Step-ups | `host.enrol`, `host.trust`, `root.policy`, `root.approve` |
| Events | `host.added`, `host.enrolled`, `host.removed`, `host.trusted`, `host.low_disk`, `root.policy_set`, `root.requested`, `root.refused`, `root.alarm`, `root.approved`, `root.declined`, `root.cancelled`, `root.expired`, `root.started`, `root.ran` |
| Host API | under `/api/v1/root/`, with the host's `khh_` token. An agent's `kh_` token gets a 401 there |

- The helper only makes outgoing HTTPS calls, and waits on a long poll. No port is opened on the machine.
- Root requests count towards the same flood and decline brakes as key requests. Pausing an identity, a canary, and
  "Shut it all down" also end its waiting root requests.
- The owner can pause one AI identity on its page. For that identity it does what "Shut it all down" does: its key
  loans, lent folders and SSH visits are taken back, its delivered values are removed, its waiting requests end,
  its open tokens at the vault are revoked, and a root command that already runs goes on to its end. The vault stays
  unsealed and the other identities go on. Every new request is refused with `identity_paused` until an owner resumes
  the identity with a passkey; resuming gives nothing back. Pausing needs no passkey, because it only takes away. It is
  the event `identity.paused`, it alerts every channel, and it is stored with the identity, so it holds across restarts.
  `keyholder restored` pauses every identity, so a restored database can't let one go on either.
- Events hold hashes and names, not file contents. Contents stay with the request, and no agent route returns them.
- A run that started and never reported shows as "result unknown", with an alert.
- The no-leak suite drives `kh sudo` and the host API with marker values, including one in a root command's
  output, which must never come back.

## What this doesn't stop

- **An approved command that does harm.** Root is still root for that one command.
- **The owner approving without reading.** Tasks help. One-off commands don't.
- **A running command.** Pausing or shutting down stops the next run, not the current one, since killing a package
  upgrade halfway can break the machine. The timeout is the limit.
- **A hostile command that escapes its cgroup.** Root can move itself out. Ordinary leftovers are ended.
- **Content from elsewhere.** The path rule covers files the agent can change on the machine, not what it controls
  remotely: `git pull` from a repository it can push to, `apt install` from a source it can publish to, `curl -o`, or
  `docker run` of its image. This applies to named tasks too. "Deploy the site" is root for whoever can push to it.
- **A file named inside another file**, as described under one-off commands.
- **Slow leaks through exit codes.** A one-off `grep -q` answers one yes or no question. Each costs a tap.
- **Other holes on the machine**, such as a kernel bug or a setuid program.
- **A stolen `khh_` token.** It can file false requests and reports for that machine, but can't approve or run
  anything.

## Never beside Keyholder or its vault

`kh-hostd` must not run on the machine that Keyholder or its vault runs on, because root there can take every key. The
helper looks for them itself. This guards against a mistake in the setup. It is no wall against someone who hides them,
and not every setup can be seen from the machine, so the owner still has to choose another machine.

What it looks for:

- **Programs that run**, also in containers, by the name of their file: `keyholder`, `keyholder-broker` and
  `keyholder-watcher`, and `bao`, `openbao` or `vault` when started as a `server`. A port or a proxy makes no
  difference to this. The receiver of the event log's outside copy (`keyholder anchor-log`) doesn't count.
- **Containers of Docker and of root's Podman**, stopped ones too, by the same names.
- **Volumes and folders** with Keyholder's database: any Docker volume, any volume of root's Podman, and `/data`,
  `/var/lib/keyholder`, `/srv/keyholder` and `/opt/keyholder`. Also volumes with a vault's data.
- **Keyholder's address**, if it is one of the machine's own.

What it does:

| When | What is looked at | If something is found |
| --- | --- | --- |
| `kh-hostd enrol` | all | the machine isn't added |
| before each run, folder, visit and delivery | all | it doesn't start, and the refusal says what was found |
| every 30 seconds or so while the service runs, and at its start | the programs that run. All, at the start and for as long as something is found | nothing new starts, open folders close and visits end, and Keyholder alerts the owner |
| every minute | the address | the same |
| `kh-hostd doctor` | all | it says what was found and what to do |

A root command that is already running goes on to its end, and delivered values stay, because taking them away would
break the service. If something can't be read, that counts as found. What belongs to an AI's account is left out, so that
an AI can't turn the helper off with a program or a file named `keyholder`. That covers the uids its containers may
use, what runs under its login, and the usual folders when a folder or link on the way there is an AI's. Two things can't
be told from the owner's: a container that the owner lets an AI control and that runs as real root, and a file of root's
that an AI renames to Keyholder's database in one of the usual folders, where the owner lent it that folder with writing.

A vault may be another one than Keyholder's, and the helper can't tell. The owner can say so at the console, at `enrol`
or later with `kh-hostd trust other-vault`. From then on no vault is looked for there, and `doctor` says so each time.
There is no such way out for Keyholder itself.

What it can't see:

- Keyholder or the vault in a virtual machine on this machine, or on the machine that hosts this one.
- Anything outside, if the helper itself runs in a container.
- Programs under another name, or started by a program of another name that hides them.
- What is stopped and isn't in one of the places above: a vault or Keyholder installed without a container, a rootless
  container, another container system, a data folder elsewhere. It is seen once it runs.
- A vault that comes after the owner said that the one there is another one.
- Another way from root here to Keyholder: an SSH key for its machine, the hypervisor's login, a shared disk, or a
  backup of its data.

## Verified

Tested on Ubuntu 24.04 on 2026-12-21, with stand-in files:

| Test | Result |
| --- | --- |
| Open a program, replace the file at its path, then start it from the handle | the original ran |
| Start a `#!` script from a close-on-exec handle through `/proc/self/fd` | fails: the interpreter can't open it |
| The same through `/proc/<helper pid>/fd` | runs. `$0` is that path, so a script can't rely on its own name |
| A process whose live groups differ from its account's, over a Unix socket | `SO_PEERGROUPS` shows the live groups. The helper reads them from `/proc` instead, while it holds the process's handle, because that needs no unsafe code |
| `sudo -n -l -U <account>`, sudo 1.9.15 and sudo-rs 0.2.13 (Ubuntu 26.04's package) | both exit 0 whether or not the account has sudo, and both print `User <account> is not allowed to run sudo on <host>.` when it has none. With a broken sudoers file both still print that line, with an error on standard error. So only that exact line with no error counts as "no sudo"; anything else counts as "has sudo" |

sudo-rs before `-l` was added prints an error instead, which counts as "has sudo".

## Alternatives

| Alternative | Why not |
| --- | --- |
| Any exact command, minus a banned list | bypassed in the second review; the owner chose named tasks |
| `sudoers` rules for each task | no approval per run, no record outside the machine, and argument wildcards are easy to get wrong |
| A sudo plugin | sudo-rs, Ubuntu's default since 25.10, has no plugins |
| Timed root through PAM | for those minutes the agent can do anything, including turning off the helper |
| Keyholder tells the helper "approved" | a hacked Keyholder is then root on every machine |

## Build order

Each step is its own pull request, with its part of the threat model:

1. `kh-proof`: the existing terms and proof code, moved out of `kh-server` with no change in behaviour.
2. The policy and run document types with their checks, migrations, the root request flow and the host API in the server.
3. `kh-hostd`, its network half and `kh sudo`, with the fuzz targets and tests that try each bypass above. Program
   checks are tested on a current Ubuntu and on Alpine.
4. The screens: machines, policy editor, approval card with its hostile-input tests.
5. Packaging: static binaries, systemd units, install and recovery pages.

Nothing is usable before step 4, so no half-built version can grant root.

The web app doesn't know which CA issued its own certificate, because a proxy in front of it often holds that. So its
machines page shows the passkeys' fingerprints and not the CA's. The CA's is compared with an earlier machine or with
the proxy.
