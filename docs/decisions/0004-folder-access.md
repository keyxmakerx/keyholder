# 0004: Lending a folder to an AI

- Status: accepted (2026-12-22)
- Date: 2026-12-22
- Asked for by the owner, 2026-12-22: an AI sometimes needs a folder. It is in 0.2.0-beta.3, with the record of what
  the AI does (decision 0005).

## Context

An AI runs under a Linux account of its own (decision 0003), so it can't open the owner's files. Today the owner has to
change permissions by hand, and has to remember to take them back. This note lends a folder the way a key is lent: one
AI, one folder, for a set time, after a tap on a passkey.

## Decision in short

- The AI asks with `kh folder`. The owner sees the machine, the folder, read or read-write, and the time, and approves
  with a passkey. `kh-hostd` on that machine verifies the passkey itself. Keyholder alone can't lend a folder.
- Only folders that the owner listed for that AI in the machine's rules can be asked for. The list is accepted at the
  machine's console, like all rules that allow more.
- The helper gives the account access with **ACL entries for that one account**, and shows the folder at a place of its
  own with a bind mount.
- **Files that look like secrets are left out** unless the request names them.
- At the end the entries are removed, programs that could still get at the folder are ended, and what the AI made goes
  to the folder's owner.
- If the helper, the recording or Keyholder stops working, the folder closes.

## Asking

```sh
kh folder /home/sam/projects/site --write --for 2h --why "fix the menu on small screens"
kh folder list
kh folder done g_…
```

`kh folder` waits for the answer, then prints where the folder is, such as `/run/keyholder/agent/site`, and ends. The
loan goes on without it. The messages, exit codes and time limits while waiting are those of `kh sudo`.

The AI always asks. An owner who wants to lend a folder tells the AI to ask for it. Starting a loan from the web page
would let Keyholder make the helper look into folders, and can come later.

## Which folders may be asked for

The machine's section of the policy gets a list per account:

```json
"folders": { "/home/sam/projects": { "write": true, "max_minutes": 480 } }
```

A request must be for one of these folders or for one inside it, and one entry must allow all of it. An entry can't
narrow another, or else removing it would allow more. A new entry, `write`, or a longer time is widening, and
waits for `sudo kh-hostd policy accept`. So a hacked Keyholder that got a tap signed can't open a folder the owner never
listed. No loan is longer than 24 hours.

**The list means real folders, not names.** An entry must be a real path with no links in it. `policy accept` stores
the folder's file system and inode number with it. For each request the helper opens the listed folder from `/`,
following no link (`RESOLVE_NO_SYMLINKS`), and compares both numbers. (Some file systems get another number at each
start of the machine, so after one only the inode counts.) If they changed, it refuses until the owner accepts the list
again. From there it opens the requested folder with no links, no `..` and no other mounts
(`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_XDEV`). The step from `/` may cross a mount, because `/home` or
`/srv` is often a disk of its own. The two numbers still tie it to the accepted folder.

**Never, whatever the list says:**

- `/`, and anything in `/bin`, `/boot`, `/dev`, `/etc`, `/lib*`, `/proc`, `/root`, `/run`, `/sbin`, `/sys`, `/tmp`,
  `/usr` or `/var`. Only `/var/www` is allowed there;
- a person's home folder itself, or a folder that holds `.ssh`, `.gnupg`, `.bashrc`, `.profile`, `.config` or the like
  directly inside it. Whoever can write there can act as that person;
- the helper's own files, or a folder that holds one of the folders above;
- a folder that overlaps one already lent on this machine, to any AI;
- a folder with another file system mounted inside, or on a network or FUSE file system, or on one without ACLs;
- a folder holding a file that has another name outside it (a hard link), since access would reach there too;
- a folder with more than 200,000 entries;
- to an account that may use other uids or gids in containers (`/etc/subuid`, `/etc/subgid`, or a source in
  `/etc/nsswitch.conf` that the helper can't read). An entry that closes a file names one uid, so for those others the
  rights of "everyone" would count. `useradd` gives such a range to ordinary accounts on many systems. The owner has to
  remove it, and `kh-hostd doctor` says so. A loan ends if the account gets a range meanwhile.

**Never with write access:**

- if anything in it belongs to root, or is a setuid or setgid program, or has file capabilities. So what an AI writes
  never becomes root's file;
- if a named task, a systemd unit, a cron entry or a timer on the machine names a path inside it. The helper reads
  these files for paths. It can't find a path that is put together by a script, and the card says so.

A refusal names the first reason and the path, and says what the owner can do, for example
"`/srv/www` belongs to root: give it to another account first". It says this only for folders on the list. Anything else
gets one answer, "this folder isn't on the owner's list", so that an AI can't use the helper to find out what exists.

## What the owner sees and signs

The helper walks the folder, then writes a **folder document**, as it writes a run document for `kh sudo`: version, host
id, one-time number, account and uid, identity, policy serial, the folder's real path with its file system and inode
number, its owner, read or read-write, the minutes asked for, the number of files and their total size, the ten largest
files, the files that are left out, the secret-looking files that are included, and the warnings below.

The step-up is `grant.approve`. Its terms hold the action, the owner's person id, the folder document, and the minutes,
which the owner may shorten. The helper builds the terms itself and verifies the signature with the keys it stored.
Before it opens the folder it checks everything again: the account, the rules, the inode, and all refusals above.

The card warns when:

- the folder is a **Git repository** and write access is asked for. Git runs programs named in `.git/config` and
  `.git/hooks` as whoever uses Git there. An AI that can commit can change both. The safer way is a clone of its own;
- the folder holds other files that commonly start programs for its owner: `Makefile`, `package.json`, `.envrc`,
  `.vscode`, or a file with the execute bit;
- the account can already read or write some of it, because "everyone" can. The loan's end doesn't change that.

Names of files are shown with control and direction characters made visible, and labelled as the machine's text.

## Files that look like secrets

A lent folder can hold a password that Keyholder never knew about. By name, the helper leaves out `.env` and `.env.*`
(not `.env.example`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.kdbx`, `id_rsa`, `id_ed25519` and the like, `.netrc`,
`.npmrc`, `.pypirc`, `.pgpass`, `.git-credentials`, `*.tfstate`, `.htpasswd`, `.terraform`, `.aws`, `.kube`, `.docker`
and `.gnupg`, and also `credentials` and `secrets`, alone or with a data ending such as `.json` or `.yml`. Source code
such as `secrets.py` stays in. It also leaves out files of up to 64 KiB with a line that begins a private key.

The owner can add names in the machine's rules, in the same simple form: a whole name, or one with a `*` at its start or
end. Adding one takes effect at once, since it only takes access away. Removing one waits for `policy accept`. The
built-in names can't be removed.

Left out means an entry that gives the account nothing. The kernel uses it before the rights of "everyone", so the file
is closed to the AI even if it is readable by all. The request can name one with `--include <path>`; the card then shows
it in a list of its own. The list of names can't find every secret. The card says so, and next to it: "Count everything
the AI could read during the loan as seen."

With write access the AI can still delete or replace such a file, though not read it. A secret that the owner adds
during the loan isn't left out. The test is in `kh-core`, because recording uses it too: it keeps no copies of what
these files hold, included or not.

## Opening it

1. `ready(account)` must say that recording works, and `watch(…)` must return (decision 0005). If either fails,
   nothing is lent. On a large folder this can take minutes. `kh folder` says so, and the time hasn't started yet.
2. The helper writes the loan to a root-only file: what was signed, the end of the loan, and for each entry its path,
   inode and **the exact ACL and mode it had**. This is on disk before anything changes, so a crash can be undone.
3. It walks the folder again. Each entry is opened relative to the folder's handle with no links, no `..` and no other
   mounts (`openat2`), and without reading it (`O_PATH`), so that a pipe or device can't hold the helper up. It checks
   the type, owner and link count on that handle, and sets the ACL on the same handle. A name that is swapped meanwhile
   changes nothing. Links are left alone. Sockets and pipes are left out, since a program listens behind them.
4. It goes from the inside out, with the top folder last, so access starts all at once. It walks again until a walk
   finds nothing new, five times at most. If anything fails, it undoes everything.
5. It mounts the folder at `/run/keyholder/<account>/<name>`, with `nosuid` and `nodev`, and read-only unless write
   access was approved. Only root and that account can enter `/run/keyholder/<account>`.
6. It tells Keyholder, and the time starts. Keyholder was told once before, right before step 2, and nothing opens
   without its yes. So a loan that Keyholder doesn't know of can't exist.

**The entries.** For the account: `r-x` or `rwx` on folders, `r--` or `rw-` on files, plus `x` where the owner has it.

An ACL has a mask that limits everyone but the file's owner. Adding an entry can raise it, and that would give a group
back rights that the old mask held down. So the helper first lowers each other entry to what it could really do.

Each folder also gets default entries, which new files in it inherit. They name the account, the folder's owner, the
folder's group, and "everyone" without write. So the AI sees files that the owner adds, and with write access each can
edit what the other makes.

**Why a mount.** On current systems a home folder is closed to others (`0750`). For the AI to reach
`/home/sam/projects/site`, it would need to pass through `/home/sam`, and could then open every file there that is
readable by all and whose name it can guess. With the mount, nothing changes outside the lent folder. The mount has two
more effects: the kernel refuses a hard link or a rename from inside it to outside, and `nosuid` covers what the AI
makes. An AI that can already reach the real path can still use that one.

## While it is open

- A loan ends by `CLOCK_BOOTTIME`, which nobody can set and which counts while the machine sleeps.
- The helper asks Keyholder every few seconds, so "Take back" works soon. **After 5 minutes without an
  answer it closes the folder**, and opens it again when Keyholder is back, if time is left.
- The helper repeats its account checks every 30 seconds, as recording does. An account that got sudo loses the folder.
- `kh sudo` already refuses programs, files and folders that the AI can change, and it counts ACLs. So an open loan
  makes it stricter by itself.

## Taking it back

At the end of the time, on `kh folder done`, "Take back", a pause, "Shut it all down", a removed machine, or
`sudo kh-hostd folder end <loan>|all`:

1. Detach the mount. Nobody new can enter through it.
2. Restore the ACL and mode of every entry, except of what was left out: that stays closed until step 3 is done. If they
   are still what the helper set, the exact old ones come back. If someone changed them during the loan, or the entry is
   new, only the account's own entries are taken out. The mode is always written too: removing an ACL alone leaves the
   raised mask behind as the group's rights.
3. **End the programs that are still inside.** The ACL doesn't keep them out. An open file keeps working whatever its
   ACL says. And files are often readable by everyone and safe only because the home above them is closed, so whoever is
   already inside could go on reading, also what the owner adds later. The helper freezes the cgroups that the account's
   processes are in, looks at each process and each of its threads in `/proc`, ends those listed below, and lets the
   others go on. It repeats this until a round finds nothing. The first look comes before the entries are removed, for
   whoever stands in the folder, because the AI can fill a folder that it may write to and so make that step long. After
   the entries are gone it looks again for open files too, then lists the folder again, and looks once more if something
   in it is new. Only then does it restore what was left out. It freezes a cgroup only if the account is alone
   in it, or if it is a login session, where the owner's terminal then stands still for some milliseconds. It never
   freezes a service or its own cgroup. Nothing stays frozen for more than 2 seconds in one look: a thread of its own lets
   everything go on, also when the look hangs on a disk, and the helper then looks again without freezing. What is
   frozen is written to a file of root's first. If the helper dies, its next start and `kh-hostd folder close`, which
   systemd runs then, let everything on that list go on.

   The AI decides how many programs it has and what they hold, so the look has limits. A program that takes more than a
   second to look at, or that has a folder open more than 4,096 levels deep, counts as inside. If one look takes more
   than 5 seconds in all, or if it can't tell that every program of the account stood still for it, **every program of
   the account is ended**, wherever it is. That takes one call: a thread of the helper takes on the account's uid, and
   no other right, and sends the kill signal to everything that it may. Accounts are looked at side by side, so none
   waits for another.
4. Call `settle(loan)`, so that recording takes its last look while the files still show who made them.
5. **Hand over what the AI made**, after a loan with write access. Each new entry owned by the account goes to the owner
   and group of the lent folder. Then its ACL and mode are written anew: no entry for the account, no setuid or setgid
   on files, no write for "everyone". If a file has another name outside the folder, "everyone" gets nothing at all, and
   the helper's log names it. Keyholder gets the count.
6. Walk once more to check that no entry of the account is left. Call `unwatch(loan)`. Report the end and the counts to
   Keyholder.

**A process is inside** if any of these is true for one of its threads:

- it has a file or folder of the lent one open or mapped, or works in one, or has one as its root;
- it has a folder open, or works in one, that lies in the lent one or that no mount list shows. The lent folder's place
  is such a folder once it is detached, and so is a copy of that mount that was never put anywhere;
- its mount namespace has a mount of the lent folder, or of something in it;
- **its mount namespace is one that the account made itself**, as sandboxes such as `bwrap` do. Whoever is root in one
  can hide a mount from the list, or put another file system over the folder, so the list proves nothing. This also ends
  a sandbox that never used the folder;
- it holds a handle of such a namespace, or of a file system that is being mounted;
- it has a socket with a file handle in transit;
- it can't be looked at, or not in time.

A shell or an AI that only stands in the folder is ended too. The guide says how the AI avoids that: it works there in
programs that it starts, and doesn't stand there itself.

**No loan waits for another.** The AI decides how much there is to do in its folder, so one with two loans could
otherwise use the first to keep the second open past its time. One thread looks at all loans about once a second and
only decides. Each loan is then closed, ended or opened again on a thread of its own. After step 3 the AI has no access
any more, so for the AI the folder is given back then, and the reason is on the disk, for a helper that starts anew.

If a step fails, the helper goes on with the rest, tries again every minute, and `grant.stuck` alerts the owner. The
loan shows "not taken back yet" until the helper reports that it is. A machine that can't be reached shows the same.

**The end of a loan lists** what the AI changed among the files that can start programs, such as `.git/hooks`. Recording
has the details.

## Closing and opening again

"Closed" is steps 1 to 3 above, with the loan kept. Opening again is "Opening it" from step 1, with the same signature,
if time is left. Once `watch(…)` has returned, everything that could have ended or closed the loan meanwhile is looked at
again. A pause and "Shut it all down" end the loan instead. A folder is closed when:

- recording stops (`on_stop`), until `ready` says yes;
- Keyholder can't be reached for 5 minutes, or is halted because a log doesn't match;
- **the helper stops.** The service closes all folders when it ends, also after a crash, through a separate command in
  `ExecStopPost`, `kh-hostd folder close`. After a start it calls `watch` for each loan again and opens what still has
  time.

**A restart of the machine ends every loan.** The mounts are gone by then, but the entries are on disk, so the helper
takes them back first, before it connects to Keyholder.

## Parts

All of this is one module of the root process, `kh-hostd/src/folders/`. It needs no new crate and no unsafe code. The
network process gets six more fixed messages. ACLs are read and written in the kernel's own format, with a parser that
has size limits and a fuzz target. `fs.protected_hardlinks` must be 1, which is the default of the usual systems; else
an AI with write access could link a foreign file into the folder and have it opened by the next round. The helper
checks it before each loan, and so does `kh-hostd doctor`.

## Keyholder's side

| Thing | Names |
| --- | --- |
| Migrations | 0050 folder requests and loans |
| Ids | `g_` |
| Step-up | `grant.approve` |
| Events | `grant.requested`, `grant.refused`, `grant.approved`, `grant.declined`, `grant.cancelled`, `grant.expired`, `grant.opened`, `grant.closed`, `grant.reopened`, `grant.recalled` (someone wants it back), `grant.ended` (with the reason), `grant.stuck` |
| Host API | under `/api/v1/root/folders`, with the machine's `khh_` token. An agent's `kh_` token gets a 401 there |

- A request waits 15 minutes for an answer, and an AI may have three loans open per machine.
- Requests count towards the same flood and decline brakes as key requests and root requests.
- A pause, a canary and "Shut it all down" end the AI's waiting requests and its loans.
- The Now page lists open folders beside open key loans, each with "Take back". The AI's page and the machine's page
  list its loans.
- No answer to an agent holds file names or contents. The no-leak suite gets marker values in a file name, a file's
  contents and a left-out file.

## What this doesn't stop

- **Copies.** Everything the AI could read during a loan counts as seen, and it may have copied it. The end of a loan
  ends access, not knowledge. A password that was in the folder has to be changed. The threat model says the same. A
  file it moved out is gone from the folder, as if it had copied and deleted it. The record shows it.
- **Traps in a folder it could write to.** A changed script, Git hook, dependency or link can do harm when the owner,
  or a service, uses it later. The warnings and the list at the end help. A separate clone helps more.
- **Another account that works with the AI.** A file handle passed to a process of a third account survives.
- **A full disk.** The AI can fill the file system that the folder is on. The helper has no quota.
- **Programs that check modes.** During a loan a file shows its mask as the group's rights, so `0600` looks like
  `0660`. Some programs, such as `ssh`, then refuse the file. It is right again afterwards.
- **More programs ending than were in the folder.** Where the account's programs share a cgroup with others, such as
  under cron or without systemd, the helper can't hold them still, and ends all of the account's programs.
- **A file or folder that the owner moves out during a loan.** It keeps the entry for the account. The end of the loan
  says how many of the first files weren't found.
- **A container that the account started before its range was removed.** It runs under uids that no longer lead back to
  the account. The refusal says to stop them first.
- **What the AI may do anyway**, through groups or "everyone".
- **The AI in a container or mount namespace that started earlier** may not see the mount. It has to be started again.
- **The first seconds after a crash of the machine**, before the helper runs, in which entries from the last loan are
  still on disk.
- **A hacked Keyholder with a hijacked AI and one tap** can open any folder on that AI's list on that machine. That is
  what the list limits.

## Verified

Tested on 2026-12-22 on ext4 with Linux 6.18, with stand-in accounts and `fs.protected_hardlinks` at 1:

| Test | Result |
| --- | --- |
| Set an ACL on a file through `/proc/self/fd` of an `O_PATH` handle | works |
| The account opens a file with an entry for it, in a home folder with mode `0750` | refused at the real path, works through a bind mount |
| An entry that gives the account nothing, on a file that everyone can read | the account can't read it |
| The account makes a hard link, or renames a file, from inside the mount to its own home | refused (`EXDEV`), for its own file and the owner's |
| The account makes a file with umask `077` in a folder with default entries | the folder's owner can write to it |
| Stop the programs of a shell that was started with `sudo -u`, with `SIGSTOP` | **the shell or `sudo` takes it for Ctrl+Z and puts the program in the background** |
| Freeze the cgroup instead | nobody notices |
| Lend and take back a folder with 192,000 files | 5 seconds each |
| Remove the ACL of a file that had mode `0600` | the mode stays `0660`, so the mode has to be written too |
| Write through a file handle that was opened before the entries were removed | **still works** |
| Create a file through a folder handle that was opened before | refused |
| Read a file with mode `0644` from a shell that stands in the folder, or through a folder handle or a mount of the account's own, after the entries were removed | **still works** |
| An audit rule on the real folder, and reads, new files and renames through the mount | all recorded, under the mount's path (tested for decision 0005) |
| A file handle in transit in a socket | `/proc/<pid>/fdinfo` shows `scm_fds: 1` |

## Alternatives

| Alternative | Why not |
| --- | --- |
| Add the account to the folder's group | reaches everything else that group can, and the live processes of the account don't get it |
| ACLs without a mount | folders in a home are out of reach, or the whole home is opened a little |
| A mount that maps the owner's uid to the AI's (idmapped) | no ACLs to undo, but what the AI makes is really the owner's: a copy of a shell with the setuid bit, run at the real path, is the owner's account |
| A FUSE file system served by the helper | can end every open handle and sees every read, but puts a file server that parses the AI's requests in the root process, and is slower. Worth another look if handles turn out to be a problem |
| Give the AI a copy and merge its changes back | safest for the owner's files, but not what was asked, and merging needs a tool of its own. A Git clone does this today |
| End every process of the account at the end of a loan | simple and complete, but ends the AI in the middle of its work, also when it did nothing in the folder |
| Keep `.git/hooks` and `.git/config` read-only | whoever can write to `.git` can rename them. The sticky bit prevents that, but also breaks `git commit` |
| Let any folder be asked for, with only the tap | a hacked Keyholder can get a tap signed, see decision 0003 |

## Build order

Each step is its own pull request, with its part of the threat model. The recording of decision 0005 must be in main
before step 3 can lend anything.

1. The policy's folder list, the folder document and its checks in `kh-core`, the terms, migration 0050, the request
   flow and host API in the server.
2. `kh-hostd`: the walk, the refusals, ACLs, the undo file and the mount. Tests run as root on Ubuntu and Alpine and try
   each way out: swapped names, links in and out, moved folders, kept handles, a crash at each step.
3. The loan itself: `kh folder`, opening, closing, the poll, recording's calls, the service's stop command, `doctor`.
4. The screens: the folder list in the policy editor, the card with hostile file names, open folders on Now.
5. Documentation, and a run on a real machine together with recording.
