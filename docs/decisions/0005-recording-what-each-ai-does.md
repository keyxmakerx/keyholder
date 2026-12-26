# 0005: A record of what each AI does on a machine

- Status: accepted (2026-12-22)
- Date: 2026-12-22
- Asked for by the owner, 2026-12-22: Keyholder must record what an AI did, and this is in 0.2.0-beta.3.

## Context

Keyholder records what goes through it: key requests, brokered requests and root runs. It doesn't see what an AI does
under its own account on a machine, such as the commands it runs and the files it changes in a folder it was lent
(decision 0004). This note adds that record, and one page per AI that shows all of it.

## Decision in short

- `kh-hostd` records, for every account added to it, **each program the account starts, with its arguments**, and in a
  lent folder **each file it reads, creates, changes, renames or deletes**. There is no setting that turns this off.
- The facts come from the Linux kernel's audit system. The helper adds the rules, and reads the records itself.
- For text files in a lent folder it also keeps the contents before and after, so that the owner can see what changed.
- The full record stays on the machine, for root only. Keyholder gets a summary with likely secrets removed.
- **If recording stops, nothing new starts:** no root run and no folder access, and folders already lent are closed
  until it works again. The helper tests this by itself, by looking for a program it started on purpose.

## Where the facts come from

An audit daemon (`auditd`) must be installed and running. The helper doesn't replace it:

- it puts its rules in the kernel over the audit socket, first in the list, and checks every 30 seconds that they are
  still there. Restarting `auditd` removes them, so this happens on ordinary updates;
- it reads the kernel's records from the read-only multicast group, which only root can join. `auditd` keeps its own
  copy in `/var/log/audit`, by its own settings. That is a second record that the helper doesn't control;
- without a daemon the kernel writes the same records to the system log, which more accounts can read. So a missing
  daemon counts as "recording stopped".

| Rule | Catches |
| --- | --- |
| `execve` and `execveat` that succeed, 64-bit and 32-bit, by the account's **uid** | everything started as the account, also from cron, a service or a user namespace |
| the same by its **login uid** | what a login of the account starts after it became another user |
| the same by the account's ranges in `/etc/subuid` | containers without root, which run under other uids |
| any access under a lent folder that succeeds, by the same three | reads, writes, renames, deletes, changes of mode |
| tries to open a file that the kernel refused (`EACCES` or `EROFS`), by the same three, while a folder is lent to the account | see "Tries that were refused" |
| file calls made through `io_uring`, by uid | a second layer only. `io_uring` has to be off for the account; see "When recording stops" |

**Root runs too.** The helper sets the login uid of a run it starts to the account that asked. The programs that an
approved command starts are then recorded under that AI. The kernel keeps a login uid across `setuid`. One side
effect: `logname` and `getlogin()` in an approved command name the AI's account.

**Whose it is.** The uid says who did something, if it is an added account's or in its ranges. A process whose login was
never set can choose one freely, so the login uid only counts for other uids, such as root in an approved run. If the
login names another added account than the uid does, the summary and the page say so.

## Files in a lent folder

The audit records say who opened a file and with which program. They don't say what was written, and a write through a
memory map leaves no record of its own. So the helper also looks at the folder itself:

1. Before the folder is lent, it walks it without following links and notes each file's size, times and inode. It
   hashes files up to 64 MiB, and keeps a copy of text files up to 256 KiB.
2. After a record of a write, it looks at that file again once it has been quiet for two seconds. A file that stays
   busy is looked at every minute.
3. Every 5 minutes, and once more when the loan ends, it walks the whole folder and compares. This finds what the
   records missed. The change time (`ctime`) can't be set by the account. Where there is no hash, a file whose `ctime`
   moved while its size and time stayed the same is listed too if a record names it. Without a record it isn't, since
   lending and taking back move the `ctime` of every file.
4. A change that no record of the AI explains is listed as "changed by someone else, or not known". It is never
   silently put down to the AI, or left out.

It tells which file a record is about by the file system and inode number, not by the name in it. A name can be
relative to a folder that the record doesn't show, and a lent folder is seen through a mount at another place
(decision 0004).

Files that look like secrets, by the test in decision 0004, are hashed but never copied.

It opens files relative to the folder's handle, with no links and no other file systems (`openat2`), and never waits
on a pipe or device.

Copies are kept once per content, so before and after are two hashes. What changed is worked out only when the owner
asks. A folder with more than 50,000 files, or more than 4 GiB to read at the first look, can still be lent. Changes in
it are then found by name, size and time only, with no hashes and no copies. One loan keeps at most 1 GiB of copies, and
loans that are over keep 2 GiB together, the newest first.

Before it judges a difference, the helper starts its test program and waits for the record of it. Records come in order,
so by then it has read all that explain the difference.

A program can write to a file long after it opened it, and only the opening leaves a record. If the file was looked at
in between, such a change shows as "not known by whom". At the end of the loan, every file that the AI opened for
writing is read again, since a memory map can change a file without moving its times.

If the owner moves a lent folder and the kernel loses the rule for it, the rule can't be made again. Then recording
stops, as below, until that loan is over.

**The looks have limits,** since the account decides how much there is to look at, and nothing should wait long for it:

- A look during the loan reads for 5 seconds at most, and what is left waits for the next one. The last look has 45
  seconds, and reads for 30 of them and at most 8 GiB. After that, files are compared by size and time. If not
  everything was looked at as it should be, the record says so, and the loan still ends.
- A file that can't be looked at is listed as not looked at, at most 100 for each loan, and doesn't stop the look at the
  others.
- If more than 5,000 renames wait, or following them takes more than 5 seconds, they are dropped, and the next walk
  finds what is where. Then a renamed file can show as one gone and one new.
- The list of files is written anew once 16 MiB were added to it. The list of changes ends at 64 MiB. After that,
  changes are only in the machine's main record.
- If a folder itself can't be looked at, or what was found can't be written, recording stops.

## Tries that were refused

An AI that tries to open a file that the loan left out is worth knowing about. So a refused try to open a file in a lent
folder is recorded like a use of it, with `refused` saying which it was: `left_out` for a file or folder that the loan
leaves out, or for anything in one, and `no_access` for every other. The timeline shows both. For `left_out` Keyholder
also writes `activity.left_out_tried`, at most once an hour for each loan, and alerts the owner, **at most once an hour for
each AI**, since a search through the whole folder with `grep -r` does the same without meaning anything. The event and
the alert don't name the file. The alert is the one of a finding (decision 0008).

A rule limited to the folder isn't enough. If a closed folder lies on the way, the kernel stops there, and no such rule
matches. So these rules name no folder: they catch every refused open of the account, anywhere, and the helper keeps
only what was in a folder that is lent to it. The rest is dropped at once and written down nowhere by the helper.

- **The kernel got as far as the file:** its inode number says which one it is.
- **It stopped at a folder on the way:** the record has only the name that the program gave. The helper works out the
  whole path from the working folder, or from the handle that the name begins at, and lists it only if a left-out folder
  is on that path. A handle can only be looked up while the program still has it. If it is gone, the try isn't listed.
- **The file would have been new:** the record names only the folder, and so does the timeline.

The numbers of what is left out come from the code that lends, before and after it opens the folder. A program can make
thousands of other lines, so in each batch and in Keyholder's daily room, some room is kept for tries of left-out files
and for whatever else a rule of the watcher matches (decision 0008).

**A flood of them** can't make the helper lose records, but it can fill `auditd`'s own log, which usually holds 40 MB and
drops the oldest. About 45,000 refused opens are enough for that, and a program can make 24,000 a second. So an AI could
push out what the log says about others. The helper counts every refused open of an account that has a lent folder, forgets
1,000 of them a minute, and speaks of a flood once 10,000 are left. A search through a whole system makes a few thousand
at once, which is below that. Keyholder then writes `activity.flooded`, shows it on the timeline and alerts the owner, at
most once an hour for each loan. This tells the owner; it doesn't keep the older entries. For that, the owner gives
`auditd` more room or sends its log elsewhere (`docs/root-helper.md`).

## What is kept where

| | On the machine, root only | In Keyholder |
| --- | --- | --- |
| Commands | time, account, program, every argument, folder, process numbers | time, program and arguments, **with likely secrets removed**, at most 1,000 characters |
| Files | time, path, action, program, size, SHA-256 | time, path, action, program, size |
| Contents before and after | yes, for text up to 256 KiB | never stored |
| Kept for | 90 days or 2 GiB, oldest first | 90 days; the events below stay |

- **Arguments can hold passwords**, as in `mysql -phunter2`. The helper removes the known shapes before anything
  leaves the machine: secret-looking flags and the value after them, `name=value` pairs, JSON fields, passwords in
  URLs, authorization headers and long random strings. It also knows where `redis-cli`, `smbclient`, `htpasswd` and the
  `ldap` tools take a password, passwords in SQL (`ALTER USER ... PASSWORD`), and what a shell's line hands to `sudo -S`,
  `chpasswd` and the like, as in `echo x | sudo -S ls`. It can't recognise every secret. The page says so. What
  `/bin/echo` and `printf` write is left out whenever they start as programs of their own, since nothing in that record
  says where their text goes.
- **Keyholder gets no hash of a single file**, since the hash of a short secret can be guessed.
- **The same again.** A file that the same program uses in the same way again within a batch is written down once, in
  both records. Otherwise reading one file over and over could push everything else out of the 2 GiB. The batch says how
  often. Looking into a folder, or at a file's size and attributes, isn't recorded at all.
- **Batches.** The helper sends a numbered batch at most once a minute, with up to 500 commands and 500 file actions, of
  which at most 250 are reads. Repeats are counted, not listed. What doesn't fit is given as a number, and is on the
  machine. A mark in the machine's record says where each batch ends, so after a restart nothing is missing and no
  number is used twice.
- **Room in Keyholder.** In 24 hours it keeps at most 10,000 lines of commands for each account, 10,000 lines of files
  for each loan, half of them for reading, and 100,000 lines for a machine. Lines that one of the watcher's rules matches
  get 1,000 more for each account and loan, and 10,000 more for a machine. The rest is only counted, and is on the
  machine. So one AI can neither fill Keyholder's disk nor use up the room of another.
- **The event log** gets one `activity.recorded` event per batch, with the counts, the SHA-256 of what Keyholder
  stored and the SHA-256 of the machine's full record for that batch, which starts with a random number. Neither copy
  can be changed later without it showing. The rows themselves are in tables that can be emptied after 90 days.
- **Keyholder unreachable:** batches wait on disk. After an hour with one undelivered, recording counts as stopped.
  Once 500 wait, no new one is closed: the last one goes on, and counts what it can't list.
- Nothing here is ever returned to an agent. The no-leak suite gets a marker value in an argument and in a file's
  contents.

## When recording stops

Recording works for an account only when **all** of these hold. The helper checks every 30 seconds, when the kernel
reports a change of rules, and right before each root run and each folder loan:

- auditing is on, a daemon is connected, and the helper's rules are in the kernel;
- no rule before them turns recording off. Fedora's default, `-a never,task`, does, and the owner has to remove it.
  `kh-hostd doctor` says how;
- **the probe came through:** the helper starts a harmless program under the account, with a random number as its
  argument, and sees the record of it within 5 seconds. This tests the whole path, whatever turned it off. The account
  may send signals to that program, so the 5 seconds cover everything from its start, and it runs in a cgroup of its own
  that is ended afterwards;
- **a check has come to an end in the last 90 seconds.** A check that hangs doesn't leave the last good answer standing;
- nothing was lost: neither the kernel's own count of lost records nor the helper's socket reports a loss;
- the records can be written, and none has waited for Keyholder for more than an hour;
- **`io_uring` is off for the account**, because it reaches files by a route that the ordinary rules don't see. Either
  `kernel.io_uring_disabled` is 2, or it is 1 and the account, its processes and its `/etc/subgid` ranges are outside
  `kernel.io_uring_group`. `kh-hostd doctor` prints the file to put in `/etc/sysctl.d`. A kernel without this setting,
  which came with Linux 6.6, counts as "not off", and `doctor` says so;
- **the kernel doesn't run x32 programs.** x32 is a second set of 64-bit system calls on Intel and AMD, with numbers
  that audit rules can't name. Distributions leave it out, or keep it off as Debian does. The helper tries, by starting
  a tiny x32 program that only exits, as `nobody`. It counts as off only if the kernel doesn't know such programs, or
  answers that it doesn't know the call. Anything unexpected counts as on;
- the account has no process from before auditing was first turned on, or from before `io_uring` was turned off. The
  kernel never records what the first kind does itself, and the second may still hold a ring that works. The owner
  ends them or restarts the machine. The kernel doesn't say since when it records everything. The helper takes the
  start of the audit daemon if it first looks within two minutes of it, as at boot, and otherwise the time of its own
  first good look.

If one fails, the helper at once:

1. starts no root run, and applies no folder access. `kh sudo` ends with "recording has stopped on this machine";
2. closes the folders that are lent on this machine (see the next section);
3. tells Keyholder, which writes `activity.stopped`, alerts the owner, and refuses starts for that machine as a second
   lock. A run that goes on is not ended, for the reason in decision 0003.

**Silence counts too.** The helper reports at least every minute, at each change, and right before each run. If
Keyholder hasn't heard for 5 minutes that recording works on a machine, or never has, it shows recording there as
unknown and refuses starts and folder loans for it. That sends no alert, since a machine may just be turned off.

**Starting again.** If no record was lost, the helper goes on by itself once every check passes, and the timeline
shows the gap. **If records were lost, it waits for the owner's passkey** (`activity.gap_seen`), which the helper
verifies itself. `sudo kh-hostd recording resume` at the console does the same. An AI can cause a loss on purpose by
flooding the kernel, and must gain nothing by it.

If the kernel's audit settings are locked (`auditctl -e 2`), the helper can't add rules, and the machine can't be used
for root runs or folders. The first version doesn't support this.

## Working with folder access

Both are in `kh-hostd`, in modules of their own. Recording offers this, and nothing else uses its insides:

| Call | When | Promise |
| --- | --- | --- |
| `ready(account)` | right before a root run or applying a folder | probes now, and says yes or why not |
| `watch(loan, account, folder handle, path, mode)` | **before** the ACLs are set | the first walk is done and the rules are in the kernel when it returns. If it fails, the folder isn't lent |
| `settle(loan)` | **after** the ACLs are gone, **before** files change owner | the last walk and batch are done |
| `unwatch(loan)` | after that | the rules are gone, and copies that no change refers to are deleted |
| `on_stop` | recording stopped | folder access closes every lent folder on the machine. It opens them again only after `ready` says yes |

How a folder is closed and opened again is decision 0004's part. An open file or a working directory inside it
survives an ACL change, so closing has to reach the entries inside the folder too, not only its top.

After a restart, folder access calls `watch` again for each loan still running, before anything else. The helper
compares with what it noted before the restart, so changes made meanwhile are found.

A folder with another file system mounted inside can't be watched as one, so it can't be lent.

## The owner looks at a change

The contents of a file stay on the machine until the owner asks:

- at the console: `sudo kh-hostd activity show <loan>`;
- on the web: "Show what changed" on a folder loan asks for a passkey (`activity.show`). The terms name the machine,
  the loan and the time. **The helper verifies the signature itself**, and takes it once and within 10 minutes. It writes down which ones it took, in a file for root only,
  so that a restart doesn't make one good again. So a
  hacked Keyholder can't collect the contents of lent folders on its own. The helper sends the lines that differ, at
  most 1 MiB. Keyholder keeps them in memory for 10 minutes, for the owner who signed, never on disk, and writes
  `activity.shown`.

The helper asks Keyholder for such signatures with a call that waits. The signature after lost records takes the same
way. Its terms name the machine and the time of the loss, so that it is good for no later one.

## The AI's timeline

`/identities/{id}/timeline` puts together, newest first: key requests and loans, brokered requests, root requests and
runs, folder loans, commands, file actions, and gaps in the recording. It can be narrowed by kind, machine and day.

- Commands and file names are the AI's text. They are shown as text, with control and direction characters made
  visible, and labelled as removed or cut where that happened. The page has no script.
- A brokered request that had a query says so: "GET /search, with a query that isn't kept". A query can hold secrets,
  so Keyholder never stores one.
- Each machine says "recording", "stopped since" or "not heard from since". No entries never looks the same as no
  recording.
- Commands of one minute are folded into one line that opens.

## Keyholder's side

| Thing | Names |
| --- | --- |
| Migrations | 0060 recording state of a machine, 0061 batches and their commands, 0062 file actions, 0064 another account's login, 0065 the owner's signatures for a machine, 0066 refused tries |
| Events | `activity.recorded`, `activity.refused`, `activity.stopped`, `activity.resumed`, `activity.gap_seen`, `activity.shown`, `activity.left_out_tried`, `activity.flooded` |
| Step-ups | `activity.gap_seen`, `activity.show` |
| Host API | `recording` in `POST /api/v1/root/report` (state), `POST /api/v1/root/activity` (one batch), `GET /api/v1/root/activity/orders` and `POST /api/v1/root/activity/orders/{id}` (what the owner signed, and the answer). All only with the machine's `khh_` token |

Batches are numbered without gaps per machine. The same number twice with the same contents is accepted once, and
anything else is refused and alerted. The machine names the account; Keyholder finds the identity from the policy.

If one side was restored from a backup, the numbers no longer fit and recording stops within about an hour. The way on
is to add the machine again, which starts a new count. A machine that is added to another Keyholder sends it nothing
from before.

## In the root process

The helper's root process parses text that an AI wrote, in a new place. The parser takes the kernel's `key=value`
form, has a limit on each record and event, and gets a fuzz target. It uses no unsafe code. A process of its own would
still need to read every file in lent folders, so it would add a boundary with little behind it.

## What this doesn't stop or show

- **It records, it doesn't prevent.** What the account may do by itself, it still may.
- **What happens inside a program.** `python3 x.py` is one line. What the script did shows only as the programs it
  starts and the files it touches in a lent folder. Files elsewhere, and network traffic, aren't recorded.
- **Some refused tries.** Only refused tries to open a file are listed. To enter a folder, look at a file's size, rename,
  delete or run something without the right to is not. A link that leads into a left-out folder shows only as the
  command.
- **Work handed to another account or machine**, over SSH or through a service that acts for the AI.
- **Between two looks.** A file that is changed twice within two seconds shows as one change. A stop is noticed within
  30 seconds at most, and what was done in a lent folder in that time shows in the next walk, but reads may not.
- **Secrets of an unknown shape in arguments** reach Keyholder's database and its backups. One example is a
  password file that a shell writes with a here-document (`cat > f <<EOF`) and another command then reads.
- **`auditd`'s own copy.** `/var/log/audit` holds every argument with nothing removed, and its permissions are the
  owner's. It must stay readable by root only. `kh-hostd doctor` warns if the account can read it. An AI can push older
  entries out of it by doing very much, and slowly enough that no alert says so.
- **Root on the machine** can change or stop all of it. So can an approved root command. What was already sent to
  Keyholder stays.
- **A break-in at the helper's network process, or at Keyholder**, can drop or invent summaries. The machine's record
  is then the true one, and the hashes show that they differ.
- **Cost.** Opening a file in a lent folder takes up to about 30 microseconds longer. Elsewhere the cost is too small
  to notice. An AI that opens files very fast is slowed down by the kernel.

## Verified

Tested on Ubuntu 24.04 with auditd 3.1.2 and Linux 6.18 on 2026-12-22:

| Test | Result |
| --- | --- |
| Read records from the multicast group while `auditd` runs | both get them |
| Write a file from a process started before auditing was on | **no record**. A program that it started was recorded |
| Rename, delete, change of mode, and a refused hard link, in a watched folder | one record each, with the paths and the program |
| Read, create and rename through a bind mount of the watched folder | recorded, with the mount's path as the name |
| Open a file relative to a folder's handle | recorded, but with the bare name and an unrelated working folder. The inode number is right |
| Run a program in a user namespace | recorded under the real uid |
| Set the login uid to the account in a root process, then start a program | recorded by the login uid rule, uid 0 |
| `io_uring` rule limited to a folder | refused by `auditctl`. Without the folder it is accepted, so the helper picks out the paths. What an `io_uring` call then records was not tried, and nothing relies on it |
| `io_uring_setup` by the account, with `kernel.io_uring_disabled` at 0, 1 and 2 | 0: works. 1: refused, also as root in a user namespace, but works for a member of `kernel.io_uring_group`. 2: refused for everyone, root too |
| `-a never,task` | nothing was recorded, while auditing was on, the daemon connected and the rules in place. Only the probe finds this |
| Delete every rule with `auditctl -D`, as Ubuntu's rules file does when `auditd` starts | the helper puts its rules back at its next check. A restart of the service itself was not tried |
| Stop `auditd` | the rules stay, and the kernel shows no daemon connected |
| 150,000 opens as fast as possible, with a slow reader | the reader's socket reported losses (`ENOBUFS`), while the kernel's own count stayed 0. Both have to be watched |
| The helper's own reader, with 100,000 opens and then 100,000 new files as fast as possible in a watched folder | 3.4 s and 3.0 s, nothing lost, and the last look took 2.5 s |
| The same opens outside the watched folder | 0.14 s, against 5.1 s inside |
| Open a file without the right to, with a rule for its folder | recorded, with the inode number |
| The same with a closed folder on the way | **no record** by a rule for the folder. A rule without a folder records it, with the name and no inode number |
| Make a file in a folder without the right to | recorded with the folder only, not the new name |
| Rename the watched folder, then delete it | still recorded after the rename. The rule went away with the folder |

## Alternatives

| Alternative | Why not |
| --- | --- |
| Read `/var/log/audit/audit.log` | the file rotates and its settings are the owner's, so a gap is hard to tell from quiet |
| A plugin of `auditd` | works with one daemon only, and its queue drops records without telling the plugin |
| eBPF | sees more, but needs unsafe code and kernel-specific builds, for the same facts |
| `fanotify` | sees files, not commands, and names a process that may be gone when it is looked up |
| Record the AI's terminal | an AI often has none, and the account can avoid it |
| Send everything to Keyholder | file contents and secrets would leave the machine and land in backups |
| Only warn when recording stops | "not recorded" would then mean "allowed" |

## Build order

Each step is its own pull request, with its part of the threat model:

1. `kh-hostd`: the audit socket, rules, parser with its fuzz target, probe, state, and the stop for root runs.
   Tested as root on Ubuntu and Alpine, as the helper's other tests are.
2. The server's two calls, migrations, events and alerts, and the batches from the helper.
3. The timeline page, with hostile text in its tests.
4. Folder watching and copies, together with folder access.
5. "Show what changed", and the owner's passkey after lost records.
6. The installer's check for `auditd`, and the documentation. `doctor` grows with each step.
7. For 0.2.0-beta.4: refused tries in lent folders, above all of files that were left out.
