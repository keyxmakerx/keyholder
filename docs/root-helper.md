# The root helper

`kh-hostd` lets an AI run something as root on a Linux machine without having root, and work in a folder of yours for
some time. The AI asks with `kh sudo`, you see the exact command on Keyholder's page, and your passkey approves that one
run. The machine checks your passkey itself. The design and its limits are in [decision
0003](decisions/0003-root-helper.md).

## What it needs

- Linux with systemd and cgroup v2, and a kernel that can turn `io_uring` off. That came with Linux 6.6. Ubuntu 24.04
  and later have it as they ship. Debian 12 needs its backports kernel (6.12), and Ubuntu 22.04 its HWE kernel (6.8).
  To check, run `cat /proc/sys/kernel/io_uring_disabled`: any number is fine, and "No such file" is not.
- `auditd`, Linux's audit service, because the helper [records what the AI does](#what-is-recorded).
- An account for the AI alone, with no sudo and no group that amounts to root, such as `docker`. **Your own account
  can't be used.** An AI that runs as you could read the password you type for sudo.
- A machine that isn't the one Keyholder or its vault runs on. The helper refuses to work beside them, but it [can't see
  every setup](decisions/0003-root-helper.md#never-beside-keyholder-or-its-vault), such as Keyholder in a virtual
  machine there. So choose the machine with that in mind.

## Install

Do this with your own account, never in a session that the AI can reach.

1. Download `kh-hostd-<version>-x86_64-unknown-linux-musl.tar.gz`, or `-aarch64-` for ARM, and
   [verify it](verify-release.md).
2. Install it:

   ```sh
   tar -xzf kh-hostd-*.tar.gz
   cd kh-hostd-*/
   sudo ./install.sh
   ```

   This puts `kh-hostd` and `kh-hostd-net` in `/usr/local/sbin`, adds an account `kh-hostd-net` that can't log in, and
   starts the service `kh-hostd`. Nothing is allowed yet.
3. In Keyholder, open **Machines** and add this machine. It shows a code and the command to type here:

   ```sh
   sudo kh-hostd enrol https://<your Keyholder>
   ```

   Compare the fingerprints it prints with Keyholder's page before you type `yes`. If you added a machine earlier,
   compare with what that one printed too.
4. Get recording ready, or nothing will run:

   ```sh
   sudo apt install auditd
   echo 'kernel.io_uring_disabled = 2' | sudo tee /etc/sysctl.d/60-keyholder.conf
   sudo sysctl --system
   ```

   The second line turns `io_uring` off for every program on the machine, because it can reach files without being
   recorded. A few programs, such as some databases, are faster with it. To keep it for those, set
   `kernel.io_uring_disabled = 1` and put their group's number in `kernel.io_uring_group`.
5. Let the AI's account ask: `sudo kh-hostd account add <name>`
6. On the machine's page in Keyholder, set what it may ask for, and save with your passkey.
7. Accept those rules here: `sudo kh-hostd policy accept`. New rules wait for this each time they allow something more.
8. Check everything: `sudo kh-hostd doctor`

If `sudo` doesn't find `kh-hostd`, use `/usr/local/sbin/kh-hostd`.

The AI's account also needs [`kh`](verify-release.md#the-kh-client). It needs no token for this:

```sh
kh sudo restart-site unit=nginx.service --why "The new site config is in place"
```

The AI gets the exit code only. What a command printed is on the machine in `/var/lib/kh-hostd/output/`, for root to
read, and stays there for 90 days at most.

## Lending a folder

An AI can also ask for a folder of yours for some time. You approve each one with your passkey, and it closes by itself.

1. On the machine's page in Keyholder, open the rules and add the folder under the AI's account: its whole path, the
   longest time, and whether the AI may ask to change files there. It may then ask for this folder or one inside it.
2. Run `sudo kh-hostd policy accept` on the machine. It shows who each folder belongs to, and remembers exactly that
   folder. If you ever replace it with another one at the same path, run this again.
3. Run `sudo kh-hostd doctor`. On many systems a new account may use other uids in containers, and no folder is lent to
   such an account, because those uids could read the files that are left out. If so, `doctor` prints the command that
   takes them away, for example:

   ```sh
   sudo usermod --del-subuids 165536-231071 --del-subgids 165536-231071 agent
   ```

   Stop the account's containers first.

The AI then asks, and works in the place that the command prints:

```sh
site="$(kh folder /srv/projects/site --write --for 2h --why 'Fix the menu on small screens')"
(cd "$site" && make test)
kh folder list
kh folder done g_…
```

**At the end, every program of the AI's that is still in the folder is ended**: one that has a file of it open, one that
works in it, and one in a sandbox or container of its own, even if that never used the folder. So the AI itself should
start outside the folder and run its commands there as above. If you start it inside the folder, it ends with the loan.
If the AI has so much running or open that the look for those programs takes more than 5 seconds, all of its programs on
the machine are ended. The same goes if the helper can't pause the AI's programs for the look, because one of them shares
a cgroup with other programs, as when it was started from a cron job. `kh folder done` says so before it does it, and
`sudo kh-hostd doctor` says so while such a program runs.

**Before you approve, know this:**

- **Count everything the AI could read there as seen.** Taking the folder back ends its access, not what it knows or
  copied. If a password was in it, change that password.
- **Files that look like secrets stay closed**, by their names (`.env`, `*.pem`, `credentials.json` and more) and if
  they hold a private key. **That can't find every secret.** You can add names in the rules.
- **What the AI may change can harm you later**, when you start a script, a build or Git there. The card names such
  files. A clone of its own is safer than your own repository.

Some folders are never lent: system folders, a person's whole home, one that holds `.ssh` or `.bashrc`, one with a file
that has another name outside it, and one on a network drive. For changing files, nothing in it may belong to root, and
no task, service or timer on the machine may name it. The refusal says which.

A folder ends when its time is up, when you press **Take back** on Now, when the AI gives it back, when Keyholder pauses
the AI, when you shut everything down, and when the machine restarts. What the AI made with write access then goes to
the folder's owner. A folder also closes, and opens again by itself, while recording has stopped, while the helper isn't
running, and when Keyholder didn't answer for 5 minutes. The AI's programs in it are ended then too. If the helper
can't tell which ones those are, it ends all of the AI's programs. That is always so where the AI doesn't run in a login
session or a systemd service of its own, for example under cron. Replacing or revoking the AI's token doesn't end a loan.

Git refuses to work in a folder of another account until the AI's account names it as safe:
`git config --global --add safe.directory <the place that kh folder printed>`. It also fails on a commit that would
touch a file that was left out.

During a loan, a file can show more rights for its group than it had, and some programs, such as `ssh`, refuse a file
for that. It is right again afterwards. If you move a file out of the folder during a loan, the AI may still be able to
open it: `setfacl -b <file>` removes that.

## Letting an AI in over SSH

An AI on another machine can ask to log in to this one for some time. You approve each visit with your passkey. It gets
no password: it uses a key that it made itself, and this machine takes that key only while the visit is open. It needs
OpenSSH 9.1 or newer here.

1. Make an account for visits only, and add it with `sudo kh-hostd account add <account>`. **Outside a visit, everything
   that runs under this account is ended**, so don't use the account that an AI lives in. On many systems `useradd` also
   lets a new account use other uids in containers, and then no visit is opened. `sudo kh-hostd doctor` prints the command
   that takes them away, as for [lending a folder](#lending-a-folder).
2. On the AI's machine, let the AI run `kh ssh key`. It makes the key and shows its fingerprint.
3. In this machine's rules in Keyholder, add the account and tick **May ask to log in over SSH**. The AI's key is filled
   in. Set the longest time, and the addresses it may come from if they don't change. Compare the fingerprint with what
   `kh ssh key` shows, not with what the AI tells you.
4. Here, run `sudo kh-hostd policy accept`, and compare the fingerprint again.
5. Here, run `sudo kh-hostd ssh setup`. It changes the SSH server's settings for this account only, and checks that
   everyone else can log in as before.

The AI then asks and works like this, on its own machine:

```sh
kh ssh web --for 30m --why 'Find out why the site is slow' -- uptime
kh ssh web -- 'df -h | head'      # again, in the same visit
kh ssh done s_…
```

`web` is the machine's name in Keyholder. If that name doesn't lead to it, add `--at` with its address the first time,
without a port. The connection goes straight to this machine, so port 22, or the one you use, has to be open for the AI's
machine.

A visit ends when its time is up, when the AI is done, or with **Take back** on the Now page. Then nobody gets in, and all
programs of the account are ended. It also ends if you change the rules for it, if recording stops, or if this machine can't
reach Keyholder for 5 minutes.

**Before you approve, know this:** the AI can do anything there that the account can, not just what it says. Count every
file that the account can read as seen. The timeline shows the programs it started, not what a script did inside. At each login,
many systems start a few programs as root themselves, such as those in `/etc/update-motd.d`. They are listed too.

## Giving a service a key, without the AI seeing it

An app that an AI deploys often needs a secret, such as a database password. The AI can ask for it to be put where only
that service can read it. You approve each delivery with your passkey, and the AI gets the place, never the value.

It needs the broker (`deploy/README.md`), and systemd 247 or newer here, or 250 to keep the value encrypted on the disk.

**The service needs a user of its own.** Everything that runs as the same user can read what the service can, so the helper
refuses a service that shares its user, such as `www-data`, with another service, a login or a cron job. The answer names
it. For a file, nothing else may run as its reader or with that group.

1. Keep the key in Keyholder. **Only keep it** is enough if no AI may use it for requests itself.
2. In this machine's rules in Keyholder, press **Add a delivery**. Give it a name, choose the key and the service, and
   how the service gets it. Then tick it for the AI's account.
   - **As a systemd credential** is the safer way. The service finds the value in the file
     `$CREDENTIALS_DIRECTORY/<name>`. Some programs take such a path in a setting of their own, often one that ends in
     `_FILE`.
   - **In a file**, for a service that can't do that. You say which user or group may read it. The file must not exist
     yet, and its folder must.
3. Here, run `sudo kh-hostd policy accept`. The first time it also shows the broker's address, because this machine sends
   its own token there. Compare it with the one that you set up. If you move the broker later, run
   `sudo kh-hostd trust broker`.

**The broker's certificate must come from the same authority as Keyholder's**, the one that this machine learned when you
added it. A broker with a certificate from anywhere else gets nothing.

The AI then asks like this:

```sh
kh deliver list
kh deliver site-db --why 'The site needs the new database password'
```

**The service has to be out of the AI's reach.** The helper refuses it if the service runs as an AI's account or shares a
group with one, or if an AI could change its unit, its program, its settings or anything in the folder that it works in. It
looks again every 30 seconds, and removes the value if that changes. The answer to the AI and the request's page say what
stood in the way.

**What it can't check is what the service does with the value.** If the AI writes the app, or can make it print its
settings, it can learn the value that way. Use this for a program that the AI installs or restarts, not for its own code.

A value stays until you press **Take back**, on the Now page or the machine's, or until you remove it from the rules. A service
that runs keeps what it has read until it restarts, so change the key as well if that matters. If anything but
the service reads the stored value, you get an alert. That needs the recording to work, and the page says when it didn't.

**When you change the key**, with **Replace value** in Keyholder, a page shows every service that has the old value. Each
machine looks at its service again and says what it found. One tap of your passkey then delivers the new value to all that
are ready, and it takes the old one's place. A machine that was off can be asked again from the same page. As long as a
service has the old value, the Now page links to it. The AI has no part in it.

Without Keyholder, `sudo kh-hostd delivery list` shows what is here, and `sudo kh-hostd delivery end <id>` removes it.

## What is recorded

For every account that you added, each program it starts is recorded with its arguments, and so is each program that an
approved command starts. The record is in `/var/lib/kh-hostd/activity/`, for root to read, and stays there for 90 days
at most. It holds arguments as they were typed, so a password in one is in the record too. `auditd` keeps a copy of its
own in `/var/log/audit`. Keep that folder readable by root only.

`auditd`'s own log is small: usually 5 files of 8 MB, and the oldest goes first. An AI that does very much, such as trying
thousands of files that it may not open, can push out what the log says about others on the machine. Keyholder's record
stays whole, and you get an alert about very many refused tries, at most one an hour for each lent folder. If you use that
log yourself, give it more room in `/etc/audit/auditd.conf`, for example `num_logs = 50` for 400 MB, and run
`sudo systemctl kill -s HUP auditd` so that it reads this. Or send the log to another machine.

**In a lent folder,** each file that the AI reads, makes, changes, renames or deletes is recorded too. The helper also
looks at the folder itself, every 5 minutes and once more at the end, and lists what is different. If no record says who
changed a file, the page says so. That can be you, or a program that kept the file open for a long time.
If the AI tries to open a file and is refused, that is listed too. For a file that was left out of the loan you also get
an alert, at most one an hour for each AI. A search through the whole folder sets it off as well, so look at which
program it was. Other refused tries, such as deleting a file, aren't listed.
Very large folders, or very many changes at once, can't always be looked at wholly before the loan ends. The page says
so then. Keyholder also lists at most 10,000 lines for each account and each loan in 24 hours, and counts the rest. The
whole record is on the machine.

The helper keeps the text of a changed file from before and after, in `/var/lib/kh-hostd/files/`, for root to read. It
does that for text files up to 256 KB that don't look like secrets, for 90 days at most and up to 2 GB for loans that
are over.

**To see what changed,** open the folder in Keyholder and press **Show what changed**, or run
`sudo kh-hostd activity show <folder id>` at the machine. The page needs your passkey, and the machine checks its
signature before it sends anything. It sends the lines that differ, up to 1 MB, and names what doesn't fit. Keyholder
holds them in memory for 10 minutes, for you alone, and writes down only that you looked. If someone has taken over
your Keyholder, they can read what you ask to see, but they can't ask for it themselves.

About once a minute the helper sends Keyholder a summary, which you find under Identities, on the AI's page: the
programs, their arguments up to 1,000 characters, how often each ran, and the names and sizes of files used in lent
folders. From the arguments it first removes what looks like a password, a key or a token. **It can't recognise every
secret**, so one of an unusual shape can end up in Keyholder's database and backups, and so can one in a file's name.
Keyholder keeps summaries for 90 days, and their hashes for good.

**Keyholder points out what is worth a look.** Fixed rules look at each summary as it arrives, and at the reasons your AIs
give. You get an alert, and find what it was about under **Findings**:

- an AI tried `sudo`, `su` or another way to become root without asking you;
- a command named a place where secrets usually are, such as `.env` or `.ssh`;
- it tried to open a file that was left out of a loan;
- it set something up that goes on without it, such as a cron job or a line in `authorized_keys`;
- it deleted more than 200 files of a lent folder, or read more than 1,000, within 10 minutes;
- it did so much in a day that Keyholder only counted the rest;
- it wrote something that speaks to whoever reviews it.

The rules see only what was recorded. A script that does one of these things by itself isn't noticed, and no finding
doesn't mean that all is well. They only tell you, and stop nothing. If a finding is just how one of your AIs works, open
it, say so with your passkey, and you don't hear about that program for up to 90 days.

**If recording stops, no root command starts and every lent folder closes.** The helper tests it every 30 seconds and
before each run, by starting a harmless program as the AI's account and looking for the record of it. Keyholder alerts
you when a machine says that recording has stopped. It also starts nothing on a machine that it hasn't heard from for 5
minutes.

The design and its limits are in [decision 0005](decisions/0005-recording-what-each-ai-does.md). A script shows as one
line, for instance, with the programs that it starts.

## Update

Verify and unpack the new archive, then run `sudo ./install.sh` again. What you set up stays. It refuses while an
approved command runs, because restarting the service would end that command. Requests that wait for your approval end,
and the AI has to ask again. A lent folder closes for a moment and opens again, but what the AI ran in it is ended.

Update it yourself, not through `kh sudo`.

## Remove

If an AI could visit accounts here over SSH, run `sudo kh-hostd ssh remove` first and look at the keys that it shows.
Then run `sudo ./install.sh --remove`, and remove the machine on Keyholder's page. Values that were delivered to services
go with it, so those services need them from somewhere else before they start again. The log and the output stay in
`/var/lib/kh-hostd` until you delete that folder.

## When something goes wrong

You always keep your own sudo. The helper adds a way for the AI, and takes none away from you.

### Stop it now

| To stop | Do this |
| --- | --- |
| one AI, everywhere | pause it in Keyholder |
| everything on this machine | `sudo systemctl disable --now kh-hostd`. This also ends a command that runs now |
| lent folders on this machine | `sudo kh-hostd folder end all` |
| values delivered to services here | `sudo kh-hostd delivery end all`. A running service knows its value until it stops |
| what this machine allows | `sudo kh-hostd policy drop` |
| one account on this machine | `sudo kh-hostd account remove <name>` |

The last five work without Keyholder.

### You lost a passkey

If you still have another one, remove the lost one in Keyholder. Your machines stop trusting it the next time they
reach Keyholder, usually within a minute. For a new passkey, vouch for it on the **Machines** page with one that your
machines already know, then run `sudo kh-hostd trust accept` on each machine.

### The machine says that no trusted passkey is left

Keyholder can tell a machine to forget a passkey, but never to trust one. So if all of them are gone and you didn't
remove them, look into Keyholder first: someone else may control it. When you trust it again, go on as below.

### You lost every passkey

After `keyholder reset-owner`, or if every passkey you have left is newer than your machines, no machine trusts any key
of yours. That is on purpose: otherwise whoever took over Keyholder could give themselves a passkey for your machines.

On each machine:

1. Run `sudo kh-hostd policy drop`.
2. Remove the machine in Keyholder and add it again, from step 3 of [Install](#install). Adding it again forgets the
   accounts and rules it had.

### Keyholder doesn't pass on what you removed

If Keyholder is down or has been broken into, a machine may still have older, wider rules. `sudo kh-hostd policy show`
prints what is in force, and the machine's page shows which rules the machine last reported. `sudo kh-hostd policy drop`
removes all of it at once.

### Keyholder is gone

Nothing runs without it, so nothing has to be stopped in a hurry. Remove the helper, or set up a new Keyholder and add
the machine to it as in [Install](#install).

### Keyholder can't be reached after its certificate changed

The machine remembers which authority issued Keyholder's certificate. If you moved to another one, run
`sudo kh-hostd trust ca`, or `sudo kh-hostd trust ca --ca <file>` for one of your own. If you didn't change anything,
don't accept it: someone may be between the machine and Keyholder.

### Recording has stopped

`sudo kh-hostd doctor` says why, and what to do. The usual causes are a missing `auditd`, `io_uring` that is still on,
and a program of the AI's that was running before everything was set up.

The same holds after auditing was off for a while: a program of the AI's from that time keeps its folders closed. An
SSH login of the AI's account leaves `systemd --user` behind, so this is common. `sudo loginctl terminate-user <account>`
ends all of them, or restart the machine. The folder's page in Keyholder says so too. `doctor` may also need up to 30 seconds after `kh-hostd account add` before it shows a new account's
rules, though nothing of that account starts unrecorded meanwhile.

If records were lost, someone has to look first, because an AI can cause that on purpose by doing very much very fast.
Look at the record around that time. Then say so with your passkey on the machine's page in Keyholder, or run
`sudo kh-hostd recording resume` at the machine.

If summaries don't reach Keyholder for an hour, recording counts as stopped too. It goes on by itself once they do. If
`journalctl -u kh-hostd` says that Keyholder refused one, the two no longer agree on what was sent, for example because
one of them was restored from a backup. If you know of no such reason, look into it first. Then add the machine again:
`sudo kh-hostd enrol`.

### A folder isn't taken back

Keyholder alerts you when a machine couldn't take all of a folder back, or didn't say in time that it did. The helper
tries again every minute. `sudo kh-hostd folder list` shows what is left on the machine, and `journalctl -u kh-hostd`
says why. If the folder was moved or replaced, put it back at its path, and the helper goes on by itself.

### Someone can't log in over SSH after `kh-hostd ssh setup`

`sudo kh-hostd ssh setup` prepares the machine's SSH server for accounts that an AI may visit. It writes one file, for those accounts only, and puts the old settings back if
anything changes for anyone else or the server stops answering. Nobody can log in to an account for visits outside a
visit, and that is on purpose. That stays so when the rules no longer let an AI visit the account. To use it as an
ordinary account again:

```sh
sudo kh-hostd ssh release <account>
```

It first shows which keys get in to the account from then on. **Look for one that you don't know**, because an AI that
visited the account may have left a key of its own. It goes by your own SSH settings for that account. Only a `Match`
block for certain addresses isn't followed: if you have one that names another `AuthorizedKeysFile`, look at that file
yourself. `sudo kh-hostd ssh remove` does the same for all of them. If that
doesn't work, look at the keys in each account's `~/.ssh/authorized_keys` yourself, and then, by hand:

```sh
sudo rm /etc/ssh/sshd_config.d/00-keyholder.conf
sudo sshd -t && sudo systemctl reload ssh    # sshd on RHEL, Rocky, Alma, Fedora and Arch
```

It needs OpenSSH 9.1 or newer. Ubuntu 22.04 has 8.9, and RHEL, Rocky and Alma 9 have 8.7 before their release 9.8.

### A program of the AI's account ends by itself

An account that is set up for visits is only for visits. Outside one, everything that runs under it is ended within a few
seconds, also a cron job or a service. Use another account for those. `sudo kh-hostd ssh list` shows the open visits, and
`sudo kh-hostd ssh end <id>` or `sudo kh-hostd ssh end all` ends them, also when Keyholder can't be reached.

### It says that Keyholder or a vault is on this machine

Root on that machine could take every key, so nothing starts there, and what was open is closed.
`sudo kh-hostd doctor` lists what it found.

- **Keyholder really is there:** use another machine for the AI. `sudo ./install.sh --remove` takes the helper off this
  one.
- **It is left from an old Keyholder:** a stopped container or an old volume counts until you remove it, because the old
  data can still hold secrets. If you are sure that you don't need it, `docker rm <container>` and
  `docker volume rm <volume>` delete it for good.
- **It is a vault that Keyholder doesn't use:** run `sudo kh-hostd trust other-vault`. After that no vault is looked for
  on this machine, so never move Keyholder's there.
- **Keyholder's address is this machine's own,** though Keyholder is elsewhere: then it is reached through a proxy here,
  and root could change what you see on its pages. Use another machine for the AI.

### Nothing starts any more

`sudo kh-hostd doctor` names the cause. The usual ones are a full disk, or a result that hasn't reached Keyholder yet.
The service writes its own problems to `journalctl -u kh-hostd`. It never writes a command's output there.
