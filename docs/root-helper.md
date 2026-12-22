# The root helper

`kh-hostd` lets an AI run something as root on a Linux machine without having root. The AI asks with `kh sudo`, you see
the exact command on Keyholder's page, and your passkey approves that one run. The machine checks your passkey itself.
The design and its limits are in [decision 0003](decisions/0003-root-helper.md).

## What it needs

- Linux 5.14 or later with systemd and cgroup v2. Current Debian, Ubuntu, Fedora and Arch have these.
- An account for the AI alone, with no sudo and no group that amounts to root, such as `docker`. **Your own account
  can't be used.** An AI that runs as you could read the password you type for sudo.
- A machine that isn't the one Keyholder or its vault runs on.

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
4. Let the AI's account ask: `sudo kh-hostd account add <name>`
5. On the machine's page in Keyholder, set what it may ask for, and save with your passkey.
6. Accept those rules here: `sudo kh-hostd policy accept`. New rules wait for this each time they allow something more.
7. Check everything: `sudo kh-hostd doctor`

If `sudo` doesn't find `kh-hostd`, use `/usr/local/sbin/kh-hostd`.

The AI's account also needs [`kh`](verify-release.md#the-kh-client). It needs no token for this:

```sh
kh sudo restart-site unit=nginx.service --why "The new site config is in place"
```

The AI gets the exit code only. What a command printed is on the machine in `/var/lib/kh-hostd/output/`, for root to
read, and stays there for 90 days at most.

## Update

Verify and unpack the new archive, then run `sudo ./install.sh` again. What you set up stays. It refuses while an
approved command runs, because restarting the service would end that command. Requests that wait for your approval end,
and the AI has to ask again.

Update it yourself, not through `kh sudo`.

## Remove

Run `sudo ./install.sh --remove`, and remove the machine on Keyholder's page. The log and the output stay in
`/var/lib/kh-hostd` until you delete that folder.

## When something goes wrong

You always keep your own sudo. The helper adds a way for the AI, and takes none away from you.

### Stop it now

| To stop | Do this |
| --- | --- |
| one AI, everywhere | pause it in Keyholder |
| everything on this machine | `sudo systemctl disable --now kh-hostd`. This also ends a command that runs now |
| what this machine allows | `sudo kh-hostd policy drop` |
| one account on this machine | `sudo kh-hostd account remove <name>` |

The last three work without Keyholder.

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

### Nothing starts any more

`sudo kh-hostd doctor` names the cause. The usual ones are a full disk, or a result that hasn't reached Keyholder yet.
The service writes its own problems to `journalctl -u kh-hostd`. It never writes a command's output there.
