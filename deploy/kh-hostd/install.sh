#!/bin/sh
# Installs or updates the root helper from the unpacked archive that this file is in, or removes it.
#
#   sudo ./install.sh
#   sudo ./install.sh --remove
#
# It needs systemd, auditd, and a kernel that can turn io_uring off (Linux 6.6 or later, or a patched one). Verify the archive first: docs/verify-release.md.
set -eu

bin=/usr/local/sbin
unit=/etc/systemd/system/kh-hostd.service
state=/var/lib/kh-hostd
net=kh-hostd-net

die() {
	echo "install.sh: $*" >&2
	exit 1
}

cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || die "run this with sudo"
[ -d /run/systemd/system ] || die "this needs systemd"

# Stopping the service ends the run that goes on, and that run could be this very script.
no_run() {
	group=$(systemctl show -p ControlGroup --value kh-hostd.service 2>/dev/null || true)
	[ -n "$group" ] || return 0
	for r in "/sys/fs/cgroup$group"/kh-runs/run-*; do
		if [ -d "$r" ]; then die "a root command that you approved is running now. Try again when it is done"; fi
	done
}
no_run

if [ "${1:-}" = --remove ]; then
	# While the service still runs, so that the folders' owners get what the AI made there.
	if [ -x "$bin/kh-hostd" ] && [ -d "$state/folders" ]; then
		"$bin/kh-hostd" folder end all || die "a lent folder isn't taken back yet; see journalctl -u kh-hostd"
	fi
	if [ -x "$bin/kh-hostd" ] && [ -d "$state/deliveries" ]; then
		"$bin/kh-hostd" delivery end all || die "a delivered value isn't removed yet; see journalctl -u kh-hostd"
	fi
	if [ -e /etc/ssh/sshd_config.d/00-keyholder.conf ]; then
		# It asks for each account that an AI could visit. If the file stays, it keeps everyone out of the accounts that it
		# names, and changes nothing for anyone else.
		"$bin/kh-hostd" ssh remove || echo "/etc/ssh/sshd_config.d/00-keyholder.conf is still there, so nobody gets in to \
the accounts that it names over SSH; see above" >&2
	fi
	systemctl disable --now kh-hostd.service 2>/dev/null || true
	# The audit rules stay in the kernel until the next restart otherwise.
	if command -v auditctl >/dev/null; then
		for key in kh-cmd kh-ring; do auditctl -D -k "$key" >/dev/null 2>&1 || true; done
	fi
	rm -f "$bin/kh-hostd" "$bin/kh-hostd-net" "$unit"
	systemctl daemon-reload
	if id "$net" >/dev/null 2>&1; then userdel "$net"; fi
	echo "Removed. The log of runs and their output are still in $state; delete that folder if you don't need them."
	echo "Remove this machine on Keyholder's machines page too."
	exit 0
fi
[ $# -eq 0 ] || die "unknown option $1"

[ -e /sys/fs/cgroup/init.scope/cgroup.kill ] || die "this needs cgroup v2 with cgroup.kill, from Linux 5.14 on"
# The setting itself counts, not the version, since some distributions add it to older kernels.
[ -e /proc/sys/kernel/io_uring_disabled ] || die "this kernel can't turn io_uring off, which came with Linux 6.6; see docs/root-helper.md"
for f in kh-hostd kh-hostd-net kh-hostd.service; do
	[ -f "$f" ] || die "$f is not beside this file"
done
# Whether they run here at all, before anything is replaced.
./kh-hostd --version >/dev/null || die "kh-hostd doesn't run on this machine; is this the archive for $(uname -m)?"

if ! id "$net" >/dev/null 2>&1; then
	useradd --system --user-group --no-create-home --home-dir /nonexistent \
		--shell "$(command -v nologin || echo /bin/false)" "$net"
fi

# Beside the old one and then in its place, so there is never half a program.
put() {
	install -o root -g root -m "$1" "$2" "$3.new"
	mv -f "$3.new" "$3"
}
put 0755 kh-hostd-net "$bin/kh-hostd-net"
put 0755 kh-hostd "$bin/kh-hostd"
put 0644 kh-hostd.service "$unit"

systemctl daemon-reload
systemctl enable --quiet kh-hostd.service
# One may have started since.
no_run
systemctl restart kh-hostd.service
"$bin/kh-hostd" --version
if [ -e "$state/trust.json" ]; then
	echo "Updated. Check it with: sudo kh-hostd doctor"
else
	echo "Installed. Next, add this machine on Keyholder's machines page, which shows the command to run here."
fi
# Nothing runs without these two. They are the owner's to change, so this only says so.
command -v auditctl >/dev/null || echo "Still needed: install auditd, for example with: apt install auditd"
if [ "$(cat /proc/sys/kernel/io_uring_disabled)" = 0 ]; then
	echo "Still needed: put this line in /etc/sysctl.d/60-keyholder.conf, then run sysctl --system"
	echo "  kernel.io_uring_disabled = 2"
fi
