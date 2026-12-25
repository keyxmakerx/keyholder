#!/bin/sh
# Installs the root helper on this machine from an unpacked archive, checks the service, installs again as an update, and
# removes it. It needs systemd and changes this machine, so run it on a throwaway one.
#
#   sudo scripts/test-install.sh <unpacked archive>
set -eu
from=${1:?usage: test-install.sh <unpacked archive>}
runs=/sys/fs/cgroup/system.slice/kh-hostd.service/kh-runs
check() {
	what=$1
	shift
	if "$@"; then echo "ok   $what"; else
		echo "FAIL $what" >&2
		journalctl -u kh-hostd.service -n 30 --no-pager >&2 || true
		exit 1
	fi
}
soon() {
	for _ in $(seq 50); do
		if "$@" 2>/dev/null; then return 0; fi
		sleep 0.2
	done
	return 1
}
refused() { ! "$@" >/dev/null 2>&1; }
no_login() { case "$(getent passwd "$1" | cut -d: -f7)" in */nologin | */false) ;; *) return 1 ;; esac; }
is() { [ "$(stat -c '%U %a' "$1")" = "$2" ]; }

"$from/install.sh"
check "the service runs" soon systemctl is-active --quiet kh-hostd.service
check "it leaves no crash dumps" test "$(systemctl show -p LimitCORESoft --value kh-hostd.service)" = 0
check "it starts with the machine" systemctl is-enabled --quiet kh-hostd.service
check "it listens for agents" soon test -S /run/kh-hostd/agent.sock
check "any account may ask" is /run/kh-hostd/agent.sock "root 666"
check "its records are root's alone" is /var/lib/kh-hostd "root 700"
check "it can keep a run apart" soon test -d "$runs"
check "its network account has no login" no_login kh-hostd-net
check "nothing is allowed before it is added" refused /usr/local/sbin/kh-hostd doctor

# An update waits for the run that goes on, and changes nothing until then.
pid=$(systemctl show -p MainPID --value kh-hostd.service)
mkdir "$runs/run-test"
check "no update during a run" refused "$from/install.sh"
check "the service was left alone" test "$pid" = "$(systemctl show -p MainPID --value kh-hostd.service)"
rmdir "$runs/run-test"
"$from/install.sh"
check "it runs again after an update" soon systemctl is-active --quiet kh-hostd.service
check "the update replaced it" test "$pid" != "$(systemctl show -p MainPID --value kh-hostd.service)"

"$from/install.sh" --remove
check "it is gone" test ! -e /usr/local/sbin/kh-hostd
check "its account is gone" refused id kh-hostd-net
check "the records are kept" test -d /var/lib/kh-hostd
rm -r /var/lib/kh-hostd
