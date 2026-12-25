#!/bin/sh
# Runs kh-hostd's tests as root. They need cgroup v2, a running auditd, and kernel.io_uring_disabled=2. They make and
# remove folders in /var/lib and /srv, and change the audit rules while they run, so use a machine where that does no
# harm. They also make and remove accounts, and need OpenSSH's server and client.
# With `alpine`, they run in an Alpine container, where most programs are one file (busybox) and the C library is musl.
# The container shares this machine's processes and network, because the kernel's audit system is only there.
set -eu
cd "$(dirname "$0")/.."
target=
if [ "${1:-}" = alpine ]; then target="--target $(uname -m)-unknown-linux-musl"; fi
# Built as the ordinary user, so only the test programs themselves run as root.
# shellcheck disable=SC2086 # Two words, or none.
cargo build --locked $target -p kh-cli -p kh-hostd -p kh-hostd-net
# shellcheck disable=SC2086
bins=$(cargo test --locked $target -p kh-hostd -p kh-noleak --test root --test service --test recording --test folders --test ssh --test deliver --test root_helper \
	--no-run --message-format=json |
	jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable')
[ "$(echo "$bins" | wc -l)" -eq 7 ]
# A program that the tests run. The container has no compiler.
cc -static -o target/hop crates/kh-hostd/tests/hop.c
for bin in $bins; do
	# One tests the kernel, which is the same one, and the others OpenSSH's server and systemd. The container has the tools for
	# none of them.
	case "$target,$bin" in ?*,*/recording-* | ?*,*/ssh-* | ?*,*/deliver-*) continue ;; esac
	if [ -z "$target" ]; then
		sudo env KH_TEST_ROOT=1 KH_TEST_HOP="$PWD/target/hop" "$bin"
	else
		# The tests know their programs by the path they were built at. The container's own disk is an overlay, from which
		# no folder is lent, so /srv gets a real one.
		docker run --rm --privileged --cgroupns=host --pid host --network host -e KH_TEST_ROOT=1 \
			-e KH_TEST_HOP="$PWD/target/hop" \
			-v /srv -v "$PWD/target:$PWD/target:ro" -v /sys/fs/cgroup:/sys/fs/cgroup \
			alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 "$bin"
	fi
done
