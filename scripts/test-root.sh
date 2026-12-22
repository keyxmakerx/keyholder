#!/bin/sh
# Runs kh-hostd's tests as root. They need cgroup v2, and make and remove folders in /var/lib.
# With `alpine`, they run in an Alpine container, where most programs are one file (busybox) and the C library is musl.
set -eu
cd "$(dirname "$0")/.."
target=
if [ "${1:-}" = alpine ]; then target="--target $(uname -m)-unknown-linux-musl"; fi
# Built as the ordinary user, so only the test programs themselves run as root.
# shellcheck disable=SC2086 # Two words, or none.
cargo build --locked $target -p kh-cli -p kh-hostd -p kh-hostd-net
# shellcheck disable=SC2086
bins=$(cargo test --locked $target -p kh-hostd -p kh-noleak --test root --test service --test root_helper \
	--no-run --message-format=json |
	jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable')
[ "$(echo "$bins" | wc -l)" -eq 3 ]
for bin in $bins; do
	if [ -z "$target" ]; then
		sudo env KH_TEST_ROOT=1 "$bin"
	else
		# The tests know their programs by the path they were built at.
		docker run --rm --privileged --cgroupns=host --network none -e KH_TEST_ROOT=1 \
			-v "$PWD/target:$PWD/target:ro" -v /sys/fs/cgroup:/sys/fs/cgroup \
			alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 "$bin"
	fi
done
