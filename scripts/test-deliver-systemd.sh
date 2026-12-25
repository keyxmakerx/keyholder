#!/bin/sh
# Asks this machine's own systemd about a service, as kh-hostd does before a delivery. It adds a unit and two accounts for
# that time, so use a machine where that does no harm. It needs systemd and python3.
set -eu
cd "$(dirname "$0")/.."
# Built as the ordinary user, so only the test program itself runs as root.
bin=$(cargo test --locked -p kh-hostd --test deliver --no-run --message-format=json |
	jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable')
sudo env KH_TEST_ROOT=1 KH_TEST_SYSTEMD=1 "$bin" --exact the_machines_own_systemd_is_understood --nocapture
