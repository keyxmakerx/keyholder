#!/bin/sh
# Sets this machine's own SSH server up for a visit, opens and ends one, and takes everything back, while an owner stays
# logged in. It changes /etc/ssh/sshd_config.d for that time and makes and removes accounts, so use a machine where that
# does no harm. It needs systemd and a running ssh.service.
set -eu
cd "$(dirname "$0")/.."
# Built as the ordinary user, so only the test program itself runs as root.
cargo build --locked -p kh-hostd
bin=$(cargo test --locked -p kh-hostd --test ssh --no-run --message-format=json |
	jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable')
sudo env KH_TEST_ROOT=1 KH_TEST_SYSTEMD=1 "$bin" --exact a_visit_on_the_machines_own_server --nocapture
