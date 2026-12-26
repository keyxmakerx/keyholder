#!/usr/bin/env bash
# kh-testkit carries a software passkey. It must never be a normal or build dependency of a shipped
# binary (kh-server, kh-cli, kh-broker, kh-watcher, kh-hostd, kh-hostd-net), or it would be an approval bypass. Dev-dependencies are fine.
set -euo pipefail
pkgs=(-p kh-server -p kh-cli -p kh-broker -p kh-watcher -p kh-hostd -p kh-hostd-net)
# Whole trees first: a pipe into grep -q could kill cargo tree with SIGPIPE and, under pipefail,
# turn a match into a miss.
full=$(cargo tree --locked "${pkgs[@]}" --prefix none)
shipped=$(cargo tree --locked "${pkgs[@]}" -e normal,build --prefix none)
# The check must be able to see kh-testkit at all: with dev-dependencies it is in the graph.
if ! grep -q '^kh-testkit ' <<<"$full"; then
  echo "check-no-testkit: kh-testkit is not in the full graph, so the check below proves nothing" >&2
  exit 1
fi
if grep -q '^kh-testkit ' <<<"$shipped"; then
  echo "check-no-testkit: kh-testkit is a normal or build dependency of a shipped binary" >&2
  cargo tree --locked "${pkgs[@]}" -e normal,build -i kh-testkit >&2 || true
  exit 1
fi
echo "ok   kh-testkit is a dev-dependency only"
