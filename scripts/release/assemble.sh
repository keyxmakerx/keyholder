#!/usr/bin/env bash
# Gather the per-target outputs of package.sh into the release's asset set.
#
#   scripts/release/assemble.sh <in-dir> <out-dir>
#
# <in-dir> holds one sub-directory per target (each the <out-dir> of a package.sh run). <out-dir> gets:
#   kh-<version>-<target>.tar.gz / .zip   every archive
#   kh-hostd-<version>-<target>.tar.gz    the root helper, one for each Linux target
#   clients.json                          {"clients":[{version,target,sha256}]}, the shape of
#                                         `clients` in GET /api/v1/client; the sha256 is of the raw kh binary
#   SHA256SUMS                            sha256sum format, over every archive and clients.json
set -euo pipefail

in="${1:?usage: assemble.sh <in-dir> <out-dir>}"
out="${2:?usage: assemble.sh <in-dir> <out-dir>}"
mkdir -p "$out"

shopt -s nullglob
archives=("$in"/*/kh-[0-9]*.tar.gz "$in"/*/kh-[0-9]*.zip)
helpers=("$in"/*/kh-hostd-*.tar.gz)
tsvs=("$in"/*/binaries.tsv)
if [ "${#archives[@]}" -ne "${#tsvs[@]}" ] || [ "${#archives[@]}" -eq 0 ]; then
  echo "error: ${#archives[@]} archives but ${#tsvs[@]} binaries.tsv files" >&2
  exit 1
fi
linux=("$in"/*/keyholder)
if [ "${#helpers[@]}" -ne "${#linux[@]}" ]; then
  echo "error: ${#helpers[@]} root helper archives for ${#linux[@]} Linux targets" >&2
  exit 1
fi
cp "${archives[@]}" "${helpers[@]}" "$out/"

cat "${tsvs[@]}" | LC_ALL=C sort -k3,3 \
  | jq -R -s '{clients: [split("\n")[] | select(length > 0) | split("\t")
      | {version: .[1], target: .[2], sha256: .[3]}]}' > "$out/clients.json"

# Every hash must look like the API says it does, and there must be exactly one version.
jq -e '(.clients | length > 0)
       and (.clients | all(.sha256 | test("^[0-9a-f]{64}$")))
       and ([.clients[].version] | unique | length == 1)' "$out/clients.json" > /dev/null

# Archives and clients.json, in a fixed order.
(cd "$out" && LC_ALL=C sha256sum clients.json kh-* > SHA256SUMS)
cat "$out/SHA256SUMS"
