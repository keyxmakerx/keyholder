#!/usr/bin/env bash
# Points the `latest` tag of an image at a release that is already in the registry, and checks that it got there.
# Nothing is built or changed: `latest` gets the release's own digest, so its signature and SBOM hold for it too.
#
#   scripts/release/latest.sh <image> sha256:<digest>
set -euo pipefail

image="${1:?usage: latest.sh <image> sha256:<digest>}"
digest="${2:?usage: latest.sh <image> sha256:<digest>}"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "error: not a digest: $digest" >&2; exit 1; }

docker buildx imagetools create --tag "$image:latest" "$image@$digest"
now="$(docker buildx imagetools inspect "$image:latest" --format '{{.Manifest.Digest}}')"
[ "$now" = "$digest" ] || { echo "error: $image:latest is $now, not $digest" >&2; exit 1; }
echo "$image:latest is $digest"
