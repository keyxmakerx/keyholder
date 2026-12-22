# Verifying a release

Every release is built by GitHub Actions from a tag on `main`, and everything in it is signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing. There is no signing key to steal: the
signature says "this exact file was produced by `release.yml` in `keyxmakerx/keyholder` for tag `vX.Y.Z`", and
the signing event is in the public Sigstore transparency log.

Check before you run anything. Set the version once:

```sh
VERSION=0.1.0   # the release you are installing
IDENTITY="https://github.com/keyxmakerx/keyholder/.github/workflows/release.yml@refs/tags/v${VERSION}"
ISSUER="https://token.actions.githubusercontent.com"
```

## The server image

Take the digest from the release notes, not from a tag. Use it everywhere.

```sh
IMAGE=ghcr.io/keyxmakerx/keyholder@sha256:<digest from the release notes>

cosign verify "$IMAGE" --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" > /dev/null
```

The second command checks the signed SBOM. Put the same `IMAGE` value in your compose file's `image:` line. Do not
write `:latest` or any other moving tag, and do not run Watchtower or any other tool that updates images by
itself. You update by reading the release notes, verifying the new digest, and changing that line yourself.

## The kh client

Download the archive for your system, plus `SHA256SUMS`, `clients.json` and the `.sigstore.json` bundles, from the
release page.

| System | Archive |
| --- | --- |
| Linux, Intel or AMD | `kh-${VERSION}-x86_64-unknown-linux-musl.tar.gz` |
| Linux, ARM64 | `kh-${VERSION}-aarch64-unknown-linux-musl.tar.gz` |
| macOS, Apple silicon | `kh-${VERSION}-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `kh-${VERSION}-x86_64-apple-darwin.tar.gz` |
| Windows | `kh-${VERSION}-x86_64-pc-windows-msvc.zip` |

The root helper for Linux machines is `kh-hostd-${VERSION}-x86_64-unknown-linux-musl.tar.gz`, or `-aarch64-`. Check
it the same way, then follow [root-helper.md](root-helper.md).

```sh
# 1. The list of hashes is signed by the release workflow.
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"

# 2. Your archive matches the list. (macOS: shasum -a 256 -c. Windows: compare Get-FileHash by eye.)
sha256sum --check --ignore-missing SHA256SUMS

# 3. Unpack it.
tar -xzf "kh-${VERSION}-x86_64-unknown-linux-musl.tar.gz"
```

Each archive also has its own bundle, so `cosign verify-blob <archive> --bundle <archive>.sigstore.json …` works
without `SHA256SUMS`.

`clients.json` holds the SHA-256 of each unpacked `kh` binary. The server image carries the same list and serves
it at `GET /api/v1/client`. Since 0.2.0 `kh` receives no value, so it no longer checks its
own hash against the list; the signature check above is what tells you a binary is genuine.

## What this protects against, and what it does not

- It catches a changed archive, image or checksum list, and a build that did not come from this repository's
  release workflow for this tag.
- It does not tell you the code is good. A malicious change that passes review is signed like any other. The
  [threat model](threat-model.md) lists this as attacker A6; review, `cargo deny` and `cargo audit` are the
  other controls.
- Binaries are not signed with Apple or Microsoft developer certificates. macOS Gatekeeper and Windows
  SmartScreen may warn. Verify with cosign instead of clicking through, then clear the quarantine flag yourself
  (`xattr -d com.apple.quarantine kh`).
