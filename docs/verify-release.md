# Verifying a release

Every release is built by GitHub Actions from a commit on `main`, and everything in it is signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing. There is no signing key to steal: the
signature says "this exact file was produced by `release.yml` on `main` in `keyxmakerx/keyholder`", and the signing
event is in the public Sigstore transparency log.

Check before you run anything. Set the version once:

```sh
VERSION=0.1.0   # the release you are installing
IDENTITY="https://github.com/keyxmakerx/keyholder/.github/workflows/release.yml@refs/heads/main"
ISSUER="https://token.actions.githubusercontent.com"
```

## The server image

Take the digest from the release notes and use it everywhere. To follow `latest` instead, see below.

```sh
IMAGE=ghcr.io/keyxmakerx/keyholder@sha256:<digest from the release notes>

cosign verify "$IMAGE" --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER"
cosign verify-attestation "$IMAGE" --type cyclonedx \
  --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$ISSUER" > /dev/null
```

The second command checks the signed SBOM. Put the same `IMAGE` value in your compose file's `image:` line. You update
by reading the release notes, verifying the new digest, and changing that line yourself.

### Following `latest`

`ghcr.io/keyxmakerx/keyholder:latest` is the newest release, betas included. It moves only after the release is signed
and published, and it is the same digest as in that release's notes. Use it if a Docker manager such as Arcane should
show you when there is an update: those tools compare what a tag points at, so with a pinned digest they never show one.

Put it in the `image:` line of `keyholder`, `broker` and `watcher`, without `pull_policy: never`. Then:

- **Leave automatic updates off** for these containers, in Arcane, Watchtower or any other tool. Otherwise a bad release
  installs itself on the machine that guards your keys.
- **Read the release notes before you press update.** Some releases need a step first.
- To verify it before you run it, pull it without starting it. This prints the `IMAGE` for the commands above:
  `docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/keyxmakerx/keyholder:latest`
- To stay on a release or go back to an image you had, pin its digest.

What you give up: whoever can push to this image's registry can change what `latest` means. A pinned digest can't change.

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
  release workflow on `main`.
- It does not tell you the code is good. A malicious change that passes review is signed like any other. The
  [threat model](threat-model.md) lists this as attacker A6; review, `cargo deny` and `cargo audit` are the
  other controls.
- Binaries are not signed with Apple or Microsoft developer certificates. macOS Gatekeeper and Windows
  SmartScreen may warn. Verify with cosign instead of clicking through, then clear the quarantine flag yourself
  (`xattr -d com.apple.quarantine kh`).
