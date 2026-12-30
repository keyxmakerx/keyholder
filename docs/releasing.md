# Releasing

For maintainers. Readers who only want to install a release want [verify-release.md](verify-release.md).

## What a release is

`.github/workflows/release.yml` runs when a commit on `main` carries a workspace version that has no tag yet, or when
a tag `vX.Y.Z` (or `vX.Y.Z-rc.1`) is pushed. Nothing else publishes: no other branch, pull request or manual run can
push an image or create a release. (`latest.yml` can point `latest` at a release that is already out.) It then:

1. **verify tag**: the tag must equal the workspace version in `Cargo.toml`, and its commit must be on `main`.
2. **build**: `kh` for Linux (x86_64 and aarch64, static musl), macOS (Apple silicon and Intel) and Windows
   (x86_64, static CRT); also the `keyholder` server and `keyholder-broker` for the two Linux targets. `--locked`, paths remapped, archive
   order and times fixed, so the same commit packs to the same archive. Linux builds fail if the binary is not
   static.
3. **assemble**: archives, `SHA256SUMS`, and `clients.json` (the SHA-256 of each raw `kh` binary, in the shape of
   `clients` in `GET /api/v1/client`).
4. **image**: a distroless, non-root image for linux/amd64 and linux/arm64 pushed to
   `ghcr.io/keyxmakerx/keyholder:<version>`, signed by digest with cosign keyless, with its CycloneDX SBOM
   attached as a signed attestation.
5. **publish**: SBOMs for the image and for the sources, a Sigstore bundle for every asset, then the GitHub release
   with the image digest in the notes. When `docs/release-notes/v<version>.md` exists, it opens the notes.
6. **move latest**: `ghcr.io/keyxmakerx/keyholder:latest` now points at the same digest. Betas move it too.

`release-check.yml` builds the same pieces on pull requests that touch the release files, and checks that the
archive is reproducible and that the image runs as 65532 on a read-only filesystem. It publishes nothing.

## How the server learns the client hashes

`clients.json` is copied into the image at `/usr/share/keyholder/clients.json` (`KEYHOLDER_CLIENTS_FILE`). The server
reads it and serves `{server_version, enforce, clients}` from `GET /api/v1/client`; `enforce` is the owner's setting.
A server therefore accepts exactly the `kh` builds of its own release. A newer `kh` against an older server needs
the owner to upgrade the server first, or to leave enforcement off.

## The owner's approval in GitHub

The `image` job runs in the GitHub environment `release`, which needs the owner's approval. Builds and checks run
first; then the run waits, and nothing is pushed or published until the owner approves it on the run's page
(Actions, the run, "Review deployments"). `publish` needs `image`, so it waits too.

The environment is set in the repository's settings, under Environments: `release`, with the owner as required
reviewer, "Allow administrators to bypass configured protection rules" turned off, and deployments limited to the
`main` branch. "Prevent self-review" stays off, because merges run under the owner's own account. No session working
for the project approves a waiting release, even where its access would allow it.

## Cutting a release

The release decision is the merge of a version bump, and it is made only after the owner has approved publishing.

1. Open a pull request that bumps `version` in `[workspace.package]` (and every `version = ` of a path dependency,
   then `cargo update -w` here and in `fuzz/`). Write what changed for users in `docs/release-notes/v<version>.md`.
   The Director approves it only after the owner approved this release.
2. Merge it. On main, `release.yml` sees a version with no tag, builds and signs everything, and creates the tag
   `v<version>` on that commit together with the GitHub release. Every later commit finds the tag and does nothing.
   Pushing the tag by hand (`git tag vX.Y.Z <commit on main> && git push origin vX.Y.Z`) still works too.
3. Watch the run. If a job fails before `image`, nothing is public: fix on `main`; the next commit on main tries
   again. If it fails after `image`, the image is already in ghcr; do not reuse the version, bump to the next one.
4. Verify the result yourself with [verify-release.md](verify-release.md) on a clean machine.

## Moving `latest` by hand

Run the workflow "Point latest at a release" (`latest.yml`) from `main` with a published version, for example to take
`latest` back from a bad release. It checks that the release exists and that its image was signed by `release.yml`, waits
for the owner's approval like a release does, then moves the tag. It builds nothing.

## One-time setup the repository owner does

- Make the ghcr package `keyholder` public after the first push, and link it to this repository so the workflow's
  `GITHUB_TOKEN` can keep pushing.
- Allow the repository's Actions to create releases (Settings, Actions, General, workflow permissions can stay
  read-only: the jobs ask for what they need).

## Pins to refresh by hand

- Third-party actions are pinned by commit with the tag in a comment. Update them in a pull request, one at a time.
- The base image in `deploy/Dockerfile` is pinned by digest (`gcr.io/distroless/static-debian12:nonroot`). Update
  the digest in the pull request that wants a newer base, and say why.
- No dependency updates itself, on purpose. Do not add Dependabot auto-merge.
