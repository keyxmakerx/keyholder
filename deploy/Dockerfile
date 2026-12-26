# The Keyholder image: the server, with the broker and the watcher as programs of their own. It packages binaries that the release workflow already built; it compiles nothing.
#
# Build context layout (the release workflow and release-check.yml make it):
#   linux/<arch>/keyholder          the static musl server, for amd64 and arm64
#   linux/<arch>/keyholder-broker   the static musl broker
#   linux/<arch>/keyholder-watcher  the static musl watcher
#   clients.json                    the SHA-256 of every kh build of this release (see docs/releasing.md)
#
#   docker buildx build -f deploy/Dockerfile --platform linux/amd64,linux/arm64 <context>

# distroless static, Debian 12, pinned by digest. Bump it by hand and say so in the pull request.
ARG DISTROLESS=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG DISTROLESS_DEBUG=gcr.io/distroless/static-debian12:debug-nonroot@sha256:d5563cc7f2f44313f332e91138cc8c6a158899afeeeab2fce3b0f9ccdb3cf9ee

# distroless has no shell, so a throwaway stage makes the empty data directory, and the directory for
# clients.json. That one must exist before the COPY below: `COPY --chmod` gives the mode to any parent
# directory it creates too, and a 0444 directory cannot be entered, so the server could not read the file.
FROM ${DISTROLESS_DEBUG} AS prep
USER 0
SHELL ["/busybox/sh", "-c"]
RUN mkdir -p /data /snapshots /keyholder-share /broker /watcher-desk && chmod 0555 /keyholder-share
# Folders that only their owner may enter. Each is copied as part of the folder it is in: COPY doesn't keep the mode of
# the folder that it is given, and older versions of BuildKit don't set it with --chmod either.
RUN mkdir -p /private/server/keyholder-secrets /private/watcher/watcher \
    && chmod 0700 /private/server/keyholder-secrets /private/watcher/watcher

FROM ${DISTROLESS}
ARG TARGETARCH
ARG VERSION=unknown
ARG REVISION=unknown
LABEL org.opencontainers.image.title="keyholder" \
      org.opencontainers.image.description="Keyholder server: approval desk in front of OpenBao" \
      org.opencontainers.image.source="https://github.com/keyxmakerx/keyholder" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=prep --chown=65532:65532 /data /data
# The snapshot folder (KEYHOLDER_SNAPSHOT_DIR in compose). It must exist in the image, owned by 65532: a new named
# volume copies the ownership of the path it is mounted on, and is root's otherwise, so snapshots could not be written.
COPY --from=prep --chown=65532:65532 /snapshots /snapshots
# The vault token folder (KEYHOLDER_SECRETS_DIR in compose), for the same reason. The setup wizard writes the tokens
# there; nobody else needs to read it.
COPY --from=prep --chown=65532:65532 /private/server/ /run/
# The folder of the socket the broker asks on. The server owns it; the broker's container mounts it read-only.
COPY --from=prep --chown=65532:65532 /broker /run/keyholder-broker
# The same for the watcher, and its folder for the AI service's key, which only the watcher may read.
COPY --from=prep --chown=65532:65532 /watcher-desk /run/keyholder-watcher
COPY --from=prep --chown=65531:65531 /private/watcher/ /
COPY --from=prep /keyholder-share /usr/share/keyholder
COPY --chmod=0555 linux/${TARGETARCH}/keyholder /usr/local/bin/keyholder
# Run by the broker service with its own entrypoint, as another user (65533). See deploy/compose.yaml.
COPY --chmod=0555 linux/${TARGETARCH}/keyholder-broker /usr/local/bin/keyholder-broker
# Run by the watcher service, as a third user (65531).
COPY --chmod=0555 linux/${TARGETARCH}/keyholder-watcher /usr/local/bin/keyholder-watcher
COPY --chmod=0444 clients.json /usr/share/keyholder/clients.json

# 65532 is distroless's `nonroot`. The image needs no writable path except /data and the volumes, so it runs with a read-only
# root filesystem (compose: read_only: true).
USER 65532:65532
ENV KEYHOLDER_DATA_DIR=/data \
    KEYHOLDER_CLIENTS_FILE=/usr/share/keyholder/clients.json
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/keyholder"]
