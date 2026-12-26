# The watcher with Claude Code next to it, for "Claude Code on this server" (see "The AI review" in deploy/README.md).
# Keyholder publishes no image with Claude Code in it: you build this one yourself, and get Claude Code from Anthropic,
# under its own terms.
#
#   CLAUDE_CODE_VERSION=<version> \
#     docker compose -f deploy/compose.yaml -f deploy/claude-code/compose.yaml --profile watcher build watcher

# The Keyholder image that you run, by digest if it is a release. It gives the watcher itself.
ARG KEYHOLDER=keyholder:local
FROM ${KEYHOLDER} AS keyholder

FROM debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# Anthropic's signing key, from https://code.claude.com/docs/en/setup. The build stops if the key that it gets is
# another one, or more than one. apt checks each package with it.
ARG CLAUDE_SIGNER=31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
# The version of Claude Code. There is no default, so that nobody gets another one without choosing it. Without it the
# build stops, and lists the versions there are.
ARG CLAUDE_CODE_VERSION=
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl gpg; \
    curl -fsSL --proto '=https' -o /etc/apt/keyrings/claude-code.asc https://downloads.claude.ai/keys/claude-code.asc; \
    found="$(gpg --show-keys --with-colons /etc/apt/keyrings/claude-code.asc | awk -F: '$1 == "pub" { p = 1 } $1 == "fpr" && p { print $10; p = 0 }')"; \
    [ "$found" = "$CLAUDE_SIGNER" ] || { echo "unexpected signing key: $found" >&2; exit 1; }; \
    echo 'deb [signed-by=/etc/apt/keyrings/claude-code.asc] https://downloads.claude.ai/claude-code/apt/stable stable main' \
      > /etc/apt/sources.list.d/claude-code.list; \
    apt-get update; \
    there="$(apt-cache madison claude-code | awk '{ print $3 }' | head -n 10 | paste -sd ' ')"; \
    [ -n "$CLAUDE_CODE_VERSION" ] || { echo "Set CLAUDE_CODE_VERSION to one of these versions: $there" >&2; exit 1; }; \
    apt-get install -y --no-install-recommends "claude-code=$CLAUDE_CODE_VERSION" \
      || { echo "No Claude Code $CLAUDE_CODE_VERSION. There are these versions: $there" >&2; exit 1; }; \
    echo "Installed Claude Code $(dpkg-query -W -f '${Version}' claude-code)"; \
    apt-get purge -y --auto-remove curl gpg; \
    rm -rf /var/lib/apt/lists/*; \
    install -d -m 0700 -o 65531 -g 65531 /claude /watcher
COPY --from=keyholder --chmod=0555 /usr/local/bin/keyholder-watcher /usr/local/bin/keyholder-watcher
USER 65531:65531
ENV HOME=/claude \
    CLAUDE_CONFIG_DIR=/claude \
    DISABLE_UPDATES=1 \
    KEYHOLDER_WATCHER_CLAUDE=/usr/bin/claude \
    KEYHOLDER_WATCHER_CLAUDE_DIR=/claude
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/keyholder-watcher"]
