# 0001: Per-key loan tokens without policy writes

- Status: proposed
- Date: 2026-12-19
- Verified on: OpenBao 2.7.1 (dev server, and Raft with TLS from `deploy/compose.yaml`); HashiCorp Vault 1.21.4 and
  2.2.2 (dev servers). CI repeats this on every pull request (`tests/vault-probe/run.sh`).

## Context

The spec asks for each loan's token to read exactly one key (spec 4.3). It suggested letting Keyholder write
`kh-loan-*` policies "under a fixed template". The design review warned that OpenBao restricts policy writes
by name only, not by content, so that delegation would equal root. It also warned that every request made with a
token counts against its number of uses.

Both warnings were tested, and an alternative that needs no policy writes was found and tested.

## Findings

Run with [`probe.sh`](../../tests/vault-probe/probe.sh) against `bao server -dev`.

| Test | Result |
| --- | --- |
| A token allowed to write `sys/policies/acl/kh-loan-*` writes `kh-loan-evil` with `path "*"` and sudo, then mints a token with it through a role limited to `kh-loan-*` | the minted token reads every secret, writes new policies and lists audit devices: **root, as the review said** |
| Uses counted on a token with `num_uses = 5` | a denied read, a read of a missing path, and a denied `lookup-self` each use one: **every request counts** |
| Looking a token up by accessor with a different token | does not use any of the loan token's uses |
| A token whose last use is spent | is revoked by the vault; its accessor becomes invalid |
| A token role with no `token_type`, asked for `type=batch` | mints a batch token: no accessor, so it cannot be revoked by take-back or Shut it all down |
| The same role with `token_type=service`, asked for `type=batch` | quietly mints a service token |
| Entity alias names | are matched case-insensitively: a loan for `K_A` binds to the entity of `k_a` and reads `kv/data/kh/k_a` |
| The KV v2 read path with `?version=1` | serves values from before a rotation, unless the policy denies the `version` parameter |
| A policy attached to a key's entity in the identity store | is inherited by every loan token for that key |
| `num_uses = 0` through the role | is accepted and means unlimited; the role caps TTL but not uses |

## Decision

The owner's setup script creates, once, with an admin token that Keyholder never sees:

```hcl
# Policy kh-loan-read: the only policy a loan token ever carries.
path "kv/data/kh/{{identity.entity.aliases.<token auth accessor>.name}}" {
  capabilities      = ["read"]
  denied_parameters = { "version" = [] }   # no reads of pre-rotation values
}
```

```sh
bao write auth/token/roles/kh-loan \
  allowed_policies=kh-loan-read disallowed_policies=root,default \
  allowed_entity_aliases='k_*' token_type=service orphan=true renewable=false \
  token_no_default_policy=true token_explicit_max_ttl=24h
```

The `kv` mount keeps one version per key (`kv/config max_versions=1`).

Keyholder's own policy can only write keys, mint loans through that role, and look up or revoke by accessor:

```hcl
path "auth/token/create/kh-loan"   { capabilities = ["update"] }
path "auth/token/lookup-accessor"  { capabilities = ["update"] }
path "auth/token/revoke-accessor"  { capabilities = ["update"] }
path "kv/data/kh/*"                { capabilities = ["create", "update"] }
path "kv/metadata/kh/*"            { capabilities = ["delete", "list"] }
```

Key ids are `k_` followed by a lower-case ULID, for example `k_01jfz3…`. Keyholder refuses any other id before it
calls the vault, because alias names are case-insensitive and because the fail-closed handling of `*` and `/`
below is observed behaviour, not documented.

A loan for key `k_01jfz3…` is minted with `entity_alias = "k_01jfz3…"`, the approved `num_uses` and `ttl`, and the
loan id in `meta`. The policy template resolves to that one key's path.

Verified:

- Keyholder's token cannot read a value, cannot write a policy, and cannot ask the role for `root` or for an alias
  outside `k_*`.
- The loan token reads its own key and gets 403 on any other.
- An alias containing `*` or `/` gets a token, but OpenBao refuses to build its ACL, so every request with it is
  forbidden.
- A request for a batch token gets a service token, and old versions are refused.
- Revoke by accessor ends access at once.

## HashiCorp Vault

Every probe and every `kh-vault` integration test gives the same result on Vault 1.21.4 and 2.2.2 as on OpenBao,
with one exception: **Vault 1.21 treats a `*` that reaches the path through the template as a glob.** A loan
minted there with the alias `k_*` reads every key under `kv/data/kh/`. Vault 2.2 and OpenBao refuse it. The role's
`allowed_entity_aliases = k_*` admits that alias, so on Vault 1.21 the strict key id check in Keyholder is the
only thing between a bad alias and every key. `kh-vault` parses key ids before any vault call, and `probe.sh`
reports the case as known on 1.21 (`KH_PROBE_ALIAS_GLOB_KNOWN=1`) so a regression elsewhere still fails.

A policy attached to a key's entity shows up in the minted token's `policies` as well as its
`identity_policies`, so the check after unwrapping catches it on all three servers.

## Keyholder's other vault needs

The lending policy above is not all Keyholder needs. These go in separate policies so the blast radius stays
visible:

| Need | Path | Note |
| --- | --- | --- |
| health and `/readyz` token TTL | `auth/token/lookup-self`, `auth/token/renew-self` | Keyholder's own token is periodic |
| Shut it all down | `sys/seal` with `sudo` | acceptable only because the instance is dedicated |
| drift check | read on `sys/policies/acl/kh-*`, `auth/token/roles/kh-loan`, `sys/mounts`, `sys/auth`, `sys/audit` (needs `sudo`), `identity/entity/id/*` | a separate read-only observer token, not Keyholder's lending token |

## Consequences

- One use is exactly one HTTP request with the loan token. Keyholder must never use a loan token for anything but
  the read: verification after minting uses `lookup-accessor` with Keyholder's own token.
- Keyholder can still mint a loan for any key under `kv/data/kh/`. That is the bounded blast radius of a stolen
  Keyholder token, and the threat model says so. Nothing that must not be lent may live under that prefix, which
  includes issuer admin credentials.
- Every minted token must be checked by accessor right after minting: type `service`, the single policy
  `kh-loan-read`, orphan, not renewable, the approved uses and TTL, and an entity with no policies or groups.
  Any difference means revoke and mark the loan lost.
- The role cannot cap uses, so a stolen Keyholder token can mint unlimited-use loans for up to 24 hours.
  Detection is the control: the audit match flags every `auth/token/create/kh-loan` in the vault audit log that has
  no matching approval in Keyholder, not only unmatched reads.
- Each key gets an entity in OpenBao's identity store the first time it is lent. Keyholder gets no identity write
  or delete rights. Leftover entities are harmless as long as key ids are never reused, and the drift check
  confirms that no `k_` entity has policies or groups.
- Keyholder can overwrite any value under `kv/data/kh/`, and `revoke-accessor` works on any token in the vault.
  Both are reasons for the dedicated instance, and tampering is listed in the threat model.
- The templated policy text contains the token auth mount's accessor, which differs per install. The setup script
  and the drift check compute it.
- `tests/vault-probe/probe.sh` runs in CI against every supported OpenBao version, so a change in any of the
  behaviours above fails the build.
- The drift check compares `kh-loan-read`, the `kh-loan` role and Keyholder's policy with these exact texts.
