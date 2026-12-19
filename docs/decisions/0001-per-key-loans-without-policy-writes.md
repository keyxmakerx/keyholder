# 0001: Per-key loan tokens without policy writes

- Status: proposed
- Date: 2026-12-19
- Verified on: OpenBao 2.7.1, dev server, built from source. Not yet verified on HashiCorp Vault.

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

## Decision

The owner's setup script creates, once, with an admin token that Keyholder never sees:

```hcl
# Policy kh-loan-read: the only policy a loan token ever carries.
path "kv/data/kh/{{identity.entity.aliases.<token auth accessor>.name}}" {
  capabilities = ["read"]
}
```

```sh
bao write auth/token/roles/kh-loan \
  allowed_policies=kh-loan-read disallowed_policies=root,default \
  allowed_entity_aliases='k_*' orphan=true renewable=false \
  token_no_default_policy=true token_explicit_max_ttl=24h
```

Keyholder's own policy can only write keys, mint loans through that role, and look up or revoke by accessor:

```hcl
path "auth/token/create/kh-loan"   { capabilities = ["update"] }
path "auth/token/lookup-accessor"  { capabilities = ["update"] }
path "auth/token/revoke-accessor"  { capabilities = ["update"] }
path "kv/data/kh/*"                { capabilities = ["create", "update"] }
path "kv/metadata/kh/*"            { capabilities = ["delete", "list"] }
```

A loan for key `k_01J…` is minted with `entity_alias = "k_01J…"`, the approved `num_uses` and `ttl`, and the
loan id in `meta`. The policy template resolves to that one key's path.

Verified:

- Keyholder's token cannot read a value, cannot write a policy, and cannot ask the role for `root` or for an alias
  outside `k_*`.
- The loan token reads its own key and gets 403 on any other.
- An alias containing `*` or `/` gets a token, but OpenBao refuses to build its ACL, so every request with it is
  forbidden. Keyholder must still validate key ids strictly (`k_` plus a ULID) and refuse anything else.
- Revoke by accessor ends access at once.

## Consequences

- One use is exactly one HTTP request with the loan token. Keyholder must never use a loan token for anything but
  the read: verification after minting uses `lookup-accessor` with Keyholder's own token.
- Keyholder can still mint a loan for any key under `kv/data/kh/`. That is the bounded blast radius of a stolen
  Keyholder token, and the threat model says so. Nothing that must not be lent may live under that prefix, which
  includes issuer admin credentials.
- Each key gets an entity in OpenBao's identity store the first time it is lent. Deleting a key should delete its
  entity.
- The drift check compares `kh-loan-read`, the `kh-loan` role and Keyholder's policy with these exact texts.
