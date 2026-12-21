# Threat model

This page says who Keyholder defends against, what each control stops, and what it does not. Every design
change that touches secrets, tokens, approvals or logs must keep this page true, or change it in the same pull
request.

It folds in the findings of the design review of 2026-12-19, and the OpenBao behaviour verified in
[decision 0001](decisions/0001-per-key-loans-without-policy-writes.md).

## What is being protected

| Asset | Where it lives |
| --- | --- |
| Secret values | OpenBao KV, under one prefix that only loan tokens can read |
| Keyholder's own vault token | a file mounted outside `/data` |
| Loan tokens | one encrypted file per loan in `/data`; the database holds only the accessor |
| Agent bearer tokens (`kh_…`) | on the agent's host; Keyholder stores only a hash |
| Approver passkeys | the approver's authenticator; Keyholder stores public keys |
| The record of what happened | OpenBao's audit log, and Keyholder's hash-chained event log |

## Who the attackers are

| Attacker | Can do | In scope |
| --- | --- | --- |
| **A1. A hijacked, confused or careless agent** | anything its host and its `kh_` token allow; write any text Keyholder shows | yes, the main one |
| **A2. Other software on the agent's host** | copy the agent's `kh_` token and anything a loaned command received | yes |
| **A3. Someone on the private network** | reach the UI and API, replay or forge requests | yes |
| **A4. Someone who reads a backup, a log stack or the data directory** | read files at rest | yes |
| **A5. Someone who runs code inside the Keyholder process** | use Keyholder's vault token | partly: the blast radius is bounded, not removed |
| **A6. A malicious update or dependency** | ship code to every install | yes, through signed releases and review |
| Root on the Keyholder or vault host, or a compromised approver device | everything | no |

## Exposure tiers

How much a loan gives away depends on the kind of credential. Every key and every loan shows its tier, and the
approval card states it before anything else.

| Tier | How the agent uses it | What a hijacked agent gets |
| --- | --- | --- |
| **Brokered** | Keyholder or a proxy beside it adds the credential to the outbound request | use of the service while the loan lasts, never the value |
| **Minted** | an issuer creates a short-lived, narrow credential for this loan | a credential that dies at take-back or expiry |
| **Exposed** | `kh run` or `kh get` with a static value | the value, until it is rotated |

The first usable release ships Exposed loans with per-key scope, then Minted loans through OpenBao's own
engines. Brokered is the goal for 1.0 (decided 2026-12-19).

## Controls, and what they do not stop

| Control | Stops | Does not stop |
| --- | --- | --- |
| Ceiling checked on the server before a request reaches a person | A1 asking for more than it may ever have, even with a careless approver | a request inside the ceiling |
| Loan tokens scoped to one key path, with a fixed TTL and number of uses, issued by the vault | A1 and A5 reading other keys with a loan token; reading after expiry, take-back or the last use | anything done with a value already read |
| Keyholder's vault token cannot read values or write policies | A4 or A5 reading values directly; A5 widening a loan policy | A5 minting a loan for any lendable key and reading it, overwriting values, or revoking other tokens (bounded to the dedicated instance) |
| Refusing HashiCorp Vault 1.x unless `allow_weak_vault` is set; strict lower-case key ids before any vault call | A1 or A5 getting a loan whose alias globs to every key (Vault 1.21 treats `*` in a templated path as a glob) | an owner who turns on `allow_weak_vault`, leaving the key id check as the only guard |
| Hourly drift check with a separate read-only observer token; drift halts lending and reading until a person acknowledges it with a passkey, and the next check halts again if it is still there | A5 or a careless admin widening the loan policy, the `kh-loan` role, a key's entity or the audit devices without anyone noticing | a change made and undone between two checks (the vault audit log still shows it); an owner who runs without the observer token, which the Now page warns about |
| Unsealing from the Now page: one unseal key per passkey step-up, which signs the vault address and the unseal progress; the key is sent once to `sys/unseal` and never stored, logged or put in an event; five refused keys in 15 minutes stop the form | A3 unsealing with a stolen session; a key landing in `/data`, events or logs; guessing keys through the form | an owner's unseal keys stolen from wherever they keep the sheet; anyone with the vault's own API, which needs no Keyholder at all |
| Vault setup from the wizard: Keyholder holds root once, at init, in memory only. Its first call trades the init root token for an orphan root token that lives at most 15 minutes and cannot be renewed, then revokes the init token and confirms the revoke; the layout, the three token mints and any retry use the short token, which is revoked and the revoke confirmed before done (or on Stop). Only a setup session with no owner yet can start it, and only on a vault that is not initialised. The unseal keys stay in memory, never stored, logged or put in an event, until the owner types back one picked at random (checked against its SHA-256 in constant time); then they are dropped and the server restarts | A4 finding root or an unseal key in `/data`, the secrets folder, events or logs; a crash or an abandoned tab leaving a root token that lives forever; A3 initialising the vault without the setup code; a vault that can never be unsealed because the sheet was never saved | A5 already inside the process during those minutes, which gets root; a crash in the first call, between init and the trade, which leaves the init root token valid until it is revoked with a new root token; a person who saves the sheet and later loses it |
| Audit match on loan creation and reads | A5 minting or reading quietly: every `kh-loan` token created without a matching approval is flagged | A5 that also controls the log stack |
| Passkey step-up, with the WebAuthn challenge bound to a hash of the exact terms | A3 approving with a stolen session; an XSS or session bug changing the terms; anyone denying an approval later | an approver who approves a bad request |
| Server-known facts first on the approval card, the agent's reason last and labelled | the agent's wording hiding what is being lent | an approver who does not read |
| `kh_` tokens hashed at rest; each lasts at most 90 days, works from one address, and is replaced with a passkey or revoked in one click; use from any other address is refused, recorded and alerted | A4 reusing a token from a backup; A2 using a copied token from another machine, or after it expired or was replaced | A2 on the same machine, or on another machine that can take the bound address on the network or sits behind the same NAT; a thief who uses an unbound token before its own machine does, within the hour (the real agent is then refused and the owner alerted) |
| Use recorded before the read; one read uses one vault use | silent extra reads | reads by a holder of an already-read value |
| Hash-chained event log with an outside anchor; OpenBao audit shipped off the host directly | quiet edits to Keyholder's history | A5 not writing events; the vault audit log is the independent trail |
| Token files encrypted with a key derived from Keyholder's token, which is not in `/data` | A4 reading loan tokens from a copy of `/data` | A4 holding both `/data` and the token file |
| Strict CSP, CSRF tokens, `SameSite=Strict`, origin checks; the API ignores cookies | A3 cross-site attacks | an attacker with the approver's unlocked device |
| Text from agents is bounded, single-line, and refused if it holds control, zero-width or direction characters | A1 spoofing the interface with crafted text | persuasive but plain text |
| Canaries and flood brakes pause the identity and alert | A1 probing or flooding | A1 causing an outage on purpose; that is accepted, because it fails closed |
| Signed releases, SBOM, `cargo deny`, `cargo audit`, digest pinning in the docs | A6 tampering after release | a malicious change that passes review |

## Rules that follow from this

1. Agents never run on the Keyholder host or the vault host. The setup wizard warns if an agent connects from
   the Keyholder host.
2. Keyholder gets its own OpenBao instance. Sealing it in "Shut it all down" then affects nothing else.
3. Keyholder never holds an admin token and never writes vault policies. The owner's setup script creates one
   fixed loan policy and one loan role; see decision 0001.
4. Issuer admin credentials are not stored where Keyholder's token or a loan token can read them. OpenBao's own
   engines come first, because their root credentials never leave the vault.
5. Chat integrations use link buttons only. Notifications offer a minimal-content mode, and ntfy is documented
   with authentication.
6. The setup code is single use, expires after 15 minutes, and is never sent to the log stack.
7. Password and OIDC login stay off by default and can never approve without a passkey.

## Open items

- Design the Brokered tier: an HTTP injection proxy first, then SSH certificates and database users.
- Behind a mesh or reverse proxy, `kh_` tokens are bound to the address a proxy named in
  `KEYHOLDER_TRUSTED_PROXIES` reports. A binding stronger than an address, such as a key held in the machine's
  hardware, is not designed yet.
