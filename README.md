# Keyholder

Keyholder lets a person lend AI agents access to specific credentials for a set time, take it back at any moment,
and see everything done with it. The secrets live in [OpenBao](https://openbao.org). Keyholder is the approval
desk in front of it: a web app for the person, and an API and CLI for the agents.

**Keyholder never hands a stored secret to an agent.** An agent gets use of a service through Keyholder, a
short-lived credential made for one loan, or one approved action carried out for it. No route returns a value,
and a test over every route in the agent API proves it on every build.

**Status: early development.** Since 0.2.0 no loan hands out a value: agents use web APIs and git over HTTPS [through a
broker](docs/broker.md) that adds the key. [A root helper](docs/root-helper.md) runs tasks as root, and lends folders on
a machine, once a person has approved them. **Every key lent with 0.1.0-beta.1 or 0.1.0-beta.2 reached the agent's
machine: rotate it.**

## How it works

1. An agent asks for a key with `kh request`, stating how long, how many uses and why.
2. Keyholder checks the request against the agent's ceiling. A request above it never reaches a person.
3. A person approves on their phone or desktop with a passkey, and may shorten the terms.
4. OpenBao issues a token that can read exactly that one key, for exactly that time and number of reads. The agent
   never holds it.
5. The agent sends its requests through Keyholder's broker (`kh git`, `kh send`), which adds the credential, allows
   only the hosts, methods and paths you chose for that key, and records every request.
6. Taking a loan back revokes the token at the vault at once.

## Honest limits

Keyholder guards against an AI agent that is confused, careless or hijacked. It does not make lent access
harmless. Read these before you use it.

- **Lent access is still access.** An agent with a loan on a forge can delete a repository while the loan lasts.
  Lend narrow credentials, keep loans short, and limit what each key may be used for.
- **A service can reveal its own secrets.** Keyholder does not hand out values, but an app or a command the agent
  controls may print what it holds.
- **The person approving is the real control.** The reason an agent gives is the agent's claim. Keyholder shows
  what it knows for certain first, and the agent's words last.
- **Keyholder can lend everything it is set up to lend.** If the Keyholder server itself is compromised, every key
  it can lend is at risk. Give it its own OpenBao instance.
- **Root on the Keyholder or vault host bypasses everything.** Never run agents on those machines, and run each
  agent under its own account with no sudo rights.
- **It must never face the public internet.** Run it on a private network or a mesh such as NetBird, Tailscale or
  WireGuard.

The full threat model is in [docs/threat-model.md](docs/threat-model.md).

## Releases

Images and `kh` binaries are signed. Pin the image by digest and verify it first, or follow `latest` if a Docker manager
such as Arcane should show you new releases; both are in [docs/verify-release.md](docs/verify-release.md). How they are
built is in [docs/releasing.md](docs/releasing.md).

## Reporting a security problem

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a vulnerability.

## License

[AGPL-3.0-only](LICENSE).
