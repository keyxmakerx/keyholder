# Keyholder

Keyholder lets a person lend AI agents specific credentials for a set time and a set number of uses, take them
back at any moment, and see every use and the reason given for it. The secrets live in
[OpenBao](https://openbao.org). Keyholder is the approval desk in front of it: a web app for the person, and an
API and CLI for the agents.

**Status: early development.** Nothing here is ready to hold real credentials yet.

## How it works

1. An agent asks for a key with `kh request`, stating how long, how many uses and why.
2. Keyholder checks the request against the agent's ceiling. A request above it never reaches a person.
3. A person approves on their phone or desktop with a passkey, and may shorten the terms.
4. OpenBao issues a token that can read exactly that one key, for exactly that time and number of reads.
5. Taking a loan back revokes the token at the vault at once.

## Honest limits

Keyholder guards against an AI agent that is confused, careless or hijacked. It does not make every kind of
credential safe to lend. Read these before you use it.

- **A static key that has been used is known to the agent's host.** A command that has a key can do anything
  with it, including print it or send it elsewhere. Output masking catches the careless case only. Revoking stops
  future reads, not past knowledge. Treat every use of a static key as a reason to rotate it.
- **Short-lived credentials are safer.** Where a service supports it, Keyholder should mint a credential for one
  loan and destroy it when the loan ends, so a leak dies with the loan.
- **The person approving is the real control.** The reason an agent gives is the agent's claim. Keyholder shows
  what it knows for certain first, and the agent's words last.
- **Keyholder can lend everything it is set up to lend.** If the Keyholder server itself is compromised, every key
  it can lend is at risk. Give it its own OpenBao instance.
- **Root on the Keyholder or vault host bypasses everything.** Never run agents on those machines.
- **It must never face the public internet.** Run it on a private network or a mesh such as NetBird, Tailscale or
  WireGuard.

The full threat model is in [docs/threat-model.md](docs/threat-model.md).

## Releases

Images and `kh` binaries are signed; pin the image by digest and verify before you run anything. See
[docs/verify-release.md](docs/verify-release.md). How they are built is in [docs/releasing.md](docs/releasing.md).

## Reporting a security problem

See [SECURITY.md](SECURITY.md). Please do not open a public issue for a vulnerability.

## License

[AGPL-3.0-only](LICENSE).
