# Security policy

Keyholder handles credentials, so security reports are the most useful contribution anyone can make.

## Reporting

Report a vulnerability privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Please do not open a public issue, pull request or discussion about it.

Include what you found, how to reproduce it, and what an attacker could do with it. You will get an
acknowledgement within seven days.

## Scope

Everything in this repository is in scope: the server, the `kh` client, the MCP server, the container image, the
compose files, and the vault layout and policies they set up.

The limits listed under "Honest limits" in the README and in [docs/threat-model.md](docs/threat-model.md) are
known and documented. A way around one of the controls that the threat model says should hold is a vulnerability.

## Supported versions

Until 1.0, only the latest release gets fixes.
