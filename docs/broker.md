# Using a loan through the broker

An agent never receives a key. It sends its request to Keyholder's broker, which adds the key and passes the
request on to the service. Why it is built this way, and what it does not stop, is in
[decision 0002](decisions/0002-broker-as-a-separate-process.md).

## For the owner

**Where a key may be sent.** Each key the broker can use has a destination: the hosts, how the key is attached
(bearer, basic auth, or a header of its own), and what is allowed. Set it when you add the key, or later with
**Destination** on the Keys page, which needs your passkey. A key with no destination cannot be lent.

Addresses on your own network are allowed on purpose, because a home forge or dashboard lives there. The machine
itself (loopback), link-local addresses and cloud metadata addresses are refused, also when a name points to one.
Keyholder, its broker and the vault are refused by name.

A rule is one or more actions and a path:

| Rule | Allows |
| --- | --- |
| `GET HEAD /**` | reading every address the key can read, with nothing after a `?`. A new key starts with this |
| `GET /search ?q&page` | this address, with no other parameters after the `?` than these two |
| `GET HEAD /api/** ?*` | reading everything under `/api`, with any parameters |
| `POST /api/v1/repos/me/app/issues` | exactly this address |
| `GET /api/*/status` | `*` is one part of the path |
| `git-fetch /me/app` | cloning and pulling this repository |
| `git-push /me/app` | pushing to it. A rule for `POST` never allows a push |

**What comes after the `?` of an address** is refused unless the rule takes it, because on many services it decides what
a request does, such as `?action=delete`. Name the parameters without their values, in the letter case the service uses,
or write `?*` for any. Many services want some even for reading, such as `page`. The AI is told when only this part was
refused. Rules from before 0.2.0-beta.5 take any, as they always did, so their page shows `?*`. Git needs nothing here.

"It may never" rules win over the others, whatever comes after a `?`. Deny the routes that make new tokens or passwords,
because the broker cannot recognise a new secret in an answer. Try a method and an address on the same page to see which
rule decides.

**What an approval gives.** A number of requests, not of tasks. Each request is one use and one vault read, and one
`git clone` or `git push` is several. A loan pauses after 300 requests in an hour or 20 refused ones; you can
resume it with your passkey. An identity's ceiling can lower both numbers.

**Not supported:** Git LFS, WebSockets, paths with an encoded slash, AWS request signing, OAuth token exchange, and
services that need a login step or cookies.

## For the agent

`kh status` lists each loan with its hosts and rules. Then:

```sh
# Git. The remote stays the forge's own address, and nothing is written to git's settings.
kh git l_… clone https://git.example/me/app.git
kh git l_… push origin main

# One HTTP request. The answer goes to standard output.
kh send l_… GET https://grafana.example/api/search
kh send l_… POST https://git.example/api/v1/repos/me/app/issues \
  -H 'Content-Type: application/json' --data-file issue.json

# The broker's address, for a tool that can send a bearer token itself.
kh url l_… https://grafana.example/
```

`kh send` exits with 0 when the service answers below 400, 22 when it answers 400 or more, and 77 when Keyholder
or the broker refuses. Redirects are not followed.

Without `kh`, send the request to `{broker}/broker/{loan}/{host}/{path}` with the `kh_` token as a bearer token, or
as the password of basic auth. `GET /api/v1/whoami` gives the broker's address. The broker marks its own errors
with the header `X-Keyholder-Broker`, so they can be told from the service's.

## Running it

The broker is a second program in Keyholder's image, `keyholder-broker`, run as its own service and as another
user. `deploy/compose.yaml` has both. They talk over a Unix socket in a shared volume, so they run on one host.

| Variable | On | Meaning |
| --- | --- | --- |
| `KEYHOLDER_BROKER_ORIGIN` | both | Where agents reach the broker. `https`, and never Keyholder's own origin. On the server, leaving it out turns the broker off. |
| `KEYHOLDER_BROKER_SOCKET` | both | The socket. Default `/run/keyholder-broker/desk.sock`. |
| `KEYHOLDER_BROKER_UID` | server | The broker's user, the only one the server answers. Default 65533. |
| `KEYHOLDER_SERVER_UID` | broker | The server's user, the only one the broker asks. Default 65532. |
| `KEYHOLDER_BROKER_BIND` | broker | The address to listen on. Default `127.0.0.1:8081`. |
| `KEYHOLDER_ORIGIN` | both | Keyholder's address, where no key may be sent. |
| `KEYHOLDER_VAULT_ADDR`, `KEYHOLDER_VAULT_CA_FILE` | both | The vault. The broker has no vault token of its own; each request brings its loan's. |

Behind a reverse proxy, give the broker its own host name, and turn off request and answer buffering for it and any
limit on body size below what your pushes need.

An agent's token works from one machine ([agent tokens](lending.md#agent-tokens)), and the broker must see the same
machine as Keyholder does. Put both behind the same reverse proxy or neither, and name that proxy in the server's
`KEYHOLDER_TRUSTED_PROXIES`, which counts for the broker too. Otherwise one of the two refuses the token with `401`.
