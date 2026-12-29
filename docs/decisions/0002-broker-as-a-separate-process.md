# 0002: The HTTP broker is a separate process

- Status: accepted (Director, 2026-12-21)
- Date: 2026-12-21

## Context

No answer to an agent may contain a stored value, and there is no switch to allow it. An agent that needs a web
API or git over HTTPS sends its request to a broker. The broker adds the credential and forwards the request to a
host the owner chose for that key.

That puts traffic an agent controls, and answers a remote service controls, next to a stored value. This record
says where that code runs, what it can reach, and which rules bound it.

## Decision

### Its own process and its own origin

The broker is a new crate, `kh-broker`, run as its own service. It is not part of `kh-server`, for two reasons:

- **What a bug reaches.** `kh-server` holds Keyholder's vault token, the database and the approvals. The broker
  parses hostile input all day, so it gets none of those.
- **Whose origin the answers have.** An HTML page or script from a service, served from Keyholder's origin, would
  run as Keyholder in the approver's browser. The broker therefore has its own origin, which must differ from
  `KEYHOLDER_ORIGIN`. Every answer also carries `Content-Security-Policy: sandbox` and `nosniff`.

### One request

```
agent ── kh_ token ──▶ kh-broker ── begin ──▶ kh-server   checks, records, answers with the loan token
                          │                                and the approved destination
                          ├── read once ──▶ vault          spends one use
                          ├── request + credential ──▶ the service
                          └── finish ──▶ kh-server         records status and sizes
agent ◀── scrubbed answer ─┘
```

1. The agent calls `/broker/{loan}/{host}/{path}` with its own `kh_` token, as a bearer token or as the password
   of basic auth, which is what git sends.
2. The broker asks `kh-server` to begin, passing on the address the agent called from. `kh-server` checks the token, the identity, the loan, the halts and the
   key's destination, and counts the request. It writes the request and `broker.request` **before** it answers. A
   request that cannot be recorded is not made.
3. The answer holds the loan's token and the approved destination. The broker reads the key once, drops the token,
   and forwards the request.
4. The broker reports status and sizes, which `kh-server` writes with `broker.result`. A request with no report is
   marked as having an unknown result.

A refusal is decided by `kh-server`, is recorded as `broker.refused`, and never reaches the vault.

### The channel between them

A Unix socket in a volume that only the two services mount. It has no network address, so an agent cannot reach
it. Each end checks the other's user id from the kernel (`SO_PEERCRED`) before it sends anything. The two services
run as different users.

### Limits on a key

A brokered key has a **destination**, written by a person:

- **Hosts.** Exact names, `https` only, no wildcards. Loopback, link-local and similar addresses are refused, both
  as written and after the name resolves. Private addresses are allowed, because many forges live on one.
- **How the credential is attached.** Bearer, basic, or one named header. Never in the URL, where it would be
  logged.
- **What is allowed.** Rules of actions, paths and [query parameters](#queries), plus deny rules, which win. A new key
  allows `GET` and `HEAD` only, with no query. The page that sets them can try a method and URL with the broker's own
  check, and names the rule that allowed or refused it.
- **Its certificate authority**, for a service with a private one. Otherwise the system roots.

`git-fetch` and `git-push` are actions of their own. A git push is a `POST`, but a rule that allows `POST` never
allows a push.

A path is made canonical before it is matched, and the canonical form is what is sent. Anything a server could read
in two ways is refused: dot segments, empty segments, encoded slashes, needlessly encoded letters, double
encoding, `;` parameters.

### Queries

*Added 2026-12-29, for 0.2.0-beta.5.* At first the rules looked at the path only, and any query went along. That was not
enough, because on many services the query decides what a request does:

- one address serves many actions, such as `/api.php?action=delete`, so a rule that was meant for reading allowed more;
- a parameter widens what is read, such as `?all=true` or `?user=somebody-else`;
- some services take a second credential or another target there, such as `?access_token=` or `?url=`.

An owner who wrote `GET /reports` couldn't see any of that. So a rule now says which parameters it takes, and without
that it refuses every query, even an empty one:

| Rule | Queries it takes |
| --- | --- |
| `GET /search` | none |
| `GET /search ?q&page` | any with no other parameters than `q` and `page` |
| `GET /search ?*` | any |

- **Names only.** They are compared exactly, letter case included, after decoding. A rule doesn't look at values. The
  query is also split at `;`, as some servers do. A name that isn't in the rule refuses the request.
- **Deny rules cover every query**, so a query can't be used to get around one. They have no `?` part.
- **Git** keeps working without one. The one parameter that git's own protocol sends belongs to `git-fetch` and
  `git-push`.
- **Its own refusal**, `query_not_allowed`. The agent hears that the address is allowed and the query isn't, so it can
  ask the owner for the right thing.
- **Destinations from before this take any query**, as they did when the owner's passkey signed them. A rule with no
  `query` in its JSON means that, so its hash stays the same. The pages write it as `?*`, so the owner sees it and can
  narrow it with a new version.

A destination is never edited. A change writes a new version, needs a passkey (`key.destination`), and is recorded
as `key.destination_set`. A loan points at the version that was approved, so a later change does not alter it.

### Rules for forwarding

- **Only listed headers pass, in both directions.** The agent's `Authorization`, `Cookie`, `Proxy-*`, `Forwarded`
  and `X-Forwarded-*` never reach the service, nor does anything else that is not on the list. The broker sets
  `Host` itself, from the approved destination, and adds the credential last.
- **Answers lose** `Set-Cookie`, every header not on the list, and any occurrence of the credential in the headers
  that are left. The body is scrubbed the same way. The broker asks for uncompressed answers and refuses a
  compressed one, because it could not be scrubbed.
- **Redirects are never followed.** A 3xx goes back to the agent as it is. If the agent follows it, that is a new
  request, without the credential unless it comes through the broker and passes every check again.
- **The address that was checked is the address used.** The broker resolves a name once, refuses it if any address
  is forbidden, and connects to one of those same addresses. A second lookup cannot swap it. Each request has its
  own connection, no proxy is used, and nothing is retried.
- **Keyholder and the vault are never destinations.** The host of `KEYHOLDER_ORIGIN`, the broker's own host and the
  vault's host are refused when a destination is written, and again by the broker before it reads the key. This
  compares names, not addresses, because a service often shares one reverse proxy with Keyholder. When a host has
  the same address as Keyholder or the vault, the page that sets the destination and the approval card say so.
- **Every forwarded request is marked.** The broker adds `Keyholder-Broker: 1`. `kh-server` and the broker refuse
  any request that carries it, so the broker cannot be aimed at either of them through another name, and cannot
  loop. The vault does not know the header. There the name check, the vault's own tokens and the warning remain.
- **The broker's own errors are fixed text.** The agent, the events and the logs get a label from a closed list and
  its sentence: never the text of a library's error, which can hold a filled-in header, and never bytes from the
  service. A stored value that no header can hold, such as one with a line break inside, fails with such a label.

| Limit | Value |
| --- | --- |
| Path, query | 2048 and 4096 bytes |
| Request body | 256 MiB |
| Answer body | 1 GiB |
| Connecting to the service | 10 seconds |
| Silence from the service | 120 seconds |
| One request in all | 1 hour, or until the loan ends |
| Requests carried at once | 32 for one loan, 256 in all |

A body with a stated length over its limit is refused before anything is sent. One without a stated length is cut
off at the limit and recorded as cut off. The broker asks every few seconds whether the loan still stands, and cuts
the request off when it does not.

### Counting

Each request is one vault read, so the loan token's `num_uses` caps the requests and every one shows in the vault's
audit log. No value is kept between requests. The approval card says that uses are requests.

One git push is several requests, so the pause after 30 reads in an hour does not apply. A brokered loan pauses
after 300 requests in an hour, or 20 refused ones. An identity's ceiling can lower both.

## What a break-in at the broker gives

| It can | It cannot |
| --- | --- |
| see `kh_` tokens, loan tokens and values for requests that pass through it while it is compromised | read any other key: it has no vault token of its own |
| use a loan token it saw until its uses, its time or a take-back end it | approve, mint a loan, or change a destination |
| misreport the result of a request | remove the record that the request began |

## What this does not stop

- **Misuse inside the limits.** An agent allowed to delete a repository can delete it.
- **Making a new credential.** A service may return a new token from a route the owner allowed. Read-only keys and
  deny rules on token routes limit this. The broker cannot recognise a value it has never seen.
- **Meaning inside a body.** The broker sees method, host and path. It does not read GraphQL, or `_method` in a form
  body. It cannot tell a force push from a push. Use the service's own protections for these.
- **A service that transforms the credential.** Answers are scrubbed of the value and its common encodings. That is
  a backstop, not a guarantee.

Not supported:

- Git LFS, whose answers carry credentials of their own.
- WebSockets.
- Paths that need an encoded slash, such as GitLab project names (use the numeric id).
- Requests signed with the key instead of carrying it, as AWS does.
- OAuth token exchange, and services that need a login step or cookies. The session a login gives back would reach
  the agent. Owners should deny login and token routes, and the page that sets a destination says so.

## Alternatives

- **Inside `kh-server`.** One service fewer, but it shares a process with the vault token and an origin with the
  approvals.
- **A value cached for the loan.** Fewer vault reads, but a value would stay in memory between requests and the
  vault's audit log would no longer match the requests.
- **A transparent proxy.** Works with any tool unchanged, but needs a certificate authority on the agent's machine.
  It can come later.
