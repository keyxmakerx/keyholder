# Lending in the server

How `kh-server` runs the lending core (`kh-lend`) and serves the agent API. The contract is
`docs/api/openapi.yaml`; the rules themselves are in `crates/kh-lend`.

## Configuration

| Variable | Meaning |
| --- | --- |
| `KEYHOLDER_VAULT_ADDR` | The vault, `https://…`, or `http://` to a loopback address only. |
| `KEYHOLDER_VAULT_TOKEN_FILE` | Keyholder's own vault token. Must not be inside `KEYHOLDER_DATA_DIR`: the token is also the key for the loan token files there. |
| `KEYHOLDER_VAULT_CA_FILE` | The CA that signed the vault's certificate. Required for `https`; the system roots are not trusted. |
| `KEYHOLDER_CLIENTS_FILE` | The release's `clients.json`, served by `GET /api/v1/client`. The image sets it. |
| `KEYHOLDER_TRUSTED_PROXIES` | The reverse proxies in front of Keyholder: addresses or ranges, separated by commas, such as `10.0.0.2, 172.18.0.0/16`. Only these may say, in `X-Forwarded-For`, which machine a request came from. |
| `KEYHOLDER_VAULT_AUDIT_FILE` | The vault's audit file, readable by Keyholder's user. Every read in it is matched with an approved loan, see [the audit match](../deploy/README.md#the-audit-match). Without it the Now page warns that reads are not checked. |
| `KEYHOLDER_VAULT_AUDIT_FILE_IN_VAULT` | The same file as the vault itself names it: the `file_path` of its `file/` audit device. The drift check halts lending when the vault writes somewhere else. Default `/openbao/logs/audit.log`, as in `config.hcl`. |
| `KEYHOLDER_ANCHOR_URL` | The machine that keeps the outside copy of the event log, such as `http://10.0.0.9:8099`. Not this one. See [the outside copy](../deploy/README.md#the-outside-copy-of-the-event-log). |
| `KEYHOLDER_ANCHOR_KEY_FILE` | The key shared with that machine, 64 hex digits. Set both or neither. |
| `KEYHOLDER_UTC_OFFSET_MINUTES` | The owner's time zone, as minutes east of UTC, for a ceiling's hours. Default 0. |

The broker's settings are in [broker.md](broker.md). The server refuses to start without the first two above. The host commands (`setup-code`, `recover`, `verify`, …)
work without them; `reset-owner` then ends loans in the database only. An unreachable or sealed vault doesn't
stop the server: every lending call answers `503 lending_halted` until it is back. Loan token files live in
`KEYHOLDER_DATA_DIR/loan-tokens`.

At start the server ends every loan left `issuing` by a stop (as `lost`, revoking any token it had), then runs
the sweep every 5 seconds: expiry of loans and requests, and the revocation queue.

## The agent API

No answer on `/api/v1` ever holds a stored value. `POST /api/v1/read`, which returned one until 0.1.0-beta.2,
answers `410 values_not_given` to every call and reads nothing; a loan is used [through the broker](broker.md).
`crates/kh-noleak/tests/agent_api.rs` calls every operation in the contract with marker values in the vault and
fails if one appears in an answer.

`/api/v1` takes an identity's `kh_` bearer token and nothing else: cookies are stripped before these routes,
and bearer tokens before the UI. Bodies are JSON with no unknown fields, at most 16 KiB, read by the API itself
so every failure keeps the contract's error shape. Every answer is `Cache-Control: no-store`.

A token gets 600 calls a minute, and as many again through the broker. A refused token gets 20 tries in ten minutes,
and an address gets 20 different refused tokens in ten minutes; a missing token counts as one. Past either, calls get
`429` before anything is looked up. A token that worked from that address in the last day still gets in, so a flood
from one program doesn't hold up another behind the same address. A token that hasn't worked since then, or since the
server started, waits until the flood ends. Behind a reverse proxy the address is the proxy's, unless
`KEYHOLDER_TRUSTED_PROXIES` names it.

### Agent tokens

An identity has one token at a time. The owner issues it on the identity's page with a passkey (`token.issue`),
and it is shown once; `identity_tokens` holds its SHA-256.

- **It expires.** 1 to 90 days, 30 by default. The owner gets an alert a week before, unless it was issued for a
  week or less.
- **It works from one machine.** The owner gives the machine's address (or its IPv6 /64), or leaves it empty: the
  first address that uses the token is then the only one, and it must be used within an hour. The address never
  changes afterwards. A machine that moves needs a new token.
- **It can be replaced and revoked.** Issuing a token ends the one before at once. Revoking needs no passkey.
- **Use from another machine is refused**, with the same `401` as an unknown token. The first try from each address
  writes `token.refused` and alerts every channel; the identity's page lists the addresses.

Behind a reverse proxy, every agent seems to come from the proxy. Name the proxy in `KEYHOLDER_TRUSTED_PROXIES`, and
have it append to or overwrite `X-Forwarded-For`. If a request carries a forwarding header from a proxy that is not
named, Keyholder can't tell which machine it came from, so it won't bind a token to it: the call gets `401` and the
log says why. Docker can hide addresses too: a port published through its userland proxy shows every caller as the
network's gateway. If an identity's page shows a token bound to an address such as `172.18.0.1`, it is bound to
nothing useful; put a proxy that Keyholder trusts in front, or use host networking.

Tokens from before this existed (0.1.0-beta.1 and beta.2) never expired and worked from anywhere. Migration 0040
ends them all. The Now page lists each identity that needs a new one.

`GET /api/v1/openapi.json` serves `docs/api/openapi.json`, which is generated from the YAML. After editing
the YAML, run `KH_WRITE_OPENAPI=1 cargo test -p kh-server --test openapi`.

`GET /api/v1/client` answers `enforce: false` and no clients until release builds publish their hashes.

## Approving

Approval is the `request.approve` step-up (`crates/kh-server/src/auth/lend_actions.rs`):

1. **Start**: the browser sends the request id and the approver's choice: `duration_secs`, `uses`, and for a new
   key its `name`, `folder`, `tier`, `admin` and `value_source` (`entered` or `generated`). The signed terms are
   `kh_lend::Lender::approval_fields`: the server's own facts about the request first, then the choice.
2. **Finish**, in one write transaction: the terms are rebuilt and compared, the proof is stored, and
   `approve_in` checks that proof row again (action, request, person, hash, fields) before it writes the approval
   and the loan as `issuing`.
3. **After the commit**, `issue` mints the token, checks it by accessor and stores it encrypted. A failure ends
   the loan as `lost`.

A new key's value travels only in the finish body's `value` field, and only when `value_source` is `entered`.
It is never stored with the ceremony, the proof or any event. A finish with a value that isn't wanted, or
without one that is, is refused before anything changes. A generated value is made by the server after the
commit.

`identity.ceiling` sets an identity's ceiling with a step-up; the signed terms hold the ceiling before and after.

**Changing a destination** (`GET /keys/{id}/destination`) is the `key.destination` step-up, and **resuming a loan**
that paused is `loan.resume`. A change is a new version of the destination; an open loan keeps the version it was
approved for.

## "Didn't work" and one retry

`POST /api/v1/loans/{id}/report` with `{"outcome": "failed", "note": …}` records that a loan's key did not work
(issue 17). An open loan ends as `returned` in the same transaction and its token is revoked as for a return; a
loan that already ended (usually `spent`) may be reported for an hour after it ended. One report per loan
(`loan_reports`, migration 0003). The note follows the reason rules, loses the same secret shapes as a command
line (`kh_lend::redact::redact_note`), and stays in the report row: the `loan.reported` event holds only the
outcome. A report changes nothing about the key, so an Exposed key stays marked as used since rotation.

A person may then invite one retry of that loan with `Lending::invite_retry` (for the loan page; no step-up,
because the retry itself needs one). The invitation (`retry_invitations`) is open for an hour and is used by the
first request that names the failed loan's request in `retry_of`, for the same key, from the same identity. That
request is a normal one: the ceiling, pauses and halts apply, and approval is the usual step-up. The only
difference is that it is left out of the flood brake and the declines-in-a-row count. Its signed terms add the
failed loan (`retry_of`, `failed_loan`, `failed_duration_secs`, `failed_uses`, `failed_uses_made`,
`failed_note`) and what changed since it was made (`ceiling_changed_since`, `key_rotated_since`,
`changed_since`). The database refuses any second use, any change to an invitation or report, and any delete.

## What it was used for

`POST /api/v1/used/{id}` with `{"points": […]}` takes what an AI says that it used an access for, once the access is
over: a loan, a folder, a visit over SSH or a root run (`kh_lend::used`, migration 0067). `kh` asks for it politely when
an access ends, and `GET /api/v1/status` lists what ended by itself. One to three points of at most 80 characters, once,
within an hour. Nothing depends on an answer. The points lose the same secret shapes as a note and stay in their row: the
`activity.said` event holds their SHA-256, and the pages say so if the two no longer fit. The owner sees them as the AI's
claim, beside what was recorded, never in place of it. A key that was never used or that was reported as not working
isn't asked about. Neither are deliveries, because there a service uses the value and not the AI.

## Adding keys and replacing values

**Add a key** (`GET /keys/new`, `POST /keys`) is a plain form with no passkey, because nothing is lent without
an approval. It takes a name, folder, kind, description, admin flag and a value, either entered or generated
(a generated login keeps its username and gets a random password), and the key's destination: hosts, how it is
attached, and rules. A kind the broker cannot send, such as an SSH key, has no destination and cannot be lent yet. `Lender::add_key` holds the write transaction while the vault writes the value,
so a value the vault does not take leaves no key row and no `key.created` event.

**A decoy** is the "It is a decoy" choice on the same form (`keys.canary`). It has no destination and a random
value, and it is never lent or listed to an agent. Asking for it is answered like any key the identity may not ask
for, in the same words and after the same time, but pauses the identity and takes back everything it has. The server
follows the event log (`pauses.rs`) and sends an alert for this and for every other pause, also one that an owner makes
on the page of an identity. A vault read of a decoy is an audit
mismatch like any other read with no loan.

**What an AI sees of the names.** `GET /api/v1/whoami` lists the names of the keys in the folders that the ceiling
allows, up to 500 for each, and of the single keys that it allows. Values and decoys are never in it. Nothing else shows
an AI which names there are, so a decoy that is missing there looks like a key that doesn't exist.

**Replace value** (`GET /keys/{id}/replace`) is the `key.replace_value` step-up, because a swapped value can
send an agent somewhere else. The terms are the key's id, name, folder, tier and current `rotated_at`, so a
proof is spent once the key is rotated. The value comes only with the finish (`takes_value`), and
`after_commit` calls `Lender::replace_value`, which checks the proof again, refuses while any loan of the key is
open, and writes the vault while holding the transaction. On success the key is rotated now, no longer counts as
read since rotation, and `key.value_replaced` records the step-up. If the vault refuses, nothing changes. This
replaces the old bare "Mark rotated" button: marking a key rotated without its new value would leave a dead
value in the vault.

**Folders.** The folder list on "Add a key" has "New folder", which makes the folder in the same transaction as the key
(`folder.created`). **Move** (`GET /keys/{id}/folder`) is the `key.move` step-up, because a ceiling can allow a whole
folder, so a move changes which AIs may ask for the key. The terms name both folders, the AIs that gain or lose the key,
and the loans that end. If any of that changes before the finish, nothing moves. A loan ends if the ceiling of its AI
doesn't allow the key in the new place, and a request that waits then can't be approved. Deliveries go by the rules of
their machine, so a move doesn't change them. `key.moved` records it. Folder names are unique, whatever their case.

Neither value is stored in the database, an event or a log; `kh-noleak` plants both, including the attempts
the vault refused, and the real-vault scenario checks the vault's audit log after a replacement.

## Tests

`crates/kh-testkit` is test-only (`publish = false`, used only as a dev-dependency). It has a software P-256
passkey, a browser that keeps the session and CSRF token, the whole setup wizard (including a local webhook that
receives the test alert), step-up approvals, an agent client and a fake vault. It goes through the real HTTP
flows only: the server binary has no seeding or approval shortcut, and the kit needs a setup code from
`keyholder setup-code` like anyone else (`kh_testkit::setup_code_from`).

`crates/kh-server/tests/api.rs` runs the API end to end against a server on a local port.
`crates/kh-noleak/tests/server.rs` plants a new key's value and command-line secrets and scans the server log,
every table, the data directory and the answers, after a failed and a successful finish.
