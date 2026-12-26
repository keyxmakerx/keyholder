# The no-leak suite

Keyholder's promise is that it never hands a stored secret to an agent. The suite
(`crates/kh-noleak`) tests the promise from the outside: it plants marker secrets, drives the system, and fails
if any marker shows up where it must not.

## How it works

1. A test plants markers with `Harness::plant`: random strings shaped like what they stand for (secret value,
   `kh_` agent token, `hvs.` vault token, setup or recovery code). The value is handed to the system the way
   the real one would be, or held where the real one would live (the vault, the agent's host).
2. The test drives the system, and shows the harness every **sink**: `observe` for bytes and text,
   `observe_value` for an error (its `Display`, `Debug` and pretty `Debug`), `observe_capture` for a log
   writer, `observe_dir` for `/data` (every file, SQLite `-wal` and `-shm` included, and every file name).
3. `check` fails with a report that names the marker's label, the sink, the encoding and the byte offset.
   **It never prints a value**, so a failing run cannot leak into CI logs. A run that observed nothing fails.

A marker is found raw in any letter case, reversed, hex, percent-encoded, base64 and base64url at all three
byte alignments with or without padding, and as a 12-character head or tail fragment. Short masks such as
"first 4, last 4" are allowed. A hash of a marker is not the marker.

The detector tests itself (`tests/detector.rs`) and has a negative control against a real SQLite file
(`tests/store.rs`), so a harness that stops seeing leaks fails the build.

## Sinks every crate must cover

| Sink | What to check |
| --- | --- |
| Pages and API responses | every route, success and error, with markers as inputs and as values in the vault |
| Log lines | the captured log writer at the most verbose level |
| Events | `events_after`, and the event data of every kind the scenario produced |
| Alerts and notifications | every channel's outgoing payload, including minimal-content mode |
| Files in `/data` | `observe_dir` after the scenario, after a restart, and after a backup |
| Error messages | `Display`, `Debug` and pretty `Debug` of every error a bad input can reach |
| Agent API answers | every operation in `docs/api/openapi.json`, its status line, headers and body (`tests/agent_api.rs`) |

## Adding a scenario when a crate lands

Add a test file in `crates/kh-noleak/tests/`, add the crate to `kh-noleak`'s dev-dependencies, and put the
file on the crate's line in `coverage.txt`. The coverage test fails if a crate under `crates/` has no line, so
the choice (`tests/x.rs`, `none <why>` or `pending <what>`) is made in the same pull request that adds the
crate.

## Status

- Covered: `kh-core` and `kh-store`: identifier and text errors do not echo their input, refused events do not
  echo their data, and a full lifecycle on disk leaves no marker in `/data` or in events.
- Covered: `kh-vault` (`tests/vault.rs`): secret types' `Debug`, every error from an unreachable vault and from
  unsafe settings, token files at rest with a negative control, and, in the `real-vault` CI job against each
  server, the full write, mint, unwrap, read, refuse and take-back path, the drift report, and the vault's own
  audit log (file device and stdout).
- Covered: the agent API (`tests/agent_api.rs`): with marker values stored through approvals and the Keys
  screen and loans of them approved, every operation in the contract is called, before and after the loans end,
  with good and bad bodies and a wrong token. No answer may hold a marker, the vault may not be read for an agent,
  and an operation in the contract with no call here fails the test.
- Covered: `kh-broker` (`tests/broker.rs`): the real broker and the real server on their socket, with a service that
  sends the credential back in headers and bodies, raw, encoded and split across chunks. No answer to the agent, log
  line, row or file may hold a marker, on success, on a refusal by a rule, when the vault or the service fails, after
  a take-back, and for stored values with a line break, quotes or characters that are not ASCII.
- Covered: deliveries (`tests/delivery.rs`): a marker is delivered through the real broker and server, and with its loan
  open every operation in the contract and both of the broker's routes are tried with the AI's token. No answer, log line,
  row or file may hold the marker, and no answer to the AI may name the loan.
- Covered: `kh-watcher` (`tests/watch.rs`): the real watcher and server, with a stand-in for the AI service. Markers stand
  in what an AI ran, in its reasons, in the vault and in the service's own key. What the service gets, the pages, the
  events, the log lines and `/data` are searched. The service's key is only in the watcher's own folder.
- Covered: `kh-cli` (`tests/kh_cli.rs`): `kh` holds no value, only its own token, which its errors and the `Debug`
  output of its client do not show.
- Covered: `kh-hostd` and `kh-hostd-net` (`tests/root_helper.rs`, run as root by `scripts/test-root.sh`): the real
  programs add a machine, get a passkey approval and run a command that prints a marker. The marker is in one file that
  only root can read, and never in what `kh sudo` prints, the agent API, Keyholder's `/data` or the machine's own log of
  runs. A delivery goes the whole way too, from the vault to a file for a service: the marker is in that file only, and
  never in what `kh deliver` prints, in `/data` or in the helper's records. The machine's token is not in Keyholder's `/data` either.
- Covered: `kh-server` alert channels (`tests/server.rs`): webhook and ntfy URLs are sealed in `/data`, and never
  appear in a channel's display hint, its `Debug` form, events or send errors. The browser test also scans the
  data directory for the webhook URL.
- Covered: unseal keys typed on the Now page (`tests/unseal.rs`, against a fake sealed vault): a key the vault
  took, one it refused and text that is not a key never appear in the step-up terms, the answers, the page,
  events, the database, `/data` or the server log, and the vault itself was sent exactly the two well-formed
  keys. `UnsealShare`'s `Debug` and parse errors never show the key.
- Covered: vault setup from the wizard (`crates/kh-server/tests/vault_init.rs` on all four real-vault targets, and
  `tests/e2e/first-run.spec.mjs`): the unseal keys appear only on the vault step until one is typed back, never
  again after that, and never in events, the database, `/data`, the secrets folder or the server log. The root token is never
  written anywhere; `Initialized`, `RootClient`, `Tokens` and the wizard's `Work` print redacted.
- Covered: the watcher's rules and its stricter copy (`tests/watch.rs`): markers in arguments of many forms, in names of
  files and programs, in a reason and in the vault never appear in the copy, in a finding, its alert or an event.
- Pending (listed in `coverage.txt`): the server's other pages, API and logs.
