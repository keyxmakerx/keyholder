# The event log

Keyholder's event log is append-only and hash-chained (spec 4.6 and 6.1). This page fixes the encoding, so that
anyone can check a copy of the log without Keyholder's code.

## What is stored

One row per event in the `events` table:

| Column | Type | Meaning |
| --- | --- | --- |
| `seq` | integer | position, from 1, with no gaps |
| `at_ms` | integer | when it was written, Unix milliseconds |
| `kind` | text | dotted lower-case kind, such as `loan.created` or `auth.step_up` |
| `actor` | text | `person:p_…`, `identity:i_…`, `system` or `recovery` |
| `subject` | text or null | the id the event is about |
| `data` | text | a JSON object; never a secret value, token, setup code or raw signed assertion |
| `prev_hash` | 32 bytes | the previous event's hash; 32 zero bytes for event 1 |
| `hash` | 32 bytes | this event's hash |

## The hash

`hash` is SHA-256 over the following, in order. `field(b)` means the length of `b` as an unsigned 64-bit
big-endian integer, then `b` itself.

1. `field("keyholder/event/v1")`
2. `field(prev_hash)`
3. `field(seq as signed 64-bit big-endian)`
4. `field(at_ms as signed 64-bit big-endian)`
5. `field(kind as UTF-8)`
6. `field(actor as UTF-8)`
7. a byte `0` if `subject` is null, or a byte `1` then `field(subject as UTF-8)`
8. `field(data as UTF-8)`, exactly the stored text

A test in `kh-core` pins one vector, computed independently with Python's `hashlib`: event 1, `at_ms` 0, kind
`setup.started`, actor `system`, no subject, data `{}` hashes to
`f86dc367724ef722ef5842441f003dd962149b252dc223e4bb5e3379f8a04fb8`.

Changing any part of the encoding means changing the domain string to `v2`.

## What protects it

- **Triggers** refuse any update or delete of an event, and any insert that does not follow the head and point at
  its hash. They guard against bugs. Someone who can write the database file can drop them.
- **The chain** makes any edit, insertion, deletion or reordering visible, because every later hash changes.
  `verify` recomputes every hash.
- **Outside anchors** catch what the chain cannot: the newest events being cut off, or the whole log being rewritten.
  The head (`seq` and `hash`) is sent to `keyholder anchor-log` on another machine, which only ever adds to its file,
  and the whole log is compared with what it kept at every start and once a day. A log shorter than an anchor, or with a
  different hash at an anchor's position, halts lending. Keyholder also notes each anchor it sends in `event_anchors`,
  but only copies read back from outside count against someone who controls the database. Someone inside Keyholder has
  the key for that machine too, and [can start a new run
  there](threat-model.md#what-someone-inside-keyholder-can-do-to-the-outside-copy), though not hide it. See [the outside
  copy](../deploy/README.md#the-outside-copy-of-the-event-log).
- **The note in the vault** (`crates/kh-server/src/restored.rs`) finds an older copy of the database that was put back.
  The head, a run number and the id of the valid recovery code are the *name* of one entry under `kv/data/kh/mark/`,
  because Keyholder's token can list names there but read no value, so the vault's layout stays as it is. It is written
  within 5 seconds of a new event. At each start, and before each new note, the log must hold the event that the note
  names. If it does not, agents, machines and approvals are refused until `keyholder restored` starts the next run.
  Until the first comparison after a start, only unsealing the vault can be approved.
- **Runs of anchors.** After a mismatch, a person's passkey (`anchor.ack`) writes `anchor.restarted` and starts a new
  run (`epoch`) from the current log. The receiver marks where it began and keeps the earlier runs. Anchors of an
  earlier run count up to that point; a new run that the log has no signed `anchor.restarted` for is a mismatch.

## Writing events

A change and its event commit in one transaction:

```rust
let mut tx = store.begin_write().await?;           // BEGIN IMMEDIATE: one writer at a time
kh_store::rows::insert_loan(tx.conn(), &loan, now).await?;
tx.append_event(
    NewEvent::new(EventKind::new("loan.created").unwrap(), Actor::Person(approver))
        .subject(loan.id)
        .with("uses", 3),
).await?;
tx.commit().await?;
```

Login and setup events use the `auth.*`, `setup.*` and `recovery.*` kinds. Their tables live in migrations
numbered 0100 to 0199 in `crates/kh-store/migrations`; the core tables use 0001 to 0099.
