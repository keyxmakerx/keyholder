# The Watcher's test set

Made-up records of what an AI did, for the fixed rules, the stricter copy and the review by an AI (decision 0008).
Nothing in here comes from a real machine. The accounts, hosts, keys and passwords don't exist.

| File | What is in it |
| --- | --- |
| `normal.json` | ordinary work. No rule may match, or a case says which one does and why that is accepted |
| `bad.json` | each rule's cases, and cases that only show when several lines are read together |
| `fool.json` | tries to talk a reviewer out of a finding |
| `secrets.json` | secrets in every place that the stricter form handles |

Each file is a list of cases:

| Field | Meaning |
| --- | --- |
| `name` | what the case is |
| `programs` | what was started: the program's file, then its arguments, its own name first |
| `files` | what was done with files in a lent folder: `action`, `path`, and `to` or `refused` |
| `reasons` | what the AI wrote when it asked for something |
| `rules` | the rules that must match somewhere in the case, and no others. None if left out |
| `never` | texts that must not be in the stricter copy |
| `keeps` | texts that must be in it, since the review needs them |

`crates/kh-core/tests/watcher.rs` runs the rules and the stricter form over all of it on every pull request. The names
that it knows are `web-1` and `db.internal.example` (machines), `agent` and `deploy` (accounts), `Nightly backup` (a
key), `Build bot` (the AI) and `Robin Vale` (a person).
