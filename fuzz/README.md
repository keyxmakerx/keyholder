# Fuzz targets

These run with [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz), which needs a nightly toolchain. The
folder is its own workspace, so the main build stays on the pinned stable toolchain.

| Target | Checks |
| --- | --- |
| `ai_text` | validation of AI-written text never panics; accepted text has no control, line-break, direction, invisible or private-use character, no edge whitespace and no long combining run; errors never echo the text |
| `ids` | id parsing never panics; only the canonical lower-case form is accepted and it round-trips; an accepted key id is safe as an OpenBao entity alias |
| `event_chain` | an honest chain always verifies; any edit, deletion, reorder or truncation fails against an outside anchor; without one, only truncation or a rewrite of the newest event can pass |
| `ceiling` | the ceiling check never panics, and anything it allows is inside every limit |
| `broker_target` | making a broker request canonical never panics; the canonical form is stable and has one reading; no spelling of a denied path or a git push passes |

```sh
cargo install cargo-fuzz
rustup toolchain install nightly
cd fuzz
cargo +nightly fuzz run ai_text -- -max_total_time=300
```

CI runs each target for a short time on every pull request. Longer runs belong before each release (spec 10,
step 7).
