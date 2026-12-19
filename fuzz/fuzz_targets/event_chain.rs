//! The event chain: a chain built honestly always verifies, and any single
//! change to it, with or without recomputing that event's hash, fails unless
//! the change is a no-op.
#![no_main]

use arbitrary::Arbitrary;
use kh_core::event::{Anchor, ChainRecord, EventHash, verify};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Ev {
    at_ms: i64,
    kind: String,
    actor: String,
    subject: Option<String>,
    data: String,
}

#[derive(Debug, Arbitrary)]
enum Change {
    Data(usize, String),
    Subject(usize, Option<String>),
    At(usize, i64),
    Drop(usize),
    Swap(usize, usize),
    Truncate(usize),
}

#[derive(Debug, Arbitrary)]
struct Input {
    events: Vec<Ev>,
    change: Change,
    rehash: bool,
    hex: String,
}

fuzz_target!(|input: Input| {
    // Hex parsing never panics and round-trips.
    if let Some(h) = EventHash::from_hex(&input.hex) {
        assert_eq!(h.to_hex(), input.hex);
    }

    let mut prev = EventHash::GENESIS;
    let mut chain: Vec<(ChainRecord, EventHash)> = Vec::new();
    for (i, e) in input.events.into_iter().take(64).enumerate() {
        let r = ChainRecord {
            seq: i as i64 + 1,
            at_ms: e.at_ms,
            kind: e.kind,
            actor: e.actor,
            subject: e.subject,
            data: e.data,
            prev_hash: prev,
        };
        prev = r.hash();
        chain.push((r, prev));
    }
    let n = chain.len();
    let run = |c: &[(ChainRecord, EventHash)], anchors: Vec<Anchor>| {
        verify(c.iter().map(|(r, h)| (r, *h)), anchors)
    };
    let head = run(&chain, vec![]).expect("an honest chain verifies");
    assert_eq!(head.seq, n as i64);
    if n == 0 {
        return;
    }
    let anchor = Anchor {
        seq: n as i64,
        hash: chain[n - 1].1,
    };
    assert!(run(&chain, vec![anchor]).is_ok());

    let original = chain.clone();
    let mut touched = None;
    match input.change {
        Change::Data(i, d) => {
            let i = i % n;
            chain[i].0.data = d;
            touched = Some(i);
        }
        Change::Subject(i, s) => {
            let i = i % n;
            chain[i].0.subject = s;
            touched = Some(i);
        }
        Change::At(i, t) => {
            let i = i % n;
            chain[i].0.at_ms = t;
            touched = Some(i);
        }
        Change::Drop(i) => {
            chain.remove(i % n);
        }
        Change::Swap(a, b) => chain.swap(a % n, b % n),
        Change::Truncate(k) => chain.truncate(k % n),
    }
    if let (Some(i), true) = (touched, input.rehash) {
        chain[i].1 = chain[i].0.hash();
    }
    if chain == original {
        return;
    }
    // Against the outside anchor, every real change fails.
    assert!(
        run(&chain, vec![anchor]).is_err(),
        "a changed chain verified against its anchor"
    );
    // Without an anchor, only cutting off the newest events, or rewriting
    // the last event and its own hash, can pass.
    if run(&chain, vec![]).is_ok() {
        let is_prefix = chain.len() < n && chain[..] == original[..chain.len()];
        let rewrote_last = touched == Some(n - 1) && input.rehash;
        assert!(
            is_prefix || rewrote_last,
            "an edit inside the chain went unnoticed"
        );
    }
});
