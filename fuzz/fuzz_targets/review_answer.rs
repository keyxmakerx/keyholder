//! An AI service's answer to a review: reading it never panics, and what is accepted keeps to the form, whatever the
//! service sent.
#![no_main]

use kh_core::watch::review::{MOST_FINDINGS, MOST_LINES_EACH, MOST_WORDS, read_answer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (u16, &str)| {
    let (sent, text) = input;
    let sent = usize::from(sent);
    let Ok(said) = read_answer(text, sent) else {
        return;
    };
    assert!(said.len() <= MOST_FINDINGS);
    for s in said {
        assert!((1..=MOST_LINES_EACH).contains(&s.lines.len()));
        assert!(s.lines.iter().all(|n| (1..=sent).contains(n)));
        assert!(s.why.chars().count() <= MOST_WORDS);
    }
});
