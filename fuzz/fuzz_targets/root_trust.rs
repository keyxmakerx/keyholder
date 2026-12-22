#![no_main]
//! What the root process believes: nothing, unless a passkey that was pinned at the console signed it. Nobody has this
//! passkey's private half, so nothing here may be taken.

use kh_core::root::RunDoc;
use kh_hostd::records::Approval;
use kh_hostd::trust::{Signed, Trust};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static TRUST: LazyLock<Trust> = LazyLock::new(|| {
    serde_json::from_str(include_str!("root_trust.json")).expect("the file is a Trust")
});

fuzz_target!(|data: (bool, &str, &str, &str, Option<&str>)| {
    let (known, terms, nonce, assertion, section) = data;
    let passkey = if known { "pk_1" } else { nonce };
    // Mostly a good number, so that the signature itself is reached.
    let nonce = if nonce.len() == 64 {
        nonce.to_owned()
    } else {
        "09".repeat(32)
    };
    let mut t = TRUST.clone();
    let signed = Signed {
        passkey: passkey.to_owned(),
        terms: terms.to_owned(),
        nonce: nonce.clone(),
        assertion: assertion.to_owned(),
    };
    assert!(t.take_policy(&signed, section).is_err());
    assert!(t.take_passkey(t.keys()[0].clone(), &signed).is_err());
    if let Ok(doc) = RunDoc::parse(terms) {
        let a = Approval {
            passkey: passkey.to_owned(),
            nonce,
            assertion: assertion.to_owned(),
        };
        assert!(t.check_run(&doc, &a).is_err());
    }
    assert_eq!(t.section(), TRUST.section());
    assert!(t.pending().is_none() && t.pending_keys().is_empty() && t.keys().len() == 1);
});
