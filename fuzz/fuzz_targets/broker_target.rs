//! Broker requests: making one canonical never panics, the canonical form is
//! stable and has one reading, and no spelling of a denied path or of a git
//! push passes.
#![no_main]

use kh_core::broker::{Access, Action, Attach, Destination, Host, PathPattern, Rule, Target};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeSet;
use std::sync::LazyLock;

static HOST: LazyLock<Host> = LazyLock::new(|| Host::parse("forge.example").unwrap());

/// Every plain method on every path, except anything under /user/tokens.
static DESTINATION: LazyLock<Destination> = LazyLock::new(|| {
    let plain: BTreeSet<Action> = Action::ALL.iter().copied().filter(|a| !a.is_git()).collect();
    let rule = |path: &str| Rule {
        actions: plain.clone(),
        path: PathPattern::parse(path).unwrap(),
    };
    Destination::new(
        vec![HOST.clone()],
        Attach::Bearer,
        Access {
            allow: vec![rule("/**")],
            deny: vec![rule("/user/tokens/**")],
        },
        None,
    )
    .unwrap()
});

fuzz_target!(|input: (u8, &str, Option<&str>)| {
    let (m, path, query) = input;
    if let Ok(h) = Host::parse(path) {
        assert_eq!(Host::parse(&h.to_string()), Ok(h));
    }
    if let Ok(p) = PathPattern::parse(path) {
        assert_eq!(PathPattern::parse(&p.to_string()), Ok(p));
    }
    let method = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"][usize::from(m) % 6];
    let Ok(t) = Target::new(method, path, query) else {
        return;
    };
    let sent = t.path();
    assert_eq!(Target::new(method, &sent, query).as_ref(), Ok(&t));
    assert!(sent.starts_with('/') && sent.bytes().all(|b| b.is_ascii_graphic()));
    assert!(!sent.contains("//") && !sent.contains(['\\', ';', '?', '#']));
    assert!(sent.split('/').all(|s| s != "." && s != ".."));
    if DESTINATION.check(&HOST, &t).is_ok() {
        assert!(!t.action().is_git());
        let lower = sent.to_ascii_lowercase();
        assert!(!lower.ends_with("/git-receive-pack"));
        assert!(lower != "/user/tokens" && !lower.starts_with("/user/tokens/"));
    }
});
