//! A crate cannot land without a no-leak decision.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::Path;

#[test]
fn every_crate_has_a_coverage_line_and_every_line_is_true() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut lines = BTreeMap::new();
    for l in std::fs::read_to_string(here.join("coverage.txt"))
        .unwrap()
        .lines()
    {
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (name, what) = l.split_once(": ").expect("`crate: what` lines");
        assert!(
            lines.insert(name.to_owned(), what.to_owned()).is_none(),
            "{name} twice"
        );
    }
    let mut crates = Vec::new();
    for e in std::fs::read_dir(here.parent().unwrap()).unwrap() {
        let e = e.unwrap();
        if e.path().join("Cargo.toml").is_file() {
            crates.push(e.file_name().into_string().unwrap());
        }
    }
    for c in &crates {
        let what = lines
            .get(c)
            .unwrap_or_else(|| panic!("crate {c} has no line in coverage.txt"));
        if what.starts_with("tests/") {
            assert!(here.join(what).is_file(), "{c}: {what} does not exist");
        } else {
            let ok = ["none ", "pending "]
                .iter()
                .any(|p| what.starts_with(p) && what.len() > p.len() + 10);
            assert!(
                ok,
                "{c}: write `none <why>` or `pending <what>`, with a reason"
            );
        }
    }
    for name in lines.keys() {
        assert!(
            crates.contains(name),
            "coverage.txt names {name}, which is not a crate"
        );
    }
}
