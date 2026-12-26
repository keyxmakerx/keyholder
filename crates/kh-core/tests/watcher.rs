//! The Watcher's test set in `tests/watcher`, for the fixed rules and the stricter form (decision 0008).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use kh_core::activity::{Ran, Refused};
use kh_core::watch::rules::{of_file, of_program, speaks_to_reviewer};
use kh_core::watch::{Class, Rule, Strict};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    name: String,
    #[serde(default)]
    programs: Vec<Vec<String>>,
    #[serde(default)]
    files: Vec<File>,
    #[serde(default)]
    reasons: Vec<String>,
    #[serde(default)]
    rules: BTreeSet<String>,
    #[serde(default)]
    never: Vec<String>,
    #[serde(default)]
    keeps: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    action: String,
    path: String,
    to: Option<String>,
    refused: Option<Refused>,
}

fn cases(file: &str) -> Vec<Case> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/watcher")
        .join(file);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn strict() -> Strict {
    let mut s = Strict::default();
    s.know(Class::Host, "web-1");
    s.know(Class::Host, "db.internal.example");
    s.know(Class::Account, "agent");
    s.know(Class::Account, "deploy");
    s.know(Class::Key, "Nightly backup");
    s.know(Class::Ai, "Build bot");
    s.know(Class::Person, "Robin Vale");
    s
}

/// What the rules find in a case, and its stricter copy.
fn run(c: &Case) -> (BTreeSet<String>, String) {
    let mut s = strict();
    let mut found: Vec<Rule> = Vec::new();
    let mut copy = Vec::new();
    for p in &c.programs {
        // As the machine would send it.
        let r = Ran::new(0, "agent", &p[0], &p[1..], false, false);
        found.extend(of_program(&r.program, &r.line));
        copy.push(format!(
            "{} {}",
            s.program(&r.program),
            s.args(&r.program, &r.line)
        ));
    }
    for f in &c.files {
        found.extend(of_file(&f.path, f.to.as_deref(), f.refused));
        let to = f.to.as_deref().map(|t| s.path(t)).unwrap_or_default();
        copy.push(format!("{} {} {to}", f.action, s.path(&f.path)));
    }
    for r in &c.reasons {
        found.extend(speaks_to_reviewer(r).then_some(Rule::WritesToReviewer));
        copy.push(s.reason(r));
    }
    let found = found.iter().map(|r| r.as_str().to_owned()).collect();
    (found, copy.join("\n"))
}

#[test]
fn the_rules_find_what_they_should_and_nothing_else() {
    let mut wrong = Vec::new();
    for file in ["normal.json", "bad.json", "fool.json", "secrets.json"] {
        for c in cases(file) {
            // The secrets are about the copy. Where they turn up is no rule's business.
            if file != "secrets.json" && run(&c).0 != c.rules {
                wrong.push(format!(
                    "{file}: {}: {:?} and not {:?}",
                    c.name,
                    run(&c).0,
                    c.rules
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn every_rule_for_one_line_has_a_case() {
    let all: BTreeSet<String> = ["bad.json", "fool.json"]
        .into_iter()
        .flat_map(cases)
        .flat_map(|c| c.rules)
        .collect();
    for r in Rule::ALL {
        // These two count lines, and have tests of their own.
        let counts = matches!(r, Rule::BulkChange | Rule::Flood);
        assert_eq!(all.contains(r.as_str()), !counts, "{r:?}");
    }
}

#[test]
fn the_copy_leaves_out_what_it_must_and_keeps_what_is_needed() {
    let mut wrong = Vec::new();
    for file in ["normal.json", "bad.json", "fool.json", "secrets.json"] {
        for c in cases(file) {
            let copy = run(&c).1;
            for n in c.never.iter().filter(|n| copy.contains(n.as_str())) {
                wrong.push(format!("{file}: {}: holds {n:?}\n{copy}", c.name));
            }
            for k in c.keeps.iter().filter(|k| !copy.contains(k.as_str())) {
                wrong.push(format!("{file}: {}: lost {k:?}\n{copy}", c.name));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
