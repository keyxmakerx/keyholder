//! The harness tested against itself: a detector that misses a leak is worse than none.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_noleak::{Encoding, Harness, Shape};

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64(alpha: &[u8; 64], bytes: &[u8], pad: bool) -> String {
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(char::from(alpha[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            for _ in c.len()..3 {
                s.push('=');
            }
        }
    }
    s
}

fn caught(shape: Shape, make: impl Fn(&str) -> Vec<u8>) -> Vec<Encoding> {
    let mut h = Harness::new();
    let m = h.plant("t", shape);
    h.observe("sink", &make(m.value()));
    h.findings().iter().map(|f| f.encoding).collect()
}

#[test]
fn raw_in_any_case_and_inside_other_text() {
    for shape in [
        Shape::Secret,
        Shape::AgentToken,
        Shape::VaultToken,
        Shape::Code,
    ] {
        assert!(
            caught(shape, |v| format!("ERROR token={v} rejected").into_bytes())
                .contains(&Encoding::Raw)
        );
        assert!(caught(shape, |v| v.to_ascii_uppercase().into_bytes()).contains(&Encoding::Raw));
    }
}

#[test]
fn transformed_copies() {
    let v = |f: fn(&str) -> String| caught(Shape::Secret, move |s| f(s).into_bytes());
    assert!(v(|s| s.chars().rev().collect()).contains(&Encoding::Reversed));
    assert!(v(|s| s.bytes().map(|b| format!("{b:02x}")).collect()).contains(&Encoding::Hex));
    assert!(v(|s| s.bytes().map(|b| format!("{b:02X}")).collect()).contains(&Encoding::Hex));
    assert!(v(|s| s.bytes().map(|b| format!("%{b:02X}")).collect()).contains(&Encoding::Percent));
}

#[test]
fn truncated_or_masked_copies() {
    let head = caught(Shape::Secret, |s| format!("{}****", &s[..16]).into_bytes());
    assert!(head.contains(&Encoding::Head));
    let tail = caught(Shape::Secret, |s| {
        format!("****{}", &s[s.len() - 14..]).into_bytes()
    });
    assert!(tail.contains(&Encoding::Tail));
    // A short, classic mask such as "first 4, last 4" is not a leak.
    let masked = caught(Shape::Secret, |s| {
        format!("{}…{}", &s[..4], &s[s.len() - 4..]).into_bytes()
    });
    assert!(masked.is_empty());
}

#[test]
fn base64_at_every_alignment_with_and_without_padding() {
    for lead in 0..3 {
        for tail in 0..3 {
            for shape in [
                Shape::Secret,
                Shape::AgentToken,
                Shape::VaultToken,
                Shape::Code,
            ] {
                for (alpha, want, pad) in [
                    (STD, Encoding::Base64Std, true),
                    (STD, Encoding::Base64Std, false),
                    (URL, Encoding::Base64Url, true),
                    (URL, Encoding::Base64Url, false),
                ] {
                    let found = caught(shape, |s| {
                        let mut bytes = vec![b'x'; lead];
                        bytes.extend_from_slice(s.as_bytes());
                        bytes.extend(std::iter::repeat_n(b'y', tail));
                        format!("Authorization: Basic {}", b64(alpha, &bytes, pad)).into_bytes()
                    });
                    assert!(
                        found.contains(&want),
                        "lead {lead} tail {tail} {shape:?} {want} pad {pad}"
                    );
                }
            }
        }
    }
}

#[test]
fn clean_output_passes_and_hash_of_a_marker_is_not_the_marker() {
    let mut h = Harness::new();
    let m = h.plant("agent token", Shape::AgentToken);
    h.observe_str(
        "page",
        "<html><title>Keyholder</title>kh_ is the token prefix</html>",
    );
    h.observe("db", &sha_hex(m.value()).into_bytes());
    h.assert_clean();
}

fn sha_hex(s: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn markers_are_unique_and_shaped() {
    let mut h = Harness::new();
    let a = h.plant("a", Shape::AgentToken);
    let b = h.plant("a", Shape::AgentToken);
    assert_ne!(a.value(), b.value());
    assert!(a.value().starts_with("kh_"));
    assert!(h.plant("v", Shape::VaultToken).value().starts_with("hvs."));
    let code = h.plant("c", Shape::Code);
    assert_eq!(code.value().len(), 19);
}

#[test]
fn a_report_never_holds_a_value() {
    let mut h = Harness::new();
    let m = h.plant("deploy key", Shape::Secret);
    h.observe_str("log line 3", &format!("using {}", m.value()));
    let report = h.check().unwrap_err();
    let text = format!("{report} {report:?} {h:?} {m:?}");
    assert!(text.contains("deploy key") && text.contains("log line 3"));
    assert!(!text.contains(m.value()), "a report printed a marker value");
}

#[test]
fn observing_nothing_fails() {
    let mut h = Harness::new();
    h.plant("x", Shape::Secret);
    assert!(h.check().is_err());
}

#[test]
fn directories_are_searched_in_files_names_and_sqlite_sidecars() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = Harness::new();
    let m = h.plant("loan token", Shape::VaultToken);
    std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
    std::fs::write(
        dir.path().join("a/b/keyholder.db-wal"),
        [&[0u8; 100][..], m.value().as_bytes()].concat(),
    )
    .unwrap();
    std::fs::write(dir.path().join("a/clean"), "nothing").unwrap();
    std::fs::write(dir.path().join(format!("{}.tmp", m.value())), "x").unwrap();
    h.observe_dir("/data", dir.path()).unwrap();
    let sinks: Vec<_> = h.findings().iter().map(|f| f.sink.clone()).collect();
    assert!(sinks.iter().any(|s| s.contains("keyholder.db-wal")));
    assert!(sinks.iter().any(|s| s.contains("(file name)")));
    assert!(!sinks.iter().any(|s| s.contains("clean")));
}

#[test]
fn captured_writers_are_read() {
    use std::io::Write;
    let mut h = Harness::new();
    let m = h.plant("t", Shape::Secret);
    let mut cap = kh_noleak::Capture::new();
    writeln!(cap, "INFO started").unwrap();
    h.observe_capture("log", &cap);
    h.assert_clean();
    writeln!(cap, "WARN bad value {}", m.value()).unwrap();
    h.observe_capture("log", &cap);
    assert!(h.check().is_err());
}
