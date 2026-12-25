//! End-to-end tests of the kh binary against the mock server.

mod common;

use common::{Behaviour, KhExt, LOAN_ID, Mock, REQUEST_ID, TOKEN};
use serde_json::json;

const WHY: &str = "Push the release tag to the forge";
const VALUE: &str = "s3cr3t-VALUE-0123456789";

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn there_is_no_command_that_receives_a_value() {
    let m = Mock::start(common::behaviour());
    for cmd in [
        "show", "print", "cat", "read", "reveal", "value", "run", "get", "exec", "env",
    ] {
        let out = m.kh(&[cmd, "forge-token", "--why", WHY]);
        assert_eq!(out.status.code(), Some(2), "{cmd}");
        assert!(!text(&out.stdout).contains(VALUE), "{cmd}");
        assert!(!text(&out.stderr).contains(VALUE), "{cmd}");
    }
    let help = text(&m.kh(&["--help"]).stdout);
    for gone in ["kh run", "kh get", "to-file", "environment"] {
        assert!(!help.contains(gone), "help still mentions {gone}");
    }
    assert!(m.reads().is_empty());
}

#[test]
fn request_then_wait_until_approved() {
    let m = Mock::start(Behaviour {
        pending_polls: 2,
        ..common::behaviour()
    });
    let out = m.kh(&[
        "request",
        "forge-token",
        "--for",
        "1h",
        "--uses",
        "5",
        "--why",
        WHY,
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains(&format!("kh wait {REQUEST_ID}")));
    let body = &m.calls()[0].body;
    assert_eq!(
        body,
        &json!({"key": "forge-token", "duration_secs": 3600, "uses": 5, "reason": WHY})
    );

    let out = m.kh(&["wait", REQUEST_ID, "--min-interval-ms", "10"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains(LOAN_ID));
    let polls = m.calls().iter().filter(|c| c.method == "GET").count();
    assert_eq!(polls, 3);
}

#[test]
fn wait_exits_3_when_declined_and_shows_the_note_cleaned() {
    let m = Mock::start(Behaviour {
        final_state: "declined",
        ..common::behaviour()
    });
    let out = m.kh(&["wait", REQUEST_ID]);
    assert_eq!(out.status.code(), Some(3));
    assert!(text(&out.stdout).contains("not today"));
}

#[test]
fn wait_exits_4_when_still_pending() {
    let m = Mock::start(Behaviour {
        pending_polls: 1000,
        ..common::behaviour()
    });
    let out = m.kh(&[
        "wait",
        REQUEST_ID,
        "--timeout",
        "1s",
        "--min-interval-ms",
        "100",
    ]);
    assert_eq!(out.status.code(), Some(4));
}

#[test]
fn request_new_sends_the_kind_with_an_underscore() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&[
        "request",
        "--new",
        "--service",
        "Grafana on the lab network",
        "--kind",
        "api-key",
        "--access",
        "read-only",
        "--for",
        "30m",
        "--uses",
        "2",
        "--why",
        WHY,
        "--json",
    ]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body = &m.calls()[0].body;
    assert_eq!(body["kind"], "api_key");
    assert_eq!(body["duration_secs"], 1800);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["state"], "pending");
}

#[test]
fn cancel_and_return_check_ids_first() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&["cancel", "r_../../admin"]);
    assert_eq!(out.status.code(), Some(2));
    let out = m.kh(&["return", "L_01JFZ3Q8W2K7M4N6P8R0S2T4V7"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(m.calls().is_empty());
    let out = m.kh(&["cancel", REQUEST_ID]);
    assert!(text(&out.stdout).contains("cancelled"));
    let out = m.kh(&["return", LOAN_ID]);
    assert!(text(&out.stdout).contains("revoked"));
}

#[test]
fn whoami_output_is_cleaned_of_direction_marks() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&["whoami"]);
    assert!(out.status.success());
    let s = text(&out.stdout);
    assert!(!s.contains('\u{202E}'));
}

#[test]
fn plain_http_to_a_public_address_is_refused_before_connecting() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kh"))
        .env_clear()
        .env("KH_URL", "http://203.0.113.9:8080")
        .env("KH_TOKEN", TOKEN)
        .arg("whoami")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(78));
    assert!(text(&out.stderr).contains("refusing plain HTTP"));
}

#[test]
fn a_wrong_token_is_reported_without_echoing_it() {
    let m = Mock::start(common::behaviour());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_kh"))
        .env_clear()
        .env("KH_URL", &m.url)
        .env("KH_TOKEN", "kh_wrong-token-value")
        .arg("status")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(77));
    assert!(!text(&out.stderr).contains("wrong-token-value"));
    assert!(text(&out.stderr).contains("unauthorized"));
}

#[test]
fn request_refuses_loans_shorter_than_a_minute_or_longer_than_a_day() {
    let m = Mock::start(common::behaviour());
    for d in ["30s", "25h"] {
        let out = m.kh(&[
            "request",
            "forge-token",
            "--for",
            d,
            "--uses",
            "1",
            "--why",
            WHY,
        ]);
        assert_eq!(out.status.code(), Some(2), "{d}");
    }
    assert!(m.calls().is_empty());
}

#[test]
fn report_refuses_a_note_that_looks_like_a_secret_before_sending() {
    let m = Mock::start(common::behaviour());
    for note in [
        "the forge refused s3cr3tV4lue9aBcDeFgHiJkL today",
        "got 401 using password=hunter2 on the push",
        "short",
    ] {
        let out = m.kh(&["report", LOAN_ID, "--note", note]);
        assert_eq!(out.status.code(), Some(2), "{note}");
        assert!(!text(&out.stderr).contains("hunter2") && !text(&out.stderr).contains("s3cr3t"));
    }
    assert!(m.calls().is_empty());
}

#[test]
fn report_once_and_explain_a_second_report() {
    let m = Mock::start(common::behaviour());
    let note = "The forge answered 401 unauthorized to the push";
    let out = m.kh(&["report", LOAN_ID, "--note", note]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("--retry-of"));
    assert_eq!(
        m.calls()[0].body,
        json!({"outcome": "failed", "note": note})
    );
    let out = m.kh(&["report", LOAN_ID, "--note", note]);
    assert_eq!(out.status.code(), Some(77));
    assert!(
        text(&out.stderr).contains("already reported"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn retry_of_is_sent_and_an_uninvited_retry_is_explained() {
    let m = Mock::start(common::behaviour());
    let args = [
        "request",
        "forge-token",
        "--for",
        "1h",
        "--uses",
        "5",
        "--why",
        WHY,
        "--retry-of",
        REQUEST_ID,
    ];
    let out = m.kh(&args);
    assert_eq!(out.status.code(), Some(77));
    assert!(
        text(&out.stderr).contains("invite one retry"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(m.calls()[0].body["retry_of"], REQUEST_ID);

    let m = Mock::start(Behaviour {
        retry_invited: true,
        ..common::behaviour()
    });
    assert!(m.kh(&args).status.success());
    let out = m.kh(&[
        "request",
        "forge-token",
        "--for",
        "1h",
        "--uses",
        "5",
        "--why",
        WHY,
        "--retry-of",
        "r_bad",
    ]);
    assert_eq!(out.status.code(), Some(2));
}

/// The key pair, and what of it leaves the machine.
#[cfg(unix)]
#[test]
fn the_ssh_key_is_made_once_and_only_its_public_half_is_sent() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join(".config/keyholder/ssh_ed25519");
    let kh = |m: &Mock, args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_kh"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("KH_URL", &m.url)
            .env("KH_TOKEN", TOKEN)
            .args(args)
            .output()
            .unwrap()
    };
    let m = Mock::start(common::behaviour());
    let out = kh(&m, &["ssh", "key"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    let (line, print) = shown.trim().split_once('\n').unwrap();
    assert!(line.starts_with("ssh-ed25519 AAAA") && print.starts_with("SHA256:"));
    assert_ne!(
        print, "SHA256:other",
        "it shows its own key, not the server's word"
    );

    // What was made is private, and `ssh-keygen` reads it as the same key.
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&path), mode(path.parent().unwrap())), (0o600, 0o700));
    let own = std::process::Command::new("ssh-keygen")
        .args(["-l", "-f"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(text(&own.stdout).contains(print), "{}", text(&own.stdout));
    let private = std::fs::read_to_string(&path).unwrap();
    let sent = m.calls();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].body, json!({ "public_key": line }));
    for out in [&out.stdout, &out.stderr] {
        assert!(!text(out).contains(private.lines().nth(1).unwrap()));
    }

    // The same one the next time.
    assert_eq!(text(&kh(&m, &["ssh", "key"]).stdout), shown);
    // If Keyholder refuses another one, the old pair stays.
    let refuses = Mock::start(Behaviour {
        read_error: Some((
            429,
            json!({"error": {"code": "rate_limited", "message": "too many"}}),
        )),
        ..common::behaviour()
    });
    assert_eq!(
        kh(&refuses, &["ssh", "key", "--new"]).status.code(),
        Some(77)
    );
    assert_eq!(text(&kh(&m, &["ssh", "key"]).stdout), shown);
    // Another one on request, as JSON.
    let out = kh(&m, &["ssh", "key", "--new", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_ne!(v["fingerprint"], print);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(
        std::fs::read_dir(path.parent().unwrap()).unwrap().count(),
        1
    );

    // One that others can read isn't used.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let before = m.calls().len();
    assert_eq!(kh(&m, &["ssh", "key"]).status.code(), Some(78));
    assert_eq!(m.calls().len(), before);
}
