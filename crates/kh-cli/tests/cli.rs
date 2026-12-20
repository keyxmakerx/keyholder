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
fn run_puts_the_value_in_the_environment_and_masks_it() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&[
        "run", "forge-token", "--why", WHY, "--",
        "sh", "-c",
        r#"echo "out:$KH_SECRET"; echo "err:$KH_SECRET" >&2; printf '%s' "$KH_SECRET" | fold -w 3; echo; echo "len:${#KH_SECRET}"; echo "token:${KH_TOKEN:-none} url:${KH_URL:-none}""#,
    ]);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stdout.contains(VALUE) && !stderr.contains(VALUE));
    assert!(stdout.contains("out:[masked by kh]"), "{stdout}");
    assert!(stderr.contains("err:[masked by kh]"), "{stderr}");
    assert!(
        stdout.contains(&format!("len:{}", VALUE.len())),
        "the child saw the whole value"
    );
    assert!(
        stdout.contains("token:none url:none"),
        "kh's settings leaked into the child: {stdout}"
    );
    assert!(!stdout.contains(TOKEN) && !stderr.contains(TOKEN));

    let reads = m.reads();
    assert_eq!(reads.len(), 1);
    let body = &reads[0].body;
    assert_eq!(body["key"], "forge-token");
    assert_eq!(body["reason"], WHY);
    assert_eq!(body["argv"][0], "sh");
    assert_eq!(body["client_sha256"], common::own_hash());
}

#[test]
fn run_passes_on_the_exit_code() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&[
        "run",
        "forge-token",
        "--why",
        WHY,
        "--",
        "sh",
        "-c",
        "exit 7",
    ]);
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn run_spends_no_use_on_a_missing_program() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&[
        "run",
        "forge-token",
        "--why",
        WHY,
        "--",
        "no-such-program-kh-test",
    ]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("no use was spent"));
    assert!(m.reads().is_empty());
}

#[test]
fn run_refuses_a_short_reason_without_calling_the_server() {
    let m = Mock::start(common::behaviour());
    let out = m.kh(&["run", "forge-token", "--why", "because", "--", "true"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("at least 15"));
    assert!(m.calls().is_empty());
}

#[test]
fn run_refuses_a_reason_with_a_direction_mark() {
    let m = Mock::start(common::behaviour());
    let why = "Push the release \u{202E}tag to the forge";
    let out = m.kh(&["run", "forge-token", "--why", why, "--", "true"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(m.calls().is_empty());
}

#[test]
fn run_and_get_refuse_when_this_build_is_not_published() {
    let m = Mock::start(Behaviour {
        published: vec!["0".repeat(64)],
        ..common::behaviour()
    });
    let out = m.kh(&["run", "forge-token", "--why", WHY, "--", "true"]);
    assert_eq!(out.status.code(), Some(79), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("not one of the builds"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v");
    let out = m.kh(&[
        "get",
        "forge-token",
        "--why",
        WHY,
        "--to-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(79));
    assert!(!path.exists());
    assert!(m.reads().is_empty());
}

#[test]
fn an_unlisted_build_may_read_when_enforcement_is_off() {
    let m = Mock::start(Behaviour {
        enforce: false,
        published: vec![],
        ..common::behaviour()
    });
    let out = m.kh(&["run", "forge-token", "--why", WHY, "--", "true"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(m.reads().len(), 1);
}

#[test]
fn run_sets_login_fields_and_env_blobs() {
    let m = Mock::start(Behaviour {
        kind: "login",
        fields: json!({"username": "deploy-user", "password": "pa55word-xyz"}),
        ..common::behaviour()
    });
    let out = m.kh(&[
        "run",
        "db",
        "--why",
        WHY,
        "--env",
        "DB",
        "--",
        "sh",
        "-c",
        r#"echo "${#DB_USERNAME} ${#DB_PASSWORD} $DB_PASSWORD""#,
    ]);
    assert_eq!(text(&out.stdout).trim(), "11 12 [masked by kh]");

    let m = Mock::start(Behaviour {
        kind: "env",
        fields: json!({"value": "# app\nAPI_KEY=abcd-efgh-1234\nexport REGION=\"eu-west\"\n"}),
        ..common::behaviour()
    });
    let out = m.kh(&[
        "run",
        "app-env",
        "--why",
        WHY,
        "--",
        "sh",
        "-c",
        r#"echo "$REGION ${#API_KEY}""#,
    ]);
    assert_eq!(text(&out.stdout).trim(), "[masked by kh] 14");
}

#[test]
fn run_refuses_an_env_blob_that_sets_ld_preload() {
    let m = Mock::start(Behaviour {
        kind: "env",
        fields: json!({"value": "LD_PRELOAD=/tmp/evil.so\n"}),
        ..common::behaviour()
    });
    let out = m.kh(&["run", "app-env", "--why", WHY, "--", "sh", "-c", "echo ran"]);
    assert!(!out.status.success());
    assert!(!text(&out.stdout).contains("ran"));
    assert!(!text(&out.stderr).contains("evil"));
}

#[test]
fn get_writes_a_new_0600_file_and_prints_nothing_of_the_value() {
    let m = Mock::start(common::behaviour());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token.txt");
    let p = path.to_str().unwrap();
    let out = m.kh(&["get", "forge-token", "--why", WHY, "--to-file", p]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), VALUE);
    assert!(!text(&out.stdout).contains(VALUE) && !text(&out.stderr).contains(VALUE));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(m.reads()[0].body.get("argv").is_none());

    // A second get to the same path is refused before any read.
    let out = m.kh(&["get", "forge-token", "--why", WHY, "--to-file", p]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("already exists"));
    assert_eq!(m.reads().len(), 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), VALUE);
}

#[test]
fn get_removes_the_file_when_the_read_is_refused() {
    let m = Mock::start(Behaviour {
        read_error: Some((
            409,
            json!({"error": {"code": "no_usable_loan", "message": "no active loan with uses left for that key"}}),
        )),
        ..common::behaviour()
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v");
    let out = m.kh(&[
        "get",
        "forge-token",
        "--why",
        WHY,
        "--to-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(77));
    assert!(text(&out.stderr).contains("no_usable_loan"));
    assert!(!path.exists());
}

#[test]
fn there_is_no_command_that_prints_a_value() {
    let m = Mock::start(common::behaviour());
    for cmd in ["show", "print", "cat", "read", "reveal", "value"] {
        let out = m.kh(&[cmd, "forge-token"]);
        assert_eq!(out.status.code(), Some(2), "{cmd}");
    }
    let out = m.kh(&["get", "forge-token", "--why", WHY]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "get without --to-file must be refused"
    );
    let out = m.kh(&[
        "get",
        "forge-token",
        "--why",
        WHY,
        "--to-file",
        "/dev/stdout",
    ]);
    assert_ne!(out.status.code(), Some(0));
    assert!(!text(&out.stdout).contains(VALUE));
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
