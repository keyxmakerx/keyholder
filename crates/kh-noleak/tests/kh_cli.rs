//! No-leak scenarios for `kh-cli`.
//!
//! The mock Keyholder server from kh-cli's own tests hands out a planted
//! marker as a key's value. `kh run` then runs commands that print it in the
//! ways masking promises to catch: whole, split across many writes, in the
//! middle of a line, and after a long prefix that ordinary output shares. The
//! command's stdout and stderr, `kh`'s own notes, its errors, the `Debug`
//! output of everything that holds a value, and any file `kh get` refused to
//! write or removed must hold no marker.
//!
//! What masking does not promise is not tested here: a command can always
//! print a value in a form the masker does not know (spec 6.4).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../kh-cli/tests/common/mock.rs"]
mod mock;

use kh_cli::api::{Api, ReadResult};
use kh_cli::config::Settings;
use kh_cli::getfile::{GetArgs, get_to};
use kh_cli::mask::{Masker, Patterns};
use kh_cli::run::{RunArgs, Sinks, run_to};
use kh_cli::secret::Secret;
use kh_noleak::{Capture, Harness, Marker, Shape};
use mock::{Behaviour, Mock};
use serde_json::json;

const WHY: &str = "Deploy the release to the staging host";

/// A long, ordinary prefix that the value starts with, so the masker has to
/// hold output back without losing it.
const PREFIX: &str = "https://forge.example.test/api/v1/repos/";

fn published() -> Behaviour {
    Behaviour {
        published: vec![kh_cli::selfhash::own_sha256().unwrap()],
        ..Behaviour::default()
    }
}

fn api(m: &Mock, token: &str) -> Api {
    Api::new(Settings {
        server: m.url.clone(),
        token: Secret::new(token.to_owned()),
        ca_file: None,
    })
    .unwrap()
}

/// Runs `sh -c script` through `kh run`, shows the harness everything it
/// wrote, and returns the exit code and what reached stdout and stderr.
fn run_script(h: &mut Harness, m: &Mock, name: &str, env: &str, script: &str) -> (i32, String) {
    let out = Capture::new();
    let err = Capture::new();
    let code = run_to(
        &api(m, mock::TOKEN),
        &RunArgs {
            key: "forge-token".into(),
            loan: None,
            why: WHY.into(),
            env: env.into(),
            argv: vec!["sh".into(), "-c".into(), script.into()],
        },
        Sinks {
            out: Box::new(out.clone()),
            err: Box::new(err.clone()),
        },
    )
    .unwrap();
    h.observe_capture(&format!("{name}: stdout"), &out);
    h.observe_capture(&format!("{name}: stderr and kh's notes"), &err);
    let mut both = out.bytes();
    both.extend(err.bytes());
    (code, String::from_utf8_lossy(&both).into_owned())
}

fn single(m: &Marker, prefix: &str) -> Behaviour {
    Behaviour {
        fields: json!({ "value": format!("{prefix}{}", m.value()) }),
        ..published()
    }
}

#[test]
fn kh_run_masks_the_value_however_it_is_printed() {
    let mut h = Harness::new();
    let m = h.plant("loaned value", Shape::Secret);
    let mock = Mock::start(single(&m, ""));
    let scripts = [
        ("whole, stdout", r#"echo "$KH_SECRET""#),
        ("whole, stderr", r#"echo "$KH_SECRET" >&2"#),
        ("middle of a line", r#"echo "token=$KH_SECRET; done""#),
        (
            "split across two writes",
            r#"printf '%s' "$KH_SECRET" | cut -c1-9 | tr -d '\n'; sleep 0.2; printf '%s\n' "$KH_SECRET" | cut -c10-"#,
        ),
        (
            "one byte per write",
            r#"printf '%s\n' "$KH_SECRET" | fold -w1 | while IFS= read -r c; do printf '%s' "$c"; done; echo"#,
        ),
        (
            "twice, both streams",
            r#"echo "$KH_SECRET$KH_SECRET"; echo "$KH_SECRET" 1>&2"#,
        ),
        ("the whole environment", "env"),
    ];
    for (name, script) in scripts {
        let (code, text) = run_script(&mut h, &mock, name, "KH_SECRET", script);
        assert_eq!(code, 0, "{name}");
        // The value did reach the output and was masked, so the scenario tests something.
        assert!(
            text.contains("[masked by kh]"),
            "{name}: nothing was masked"
        );
    }
    h.assert_clean();
}

#[test]
fn kh_run_masks_a_value_that_shares_a_long_prefix_with_ordinary_output() {
    let mut h = Harness::new();
    let m = h.plant("value with a common prefix", Shape::Secret);
    let mock = Mock::start(single(&m, PREFIX));
    let out = Capture::new();
    let code = run_to(
        &api(&mock, mock::TOKEN),
        &RunArgs {
            key: "forge-token".into(),
            loan: None,
            why: WHY.into(),
            env: "URL".into(),
            argv: vec![
                "sh".into(),
                "-c".into(),
                format!(r#"echo "{PREFIX}ordinary-path"; echo "$URL"; printf '%s' "{PREFIX}"; sleep 0.2; echo almost"#),
            ],
        },
        Sinks {
            out: Box::new(out.clone()),
            err: Box::new(Capture::new()),
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    h.observe_capture("common prefix: stdout", &out);
    h.assert_clean();
    // The ordinary output must still come through whole.
    let text = String::from_utf8(out.bytes()).unwrap();
    assert!(text.contains(&format!("{PREFIX}ordinary-path")), "{text}");
    assert!(text.contains(&format!("{PREFIX}almost")), "{text}");
}

#[test]
fn kh_run_masks_login_fields_and_env_blob_values() {
    let mut h = Harness::new();
    let user = h.plant("login username", Shape::Secret);
    let pass = h.plant("login password", Shape::Secret);
    let mock = Mock::start(Behaviour {
        kind: "login",
        fields: json!({"username": user.value(), "password": pass.value()}),
        ..published()
    });
    run_script(
        &mut h,
        &mock,
        "login",
        "DB",
        r#"echo "$DB_USERNAME:$DB_PASSWORD"; env"#,
    );

    let api_key = h.plant("env blob value", Shape::Secret);
    let mock = Mock::start(Behaviour {
        kind: "env",
        fields: json!({"value": format!("# app\nAPI_KEY={}\nREGION=eu-west-1\n", api_key.value())}),
        ..published()
    });
    run_script(
        &mut h,
        &mock,
        "env blob",
        "KH_SECRET",
        r#"echo "key=$API_KEY"; env"#,
    );
    h.assert_clean();
}

#[test]
fn kh_errors_and_notes_do_not_echo_values_or_tokens() {
    let mut h = Harness::new();
    // A value that is really padded base64: a parser that splits on `=` would
    // take it for a variable name and echo it in its error.
    let blob = h.plant("env blob that is a bare value", Shape::Secret);
    let mock = Mock::start(Behaviour {
        kind: "env",
        fields: json!({"value": format!("{}+/A==\n", blob.value())}),
        ..published()
    });
    let err = Capture::new();
    let e = run_to(
        &api(&mock, mock::TOKEN),
        &RunArgs {
            key: "app-env".into(),
            loan: None,
            why: WHY.into(),
            env: "KH_SECRET".into(),
            argv: vec!["true".into()],
        },
        Sinks {
            out: Box::new(Capture::new()),
            err: Box::new(err.clone()),
        },
    )
    .unwrap_err();
    h.observe_value("bad env blob error", &e);
    h.observe_capture("bad env blob: kh's notes", &err);

    // A token the server does not know.
    let token = h.plant("agent token", Shape::AgentToken);
    let mock = Mock::start(published());
    let a = api(&mock, token.value());
    h.observe_debug("Api holding the token", &a);
    h.observe_value("wrong token error", &a.status().unwrap_err());
    let e = kh_cli::config::Settings::load(kh_cli::config::Sources {
        server: Some(mock.url.clone()),
        token: Some(format!("{} with a space", token.value())),
        ..Default::default()
    })
    .unwrap_err();
    h.observe_value("malformed token error", &e);

    // The answer to a read, and the masker built from it.
    let value = h.plant("value in a read answer", Shape::Secret);
    let read: ReadResult = serde_json::from_value(json!({
        "fields": {"value": value.value()}, "kind": "api_key",
        "loan": {"id": mock::LOAN_ID, "state": "active", "uses_left": 1, "expires_at": "2026-12-19T19:00:00.000Z"},
        "use": {"id": "u_01jfz3q8w2k7m4n6p8r0s2t4va", "n": 1}
    }))
    .unwrap();
    h.observe_debug("ReadResult", &read);
    let (patterns, _) = Patterns::new([("KH_SECRET", value.value())]);
    let patterns = patterns.unwrap();
    h.observe_debug("Patterns", &patterns);
    let mut masker = Masker::new(patterns);
    masker.push(&value.value().as_bytes()[..10], &mut Vec::new());
    h.observe_debug("Masker holding part of a value", &masker);
    h.assert_clean();
}

#[test]
fn kh_get_leaves_no_value_in_a_file_it_did_not_write() {
    let mut h = Harness::new();
    let m = h.plant("value for kh get", Shape::Secret);
    let dir = tempfile::tempdir().unwrap();

    // The path exists: refused before the read, and the file is untouched.
    let mock = Mock::start(single(&m, ""));
    let taken = dir.path().join("taken");
    std::fs::write(&taken, "an older file").unwrap();
    let notes = Capture::new();
    let args = |to: &std::path::Path| GetArgs {
        key: "forge-token".into(),
        loan: None,
        why: WHY.into(),
        to_file: to.to_owned(),
        field: None,
    };
    let e = get_to(&api(&mock, mock::TOKEN), &args(&taken), &mut notes.clone()).unwrap_err();
    h.observe_value("get to an existing path", &e);
    assert!(mock.reads().is_empty());

    // The read is refused: the new file is removed again.
    let mock = Mock::start(Behaviour {
        read_error: Some((
            409,
            json!({"error": {"code": "no_usable_loan", "message": "no active loan with uses left for that key"}}),
        )),
        ..single(&m, "")
    });
    let e = get_to(
        &api(&mock, mock::TOKEN),
        &args(&dir.path().join("refused")),
        &mut notes.clone(),
    )
    .unwrap_err();
    h.observe_value("get with a refused read", &e);
    assert!(!dir.path().join("refused").exists());

    // A field that is not there: the use is spent, but nothing is written.
    let mock = Mock::start(single(&m, ""));
    let mut a = args(&dir.path().join("no-field"));
    a.field = Some("password".into());
    let e = get_to(&api(&mock, mock::TOKEN), &a, &mut notes.clone()).unwrap_err();
    h.observe_value("get of a missing field", &e);
    assert!(!dir.path().join("no-field").exists());

    h.observe_capture("kh get notes", &notes);
    h.observe_dir("directory of refused writes", dir.path())
        .unwrap();

    // A successful get writes the value only to its own file; its note holds none.
    let written = tempfile::tempdir().unwrap();
    let notes = Capture::new();
    get_to(
        &api(&mock, mock::TOKEN),
        &args(&written.path().join("v")),
        &mut notes.clone(),
    )
    .unwrap();
    h.observe_capture("successful get: kh's note", &notes);
    h.assert_clean();
    assert_eq!(
        std::fs::read_to_string(written.path().join("v")).unwrap(),
        m.value()
    );
}
