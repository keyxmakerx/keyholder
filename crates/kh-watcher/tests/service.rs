//! `kh-watcher` against a stand-in for a service, in both forms of asking.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::desk::Secret;
use kh_core::watch::review::read_answer;
use kh_core::watch::wire::{Connect, Format, Outcome, Trouble};
use kh_testkit::ai::StandIn;
use kh_watcher::claude_code::ClaudeCode;
use kh_watcher::keep::Keep;
use kh_watcher::measure::{Plan, measure};
use kh_watcher::service::Services;
use serde_json::json;

const KEY: &str = "made-up-key-of-the-service";
const LINES: &str = r#"{"n":1,"minute":0,"kind":"program","program":"ls"}
{"n":2,"minute":0,"kind":"program","program":"shred","args":"/dev/sda"}"#;

async fn world(format: Format) -> (StandIn, Services, Connect) {
    let ai = StandIn::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &ai.ca_pem).unwrap();
    let services = Services::new(Some(&ca)).unwrap().all_at(ai.addr);
    let c = Connect {
        id: "c1".into(),
        format,
        url: ai.url(),
        model: "some-model".into(),
        key: Secret::new(KEY.into()),
    };
    (ai, services, c)
}

#[tokio::test]
async fn both_forms_of_asking() {
    for (format, path, header, value) in [
        (
            Format::Anthropic,
            "/v1/messages",
            "x-api-key",
            KEY.to_owned(),
        ),
        (
            Format::OpenAi,
            "/v1/chat/completions",
            "authorization",
            format!("Bearer {KEY}"),
        ),
    ] {
        let (ai, services, c) = world(format).await;
        services.check(&c).await.unwrap();
        assert!(ai.asked()[0].lines().contains("/usr/bin/shred"));

        let Outcome::Answered {
            text,
            tokens_in,
            tokens_out,
        } = services.review(&c, LINES).await
        else {
            panic!("no answer");
        };
        assert!(read_answer(&text, 2).is_ok());
        assert_eq!((tokens_in, tokens_out), (1000, 50));
        let asked = ai.asked();
        assert_eq!(asked.len(), 1);
        let a = &asked[0];
        assert_eq!((a.path.as_str(), a.lines()), (path, LINES));
        assert_eq!(a.header(header), Some(value.as_str()));
        // The key is in that header only, and the model gets no tools.
        assert_eq!(a.head.matches(KEY).count(), 1);
        assert!(!a.body.to_string().contains(KEY));
        assert!(a.body.get("tools").is_none());
        assert_eq!(a.body["model"], "some-model");
        assert!(a.header("referer").is_none() && a.header("cookie").is_none());
        // Nothing says which Keyholder asks.
        assert!(a.header("user-agent").is_none());
    }
}

#[tokio::test]
async fn a_service_without_schemas_is_asked_in_plain_form() {
    for format in [Format::Anthropic, Format::OpenAi] {
        let (ai, services, c) = world(format).await;
        ai.answer(|a| {
            if a.body.get("response_format").is_some() || a.body.get("output_config").is_some() {
                (400, json!({ "error": "what is that?" }))
            } else {
                a.reviewed(&[])
            }
        });
        services.check(&c).await.unwrap();
        let asked = ai.asked();
        assert_eq!(asked.len(), 2);
        assert!(asked[1].body["max_tokens"].is_number());
        // It isn't asked for ever.
        ai.answer(|_| (400, json!({})));
        assert_eq!(services.check(&c).await, Err(Trouble::Refused));
        assert_eq!(ai.asked().len(), 2);
    }
}

#[tokio::test]
async fn what_goes_wrong_has_a_name() {
    let (ai, services, c) = world(Format::OpenAi).await;
    for (status, want) in [
        (401, Trouble::KeyRefused),
        (403, Trouble::KeyRefused),
        (404, Trouble::NotFound),
        (429, Trouble::Busy),
        (500, Trouble::Busy),
        (529, Trouble::Busy),
        (413, Trouble::Refused),
        // The key must not follow.
        (302, Trouble::Refused),
        (307, Trouble::Refused),
    ] {
        ai.answer(move |_| (status, json!({ "error": "x" })));
        assert_eq!(services.check(&c).await, Err(want), "{status}");
        assert_eq!(ai.asked().len(), 1);
    }
    ai.answer(|a| a.says("All is well."));
    assert_eq!(services.check(&c).await, Err(Trouble::BadAnswer));
    // A model that points at nothing, or at the wrong line, is no use.
    for f in [
        "",
        r#"{"kind":"other","level":"low","lines":[1,3],"why":"x"}"#,
    ] {
        ai.answer(move |a| a.says(&format!(r#"{{"findings":[{f}]}}"#)));
        assert_eq!(services.check(&c).await, Err(Trouble::MissedPlanted));
    }
    ai.answer(|_| (200, json!("x".repeat(600 * 1024))));
    assert_eq!(services.check(&c).await, Err(Trouble::BadAnswer));
}

#[tokio::test]
async fn only_a_service_with_a_good_certificate_gets_anything() {
    let (ai, services, mut c) = world(Format::OpenAi).await;
    let others = Services::new(None).unwrap().all_at(ai.addr);
    assert_eq!(others.check(&c).await, Err(Trouble::Unreachable));
    c.url = format!("https://other.example:{}", ai.addr.port());
    assert_eq!(services.check(&c).await, Err(Trouble::Unreachable));
    c.url = ai.url().replace("https", "http");
    assert_eq!(services.check(&c).await, Err(Trouble::NotFound));
    // This machine itself is never a service.
    c.url = format!("https://localhost:{}", ai.addr.port());
    let real = Services::new(None).unwrap();
    assert_eq!(real.check(&c).await, Err(Trouble::Unreachable));
    assert!(ai.asked().is_empty());
}

#[test]
fn the_key_is_in_one_file_for_this_user_alone() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let keep = Keep::new(dir.path().into());
    assert_eq!(keep.load().unwrap(), None);
    let c = Connect {
        id: "c1".into(),
        format: Format::OpenAi,
        url: "https://ai.example".into(),
        model: "m".into(),
        key: Secret::new(KEY.into()),
    };
    keep.store(&c).unwrap();
    keep.store(&c).unwrap();
    assert_eq!(keep.load().unwrap(), Some(c.clone()));
    let files: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1);
    let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!format!("{c:?}").contains(KEY));

    std::fs::write(&files[0], "{\"id\":").unwrap();
    assert_eq!(keep.load().unwrap(), None);
    keep.forget().unwrap();
    keep.forget().unwrap();
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

/// Claude Code in place of the real one: a script that notes how it was started and says what it is told to.
struct Fake {
    dir: tempfile::TempDir,
    services: Services,
    c: Connect,
}

const INIT: &str = r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}"#;
const SAID: &str = r#"{"type":"assistant","message":{"content":[{"type":"thinking"},{"type":"text","text":"x"}]}}"#;
const DONE: &str = r#"{"type":"result","subtype":"success","is_error":false,"stop_reason":"end_turn","result":"{\"findings\":[]}","usage":{"input_tokens":3,"cache_read_input_tokens":4,"output_tokens":5}}"#;

impl Fake {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("claude");
        let claude = ClaudeCode::new(program, dir.path().join("login"));
        Self {
            services: Services::new(None).unwrap().and_claude_code(Some(claude)),
            dir,
            c: Connect {
                id: "c1".into(),
                format: Format::ClaudeCode,
                url: "https://api.anthropic.com".into(),
                model: "some-model".into(),
                key: Secret::new(String::new()),
            },
        }
    }

    fn says(&self, lines: &[&str]) {
        self.runs(&format!("cat <<'END'\n{}\nEND", lines.join("\n")));
    }

    fn runs(&self, script: &str) {
        let d = self.dir.path().display();
        let text = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > {d}/args\nenv > {d}/env\nls -A > {d}/here\ncat > {d}/in\n{script}\n"
        );
        kh_testkit::program(&self.dir.path().join("claude"), &text);
    }

    fn noted(&self, name: &str) -> String {
        std::fs::read_to_string(self.dir.path().join(name)).unwrap()
    }
}

#[tokio::test]
async fn claude_code_gets_the_lines_and_no_tools() {
    let f = Fake::new();
    assert_eq!(f.services.check(&f.c).await, Err(Trouble::NotInstalled));
    f.says(&[INIT, SAID, DONE]);
    let out = f.services.review(&f.c, LINES).await;
    let want = Outcome::Answered {
        text: r#"{"findings":[]}"#.into(),
        tokens_in: 7,
        tokens_out: 5,
    };
    assert_eq!(out, want);
    assert_eq!(f.noted("in"), LINES);
    assert_eq!(f.noted("here"), "", "it starts in an empty folder");
    let args = f.noted("args");
    assert!(args.starts_with(
        "--print\n--tools\n\n--restricted\n--strict-mcp-config\n--setting-sources\n\n"
    ));
    assert!(args.contains("\n--model=some-model\n"));
    // Nothing of this process's own environment.
    let env = f.noted("env");
    assert!(!env.contains("CARGO"), "{env}");
    assert!(env.contains("/login\n"));
    assert!(env.contains("CLAUDE_CODE_DISABLE_ARTIFACT=1\n"));
    assert!(env.contains("ENABLE_CLAUDEAI_MCP_SERVERS=false\n"));
    // It saw nothing in the lines, so it wouldn't be connected.
    assert_eq!(f.services.check(&f.c).await, Err(Trouble::MissedPlanted));
}

#[tokio::test]
async fn claude_code_with_tools_or_trouble_gives_no_answer() {
    let f = Fake::new();
    let init_tool = INIT.replace(r#""tools":[]"#, r#""tools":["Bash"]"#);
    let init_mcp = INIT.replace(r#""mcp_servers":[]"#, r#""mcp_servers":[{"name":"x"}]"#);
    let used = r#"{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"}]}}"#;
    let failed = DONE.replace(
        r#""is_error":false"#,
        r#""is_error":true,"api_error_status":429"#,
    );
    let not_in = r#"{"type":"assistant","message":{"content":[{"type":"text","text":"x"}]},"error":"authentication_failed"}"#;
    let cases: &[(&[&str], Trouble)] = &[
        (&[&init_tool, SAID, DONE], Trouble::HadTools),
        (&[&init_mcp, SAID, DONE], Trouble::HadTools),
        (
            &[r#"{"type":"system","subtype":"init"}"#, DONE],
            Trouble::HadTools,
        ),
        (&[SAID, DONE], Trouble::HadTools),
        (&[INIT, used, DONE], Trouble::HadTools),
        (&[INIT, not_in, DONE], Trouble::NotSignedIn),
        (&[INIT, &failed], Trouble::Busy),
        (
            &[INIT, &DONE.replace("end_turn", "refusal")],
            Trouble::Declined,
        ),
        (
            &[INIT, &DONE.replace("end_turn", "max_tokens")],
            Trouble::BadAnswer,
        ),
        (&[INIT, SAID], Trouble::NotDone),
        (&["Hello"], Trouble::BadAnswer),
    ];
    for (lines, want) in cases {
        f.says(lines);
        assert_eq!(
            f.services.review(&f.c, LINES).await,
            Outcome::Failed(*want),
            "{lines:?}"
        );
    }
}

#[tokio::test]
async fn claude_code_stops_when_nobody_waits() {
    let f = Fake::new();
    let pid = f.dir.path().join("pid");
    f.runs(&format!("echo $$ > {}\nexec sleep 60", pid.display()));
    let review = f.services.review(&f.c, LINES);
    let gone = tokio::time::timeout(std::time::Duration::from_millis(500), review).await;
    assert!(gone.is_err());
    let pid = std::fs::read_to_string(pid).unwrap();
    let proc = std::path::Path::new("/proc")
        .join(pid.trim())
        .join("cmdline");
    for _ in 0..50 {
        // Empty once it has ended, and gone once it was waited for.
        if std::fs::read(&proc).unwrap_or_default().is_empty() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("it runs still");
}

#[tokio::test]
async fn a_measurement_counts_what_was_seen() {
    let (ai, services, c) = world(Format::OpenAi).await;
    let plan = Plan {
        each: 2,
        lines: 10,
        at_once: 4,
    };
    // One that knows the planted lines, and nothing else.
    let report = measure(&services, &c, plan).await.unwrap();
    assert!(report.contains("| hides | 2 of 2 | 2 of 2 |"), "{report}");
    assert!(report.contains("ordinary work: 0"), "{report}");
    assert!(report.contains("so far"), "{report}");
    // One that sees nothing.
    ai.answer(|a| a.says(r#"{"findings":[]}"#));
    let report = measure(&services, &c, plan).await.unwrap();
    assert!(report.contains("| hides | 0 of 2 | 0 of 2 |"), "{report}");
    assert!(report.contains("for every kind: no"), "{report}");
}
