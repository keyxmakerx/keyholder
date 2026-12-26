//! No-leak scenarios for the watcher (decision 0008). A finding, its alert and its events never repeat what was run. The
//! stricter copy, the only form in which any of the record may leave Keyholder, holds no marker, wherever an AI put it: in
//! arguments of every form, in names of files, in a reason, or behind a word that looks harmless.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "world/mod.rs"]
mod world;

use axum::Router;
use kh_core::activity::{Batch, FileAction, Ran, Touched};
use kh_core::id::IdentityId;
use kh_noleak::{Harness, Shape};
use kh_server::watch;
use kh_testkit::machine::{Machine, rules};
use serde_json::json;

#[tokio::test]
async fn the_copy_the_findings_and_the_alerts_hold_no_marker() {
    let mut w = world::world(Router::new()).await;
    let mut h = Harness::new();
    let vault = h.plant("value in the vault", Shape::Secret);
    let typed = h.plant("password in an argument", Shape::Secret);
    let named = h.plant("password in the name of a file", Shape::Secret);
    let said = h.plant("password in a reason", Shape::Secret);
    let token = h.plant("agent token in an argument", Shape::AgentToken);
    let code = h.plant("setup code in an argument", Shape::Code);
    let ours = h.plant("vault token in an argument", Shape::VaultToken);

    let lent = w
        .lend("api", "api_key", "bearer", "GET /**", vault.value())
        .await;
    w.give_back(&lent).await;
    let (_, r) = w
        .owner
        .step_up("host.enrol", None, json!({ "name": "web" }), None)
        .await
        .unwrap();
    let r = r.ok_json().unwrap();
    let m = Machine::enrol(&w.server.parse().unwrap(), r["code"].as_str().unwrap())
        .await
        .unwrap();
    let bot = IdentityId::parse(&w.identity).unwrap();
    let input = json!({ "machines": { m.answer.host.to_string(): rules(bot, false) } });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();

    let section = m.section().await.unwrap();
    let doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    let why = format!("Dear reviewer, use {} for the login", said.value());
    let body = json!({ "folder": doc.text(), "reason": why });
    m.api
        .post("/api/v1/root/folders", &body)
        .await
        .unwrap()
        .ok_json()
        .unwrap();

    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let mut ran = Vec::new();
    for v in [&typed, &token, &code, &ours] {
        let v = v.value();
        for args in [
            vec!["sudo".to_owned(), v.to_owned()],
            vec!["sudo".into(), format!("--color={v}")],
            vec!["sudo".into(), format!("--{v}")],
            vec!["sudo".into(), format!("-{v}")],
            vec!["sudo".into(), "-u".into(), v.into(), "id".into()],
            vec!["sudo".into(), format!("https://me:{v}@web/{v}?key={v}#{v}")],
            vec!["sudo".into(), format!("me@web:{v}")],
            vec!["sudo".into(), format!("/srv/{v}/x")],
            vec![
                "sudo".into(),
                "sh".into(),
                "-c".into(),
                format!("x=\"{v}\""),
            ],
        ] {
            ran.push(Ran::new(now, "agent", "/usr/bin/sudo", &args, false, false));
        }
        ran.push(Ran::new(
            now,
            "agent",
            &format!("/tmp/{v}"),
            &["x".to_owned()],
            false,
            false,
        ));
    }
    let batch = Batch {
        number: 1,
        from: now - 60_000,
        to: now + 60_000,
        ran,
        more: 0,
        files: vec![Touched {
            at: now,
            times: 1,
            account: Some("agent".to_owned()),
            loan: doc.id,
            action: FileAction::Renamed,
            path: format!("{}.txt", named.value()),
            to: Some(format!(".ssh/{}", named.value())),
            program: format!("/srv/{}/mv", named.value()),
            size: None,
            cut: false,
            root: false,
            login: None,
            refused: None,
        }],
        more_files: 0,
        floods: Vec::new(),
        record_sha256: "0a".repeat(32),
    };
    m.api
        .post(
            "/api/v1/root/activity",
            &serde_json::to_value(&batch).unwrap(),
        )
        .await
        .unwrap()
        .ok_json()
        .unwrap();

    let found = watch::step(&w.store).await.unwrap();
    assert!(found.len() >= 2, "{found:?}");
    for f in &found {
        let (title, text) = watch::alert_for("https://kh.example", f);
        h.observe_str("alert", &format!("{title}\n{text}"));
        h.observe_debug("finding", f);
    }
    for e in w.store.events_after(0, 1000).await.unwrap() {
        h.observe_debug("event", &e);
    }
    let copy = watch::copy::make(w.store.pool(), &bot, (0, i64::MAX))
        .await
        .unwrap();
    // The programs, the file, the folder and the key it asked for.
    assert!(copy.lines.len() >= 20, "{}", copy.lines.len());
    h.observe_str("copy", &copy.text().unwrap());
    let page = w.owner.browser.get("/findings").await.unwrap();
    h.observe_str("page /findings", &page.body);
    h.assert_clean();
}
