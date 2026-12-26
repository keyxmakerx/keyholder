//! No-leak scenarios for the watcher (decision 0008). A finding, its alert and its events never repeat what was run. The
//! stricter copy, the only form in which any of the record may leave Keyholder, holds no marker, wherever an AI put it: in
//! arguments of every form, in names of files, in a reason, or behind a word that looks harmless.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "world/mod.rs"]
mod world;

use axum::Router;
use kh_core::activity::{Batch, FileAction, Ran, Touched};
use kh_core::id::IdentityId;
use kh_noleak::{Capture, Harness, Shape};
use kh_server::watch;
use kh_testkit::ai::StandIn;
use kh_testkit::machine::{Machine, rules};
use kh_watcher::desk::Desk;
use kh_watcher::keep::Keep;
use kh_watcher::run::Watcher;
use kh_watcher::service::Services;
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

/// The service's key goes to `kh-watcher` and to the service, and a password in what an AI ran goes nowhere, also when
/// the service says it back.
#[tokio::test]
async fn a_review_shows_the_services_key_to_nobody_and_sends_no_marker() {
    let logs = Capture::new();
    let writer = logs.clone();
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .try_init();
    let mut w = world::world(Router::new()).await;
    let mut h = Harness::new();
    let key = h.plant("the AI service's key", Shape::Secret);
    let typed = h.plant("password in an argument", Shape::Secret);

    let ai = StandIn::start().await;
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &ai.ca_pem).unwrap();
    let kept = dir.path().join("kept");
    std::fs::create_dir(&kept).unwrap();
    let mut watcher = Watcher::new(
        Desk::new(w.watcher.0.clone(), w.watcher.1),
        Keep::new(kept.clone()),
        Services::new(Some(&ca)).unwrap().all_at(ai.addr),
    )
    .unwrap();
    watcher.step().await.unwrap();
    let input = json!({
        "format": "openai", "url": ai.url(), "model": "m", "reviews_a_day": 9, "tokens_a_day": 100_000,
    });
    // The service says the key back, in an error and in an answer.
    let said = key.value().to_owned();
    ai.answer(move |_| (401, json!({ "error": format!("bad key {said}") })));
    for _ in 0..2 {
        let asked = w
            .owner
            .step_up("watch.connect", None, input.clone(), Some(key.value()));
        tokio::pin!(asked);
        let (terms, r) = loop {
            tokio::select! {
                r = &mut asked => break r.unwrap(),
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => watcher.step().await.unwrap(),
            }
        };
        h.observe_str("terms and answer", &format!("{terms} {}", r.body));
        ai.answer(|a| a.reviewed(&[]));
    }
    h.observe_debug("watcher", &watcher);
    let file = std::fs::read_to_string(kept.join("service.json")).unwrap();
    assert!(file.contains(key.value()), "it is connected");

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
    let now = u64::try_from(kh_store::now_ms()).unwrap();
    let args = ["login", "--with", typed.value()].map(str::to_owned);
    let batch = Batch {
        number: 1,
        from: now - 60_000,
        to: now + 60_000,
        ran: vec![Ran::new(
            now,
            "agent",
            "/usr/bin/docker",
            &args,
            false,
            false,
        )],
        more: 0,
        files: Vec::new(),
        more_files: 0,
        floods: Vec::new(),
        record_sha256: "0a".repeat(32),
    };
    let batch = serde_json::to_value(&batch).unwrap();
    let r = m.api.post("/api/v1/root/activity", &batch).await.unwrap();
    r.ok_json().unwrap();

    let _ = ai.asked();
    let told = watch::reviews::tick(&w.store, kh_store::now_ms())
        .await
        .unwrap();
    h.observe_debug("alerts", &told);
    for _ in 0..20 {
        watcher.step().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let asked = ai.asked();
    assert_eq!(asked.len(), 1);
    // The head has the key in the one place where the service looks for it.
    assert_eq!(
        asked[0].header("authorization").unwrap(),
        format!("Bearer {}", key.value())
    );
    h.observe_str("what was sent", &asked[0].body.to_string());

    let review: String = sqlx::query_scalar("SELECT id FROM watch_reviews WHERE state = 'done'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    for path in ["/watcher", "/findings", &format!("/reviews/{review}")] {
        let page = w.owner.browser.get(path).await.unwrap();
        assert_eq!(page.status, 200);
        h.observe_str(path, &page.body);
    }
    for e in w.store.events_after(0, 1000).await.unwrap() {
        h.observe_debug("event", &e);
        h.observe_str("event data", &e.record.data);
    }
    h.observe_capture("logs", &logs);
    h.observe_dir("/data", w.data.path()).unwrap();
    h.assert_clean();
}
