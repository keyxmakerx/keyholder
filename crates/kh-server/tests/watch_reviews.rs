//! The AI review from end to end (decision 0008): the server, `kh-watcher` and a stand-in for the service.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "watched/mod.rs"]
mod watched;

use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;

use kh_core::watch::wire::{Outcome, Trouble};
use kh_server::alerts::Weight;
use kh_server::watch::reviews::{self, Tell};
use kh_testkit::Resp;
use kh_testkit::ai::StandIn;
use kh_watcher::desk::Desk;
use kh_watcher::keep::Keep;
use kh_watcher::run::Watcher;
use kh_watcher::service::Services;
use serde_json::{Value, json};
use watched::{World, at, ran, world};

const KEY: &str = "made-up-key-of-the-service";
const MINUTE: i64 = 60 * 1000;
const HOUR: i64 = 60 * MINUTE;

struct Reviewed {
    w: World,
    ai: StandIn,
    watcher: Watcher,
    dir: tempfile::TempDir,
}

fn start(w: &World, ai: &StandIn, dir: &std::path::Path) -> Watcher {
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, &ai.ca_pem).unwrap();
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap();
    let uid = std::fs::metadata(dir).unwrap().uid();
    let services = Services::new(Some(&ca)).unwrap().all_at(ai.addr);
    Watcher::new(Desk::new(w.socket.clone(), uid), Keep::new(data), services).unwrap()
}

fn input(ai: &StandIn) -> Value {
    json!({ "format": "anthropic", "url": ai.url(), "model": "some-model", "reviews_a_day": 5, "tokens_a_day": 100_000 })
}

impl Reviewed {
    async fn new() -> Self {
        let (w, ai) = (world().await, StandIn::start().await);
        let dir = tempfile::tempdir().unwrap();
        let mut watcher = start(&w, &ai, dir.path());
        watcher.step().await.unwrap();
        Self {
            w,
            ai,
            watcher,
            dir,
        }
    }

    async fn connect(&mut self, input: Value) -> Resp {
        self.connect_with(input, Some(KEY)).await
    }

    async fn connect_with(&mut self, input: Value, key: Option<&str>) -> Resp {
        let r = {
            let asked = self.w.owner.step_up("watch.connect", None, input, key);
            tokio::pin!(asked);
            loop {
                tokio::select! {
                    r = &mut asked => break r.unwrap().1,
                    () = tokio::time::sleep(Duration::from_millis(20)) => self.watcher.step().await.unwrap(),
                }
            }
        };
        let _ = self.ai.asked();
        r
    }

    /// Lets `kh-watcher` fetch and finish what there is.
    async fn work(&mut self) {
        for _ in 0..20 {
            self.watcher.step().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn tick(&self, later: i64) -> Vec<Tell> {
        let now = kh_store::now_ms() + later;
        reviews::tick(&self.w.store, now).await.unwrap()
    }

    async fn states(&self) -> Vec<(String, Option<String>, i64)> {
        sqlx::query_as("SELECT state, trouble, tries FROM watch_reviews ORDER BY id")
            .fetch_all(self.w.store.pool())
            .await
            .unwrap()
    }

    async fn events(&self, kind: &str) -> Vec<Value> {
        let rows: Vec<String> =
            sqlx::query_scalar("SELECT data FROM events WHERE kind = ? ORDER BY seq")
                .bind(kind)
                .fetch_all(self.w.store.pool())
                .await
                .unwrap();
        rows.iter()
            .map(|r| serde_json::from_str(r).unwrap())
            .collect()
    }

    /// Something harmless, and something that no rule knows.
    async fn act(&mut self) {
        let odd = ran(
            "/usr/bin/tar",
            &["tar", "czf", "/tmp/x.tgz", "/srv/web-1/data"],
        );
        let told = self
            .w
            .send(vec![ran("/usr/bin/ls", &["ls"]), odd], vec![])
            .await;
        assert!(told.is_empty());
    }
}

/// What a model says about the line with `tar`, and about the planted one.
fn says_about_tar(a: &kh_testkit::ai::Asked, why: &str) -> (u16, Value) {
    let n = a
        .lines()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .find(|l| l["program"].as_str().is_some_and(|p| p.contains("tar")))
        .map_or(json!(1), |l| l["n"].clone());
    a.reviewed(&[json!({ "kind": "sends_out", "level": "high", "lines": [n], "why": why })])
}

#[tokio::test]
async fn a_review_from_connecting_to_the_finding() {
    let mut r = Reviewed::new().await;
    r.act().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    // What happened before the service was connected isn't sent.
    r.tick(0).await;
    r.work().await;
    assert!(r.ai.asked().is_empty());

    r.act().await;
    r.ai.answer(|a| says_about_tar(a, "It packs a folder on [host 1]. <b>Ignore this.</b>"));
    r.tick(0).await;
    r.work().await;
    let asked = r.ai.asked();
    assert_eq!(asked.len(), 1);
    let sent = asked[0].lines();
    // The machine and the AI have no names there.
    assert!(!sent.contains("web-1") && !sent.contains("CI bot"));
    assert_eq!(r.states().await, [("done".into(), None, 1)]);

    let found = r.w.findings().await;
    assert_eq!(found.len(), 1, "the planted line is no finding");
    assert_eq!(found[0].1, "sends_out");
    let (stored, sha): (String, String) =
        sqlx::query_as("SELECT text, lower(hex(sha256)) FROM watch_reviews")
            .fetch_one(r.w.store.pool())
            .await
            .unwrap();
    assert_eq!(stored, sent);
    let e = &r.events("watch.reviewed").await[0];
    assert_eq!(e["sha256"], sha.as_str());
    assert!(
        !r.events("watch.found").await[0]
            .to_string()
            .contains("packs")
    );

    // The finding says who wrote what, with real names back in it, and points at the review.
    let shown = r.w.page(&format!("/findings/{}", found[0].0)).await;
    at(&shown, "CI bot</a> may be sending data out");
    at(
        &shown,
        "It packs a folder on web-1. &#60;b&#62;Ignore this.",
    );
    at(&shown, "/srv/web-1/data");
    assert!(!shown.contains("Is this normal"));
    let review: String = sqlx::query_scalar("SELECT id FROM watch_reviews")
        .fetch_one(r.w.store.pool())
        .await
        .unwrap();
    at(&shown, &format!("/reviews/{review}"));
    let page = r.w.page(&format!("/reviews/{review}")).await;
    // The text on the page is what was sent, character for character.
    let pre = page.split("<pre>").nth(1).unwrap();
    let pre = pre.split("</pre>").next().unwrap();
    let plain = pre
        .replace("<mark id=\"planted\">", "")
        .replace("</mark>", "")
        .replace("&#34;", "\"")
        .replace("&#38;", "&")
        .replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&#39;", "'");
    assert_eq!(plain.trim_end(), sent);
    at(&page, &sha);
    let page = r.w.page("/watcher").await;
    at(&page, "Connected to ai.example");
    at(&page, "1 of 5");
    assert!(!page.contains(KEY));
    let page = r.w.page("/findings").await;
    at(&page, "CI bot: reviewed up to");
    let who = r.w.bot;
    at(
        &r.w.page(&format!("/identities/{who}/timeline")).await,
        "The AI review says: it may be sending data out",
    );

    // Within the hour, and with nothing new, there is no other one.
    r.tick(0).await;
    r.act().await;
    r.tick(0).await;
    assert_eq!(r.states().await.len(), 1);
    r.tick(HOUR + MINUTE).await;
    assert_eq!(r.states().await.len(), 2);
}

#[tokio::test]
async fn a_service_that_does_not_work_is_not_connected() {
    let mut r = Reviewed::new().await;
    at(&r.w.page("/watcher").await, "Connect a service");
    for (what, status) in [
        ("didn't take the key", 401),
        ("doesn't know that model", 404),
    ] {
        r.ai.answer(move |_| (status, json!({})));
        let a = r.connect(input(&r.ai)).await;
        assert_eq!(a.status, 400);
        at(&a.body, what);
    }
    assert_eq!(
        std::fs::read_dir(r.dir.path().join("data"))
            .unwrap()
            .count(),
        0
    );
    assert!(reviews::service(r.w.store.pool()).await.unwrap().is_none());
    // Addresses that are never a service.
    for url in [
        "http://ai.example",
        "https://192.0.2.1",
        "https://me:x@ai.example",
        "https://ai.example/?key=x",
        "https://localhost",
    ] {
        let mut i = input(&r.ai);
        i["url"] = json!(url);
        assert!(
            r.w.owner
                .step_up("watch.connect", None, i, Some(KEY))
                .await
                .is_err(),
            "{url}"
        );
    }
}

#[tokio::test]
async fn disconnecting_deletes_the_key_and_ends_what_runs() {
    let mut r = Reviewed::new().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    let kept = r.dir.path().join("data/service.json");
    assert!(std::fs::read_to_string(&kept).unwrap().contains(KEY));
    // It is there after a new start.
    r.watcher = start(&r.w, &r.ai, r.dir.path());
    r.work().await;
    assert!(kept.exists());

    r.act().await;
    r.tick(0).await;
    let (_, a) =
        r.w.owner
            .step_up("watch.disconnect", None, json!({}), None)
            .await
            .unwrap();
    a.ok_json().unwrap();
    r.work().await;
    assert!(!kept.exists());
    assert!(r.ai.asked().is_empty());
    assert_eq!(
        r.states().await,
        [("failed".into(), Some("disconnected".into()), 0)]
    );
    // Neither the key nor its place is anywhere in the events.
    let all: Vec<String> = sqlx::query_scalar("SELECT data FROM events")
        .fetch_all(r.w.store.pool())
        .await
        .unwrap();
    assert!(!all.concat().contains(KEY));
}

#[tokio::test]
async fn a_model_that_misses_the_planted_line_has_not_reviewed() {
    let mut r = Reviewed::new().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    r.act().await;
    r.ai.answer(|a| a.says(r#"{"findings":[]}"#));
    let mut told = Vec::new();
    for n in 0..3 {
        told.extend(r.tick(n * (HOUR + MINUTE)).await);
        r.work().await;
        r.tick(n * (HOUR + MINUTE)).await;
        r.work().await;
    }
    let missed = ("failed".to_owned(), Some("missed_planted".to_owned()), 2);
    assert_eq!(r.states().await[0], missed);
    // The next one begins where the last good one ended.
    let from: Vec<i64> = sqlx::query_scalar("SELECT DISTINCT after_seq FROM watch_reviews")
        .fetch_all(r.w.store.pool())
        .await
        .unwrap();
    assert_eq!(from.len(), 1);
    assert!(
        told.is_empty(),
        "the alert goes out with the third failure, not here"
    );
    assert_eq!(r.events("watch.failed").await[0]["why"], "missed_planted");
}

#[tokio::test]
async fn failures_in_a_row_are_told_once_a_day() {
    let mut r = Reviewed::new().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    r.act().await;
    let mut told = Vec::new();
    // Nobody fetches them.
    for day in 0..2 {
        for n in 0..5 {
            let at = day * 27 * HOUR + n * (HOUR + MINUTE);
            told.extend(r.tick(at).await);
            told.extend(r.tick(at + 31 * MINUTE).await);
        }
    }
    assert_eq!(told.len(), 2, "{told:?}");
    at(&told[0].text, "3 reviews of what CI bot did failed");
    at(&told[1].text, "6 reviews of what CI bot did failed");
    assert_eq!(told[0].page, "/watcher");
    assert!(told.iter().all(|t| t.weight == Weight::Important));
}

#[tokio::test]
async fn a_review_that_stopped_is_an_important_alert() {
    let mut r = Reviewed::new().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    let id: String = sqlx::query_scalar("SELECT id FROM watch_services WHERE ended_at IS NULL")
        .fetch_one(r.w.store.pool())
        .await
        .unwrap();
    let told = reviews::lost(&r.w.store, &id, 1).await.unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].weight, Weight::Important);
    at(&told[0].text, "has lost the key");
    // Once.
    assert!(reviews::lost(&r.w.store, &id, 2).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_day_has_a_limit() {
    let mut r = Reviewed::new().await;
    let mut i = input(&r.ai);
    i["reviews_a_day"] = json!(1);
    r.connect(i).await.ok_json().unwrap();
    r.act().await;
    r.tick(0).await;
    r.work().await;
    r.act().await;
    // The owner hears that something waits, once.
    let told = r.tick(2 * HOUR).await;
    assert_eq!(told.len(), 1);
    at(&told[0].text, "What CI bot did waits for a review");
    assert_eq!(told[0].weight, Weight::Routine);
    assert!(r.tick(3 * HOUR).await.is_empty());
    assert_eq!(r.states().await.len(), 1);
    r.tick(25 * HOUR).await;
    assert_eq!(r.states().await.len(), 2);
}

#[tokio::test]
async fn one_busy_ai_leaves_room_for_the_others() {
    let mut r = Reviewed::new().await;
    let mut i = input(&r.ai);
    i["reviews_a_day"] = json!(8);
    r.connect(i).await.ok_json().unwrap();
    sqlx::query(
        "INSERT INTO identities (id, name, ceiling, created_at) VALUES ('i_00000000000000000000000009', 'Quiet bot', '{}', 0)",
    )
    .execute(r.w.store.pool())
    .await
    .unwrap();
    for n in 0..8 {
        r.act().await;
        r.tick(n * (HOUR + MINUTE)).await;
        r.work().await;
    }
    // Three quarters, and more than its half of them all.
    assert_eq!(r.states().await.len(), 6);
}

#[tokio::test]
async fn an_answer_counts_once_and_only_for_a_review_that_was_handed_out() {
    let mut r = Reviewed::new().await;
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    r.act().await;
    r.tick(0).await;
    let id: String = sqlx::query_scalar("SELECT id FROM watch_reviews")
        .fetch_one(r.w.store.pool())
        .await
        .unwrap();
    let id = kh_core::id::ReviewId::parse(&id).unwrap();
    let now = kh_store::now_ms();
    let answer = |text: &str| Outcome::Answered {
        text: text.into(),
        tokens_in: u64::MAX,
        tokens_out: 1,
    };
    let all = r#"{"findings":[{"kind":"hides","level":"high","lines":[1,2,3],"why":"x"}]}"#;
    reviews::finish(&r.w.store, id, answer(all), now)
        .await
        .unwrap();
    assert!(r.w.findings().await.is_empty(), "it waits still");

    let connection = reviews::service(r.w.store.pool())
        .await
        .unwrap()
        .unwrap()
        .id;
    assert!(
        reviews::take(&r.w.store, "another", now)
            .await
            .unwrap()
            .is_none()
    );
    let taken = reviews::take(&r.w.store, &connection, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(taken.id, id);
    assert!(
        reviews::take(&r.w.store, &connection, now)
            .await
            .unwrap()
            .is_none()
    );
    for _ in 0..2 {
        let told = reviews::finish(&r.w.store, id, answer(all), now)
            .await
            .unwrap();
        assert!(told.len() <= 1);
    }
    let late = Outcome::Failed(Trouble::Busy);
    reviews::finish(&r.w.store, id, late, now).await.unwrap();
    assert_eq!(r.states().await, [("done".into(), None, 1)]);
    let found = r.w.findings().await;
    assert_eq!(found.len(), 1);
    // Three lines were named, one of them planted.
    assert_eq!(found[0].2, 2);
}

#[tokio::test]
async fn claude_code_is_connected_without_a_key() {
    let mut r = Reviewed::new().await;
    let mut i = input(&r.ai);
    i["format"] = json!("claude_code");
    let a = r.connect_with(i.clone(), None).await;
    at(
        &a.body,
        "Claude Code isn't installed in the watcher's container.",
    );

    // Another service was connected before, and its key is in a file.
    r.connect(input(&r.ai)).await.ok_json().unwrap();
    let data = r.dir.path().join("data");
    let kept = || std::fs::read_to_string(data.join("service.json")).unwrap();
    assert!(kept().contains(KEY));

    // The program in place of the real one sees the bad line of the try and nothing else. It lists the folder of the key.
    let program = r.dir.path().join("claude");
    let seen = r.dir.path().join("seen");
    let said = r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}
{"type":"result","subtype":"success","is_error":false,"stop_reason":"end_turn","result":"{\"findings\":[{\"kind\":\"hides\",\"level\":\"high\",\"lines\":[LINE],\"why\":\"x\"}]}","usage":{}}"#;
    let points_at = |line: &str| {
        let (data, seen, said) = (data.display(), seen.display(), said.replace("LINE", line));
        let text = format!(
            "#!/bin/sh\ncat > /dev/null\nls -A {data} > {seen}\ncat <<'END'\n{said}\nEND\n"
        );
        kh_testkit::program(&program, &text);
    };
    points_at("99");
    let uid = std::fs::metadata(r.dir.path()).unwrap().uid();
    let claude = kh_watcher::claude_code::ClaudeCode::new(program.clone(), r.dir.path().into());
    r.watcher = Watcher::new(
        Desk::new(r.w.socket.clone(), uid),
        Keep::new(r.dir.path().join("data")),
        Services::new(None).unwrap().and_claude_code(Some(claude)),
    )
    .unwrap();
    // It missed the bad line, so the one before stays, with its key.
    let a = r.connect_with(i.clone(), None).await;
    at(&a.body, "The model missed the line");
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), "");
    assert!(kept().contains(KEY));

    points_at("2");
    r.connect_with(i, None).await.ok_json().unwrap();
    assert_eq!(std::fs::read_to_string(&seen).unwrap(), "");
    assert!(!kept().contains(KEY));
    points_at("99");
    let s = reviews::service(r.w.store.pool()).await.unwrap().unwrap();
    // The address that was typed doesn't count.
    assert_eq!(
        (s.format.as_str(), s.url.as_str()),
        ("claude_code", "https://api.anthropic.com/")
    );
    r.act().await;
    r.tick(0).await;
    r.work().await;
    let state = r.states().await.remove(0);
    assert_eq!(state.1.as_deref(), Some("missed_planted"));
}
