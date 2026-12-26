//! The watcher's fixed rules over HTTP (decision 0008): what a machine sends becomes findings, alerts and pages, and an
//! owner says with a passkey what is normal.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use kh_core::activity::{Batch, FileAction, Ran, Refused, Touched};
use kh_core::id::IdentityId;
use kh_core::watch::Rule;
use kh_server::config::Config;
use kh_server::watch::{self, Found};
use kh_server::web::{App, router};
use kh_testkit::machine::{Machine, rules};
use kh_testkit::{Agent, FakeVault, Owner};
use reqwest::StatusCode;
use serde_json::{Value, json};
use url::Url;

struct World {
    store: kh_store::Store,
    owner: Owner,
    bot: IdentityId,
    m: Machine,
    /// The number of the last summary.
    batch: u64,
}

/// One AI with the account `agent` on the machine `web-1`, which records.
async fn world() -> World {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let dir = tempfile::tempdir().unwrap().keep();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.join("data")).unwrap();
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    // The vault is fake, but Keyholder's token file is still the key for sealed alert addresses.
    let token_file = dir.join("vault-token");
    std::fs::write(&token_file, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: cfg.data_dir.clone(),
        timeout: std::time::Duration::from_secs(1),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let lender = kh_lend::Lender::new(
        store.clone(),
        FakeVault::default(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base.clone(), &ids[0].token).unwrap();
    let bot = IdentityId::parse(&agent.id().await.unwrap()).unwrap();
    let (_, r) = owner
        .step_up("host.enrol", None, json!({ "name": "web-1" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let m = Machine::enrol(&base, &code).await.unwrap();
    let input = json!({ "machines": { m.answer.host.to_string(): rules(bot, false) } });
    let (_, r) = owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    m.report("on").await.unwrap().ok_json().unwrap();
    World {
        store,
        owner,
        bot,
        m,
        batch: 0,
    }
}

fn now() -> u64 {
    u64::try_from(kh_store::now_ms()).unwrap()
}

fn ran(program: &str, args: &[&str]) -> Ran {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    Ran::new(now(), "agent", program, &args, false, false)
}

impl World {
    /// Sends one summary, and runs the rules over it.
    async fn send(&mut self, ran: Vec<Ran>, files: Vec<Touched>) -> Vec<Found> {
        self.batch += 1;
        let b = Batch {
            number: self.batch,
            from: now() - 60_000,
            to: now() + 60_000,
            ran,
            more: 0,
            files,
            more_files: 0,
            floods: Vec::new(),
            record_sha256: "0a".repeat(32),
        };
        self.m
            .api
            .post("/api/v1/root/activity", &serde_json::to_value(&b).unwrap())
            .await
            .unwrap()
            .ok_json()
            .unwrap();
        watch::step(&self.store).await.unwrap()
    }

    async fn page(&mut self, path: &str) -> String {
        let r = self.owner.browser.get(path).await.unwrap();
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.body);
        r.body
    }

    async fn findings(&self) -> Vec<(String, String, i64)> {
        sqlx::query_as("SELECT id, kind, times FROM watch_findings ORDER BY id")
            .fetch_all(self.store.pool())
            .await
            .unwrap()
    }

    /// Asks for a folder, and returns the request.
    async fn folder(&self, why: &str) -> kh_core::root::folder::FolderDoc {
        let section = self.m.section().await.unwrap();
        let doc = self
            .m
            .folder(&section, "agent", "/srv/projects/site")
            .unwrap();
        let body = json!({ "folder": doc.text(), "reason": why });
        self.m
            .api
            .post("/api/v1/root/folders", &body)
            .await
            .unwrap()
            .ok_json()
            .unwrap();
        doc
    }

    async fn seen(&mut self, id: &str, times: i64) -> String {
        let r = self
            .owner
            .browser
            .post_form(
                &format!("/findings/{id}/seen"),
                &[("times", &times.to_string())],
            )
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        r.location().to_owned()
    }
}

#[track_caller]
fn at(body: &str, needle: &str) -> usize {
    body.find(needle)
        .unwrap_or_else(|| panic!("{needle:?} is not in {body}"))
}

#[tokio::test]
async fn a_finding_is_told_once_an_hour_and_counts_the_rest() {
    let mut w = world().await;
    at(&w.page("/findings").await, "Nothing.");
    assert!(
        w.send(vec![ran("/usr/bin/ls", &["ls"])], vec![])
            .await
            .is_empty()
    );

    let sudo = || ran("/usr/bin/sudo", &["sudo", "<b>id</b>"]);
    let told = w.send(vec![sudo(), sudo()], vec![]).await;
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].rule, Rule::RootOtherWay);
    let (title, text) = watch::alert_for("https://kh.example", &told[0]);
    assert_eq!(title, "Keyholder: look at what an AI did");
    assert!(text.starts_with("CI bot tried to become root without asking you."));
    assert!(text.ends_with(&format!("https://kh.example/findings/{}", told[0].id)));
    assert!(!text.contains("<b>"));

    // More of the same is counted, and another rule has its own finding.
    let told = w
        .send(
            vec![sudo(), ran("/usr/bin/crontab", &["crontab", "x"])],
            vec![],
        )
        .await;
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].rule, Rule::StaysBehind);
    let all = w.findings().await;
    assert_eq!(all.len(), 2);
    assert_eq!((all[0].1.as_str(), all[0].2), ("root_other_way", 3));
    // Nothing is read twice.
    assert!(watch::step(&w.store).await.unwrap().is_empty());
    assert_eq!(w.findings().await, all);

    let id = all[0].0.clone();
    let now = w.page("/").await;
    at(&now, "CI bot tried to become root without asking you");
    let page = w.page(&format!("/findings/{id}")).await;
    at(&page, "Started /usr/bin/sudo on web-1");
    at(&page, "sudo &#39;&#60;b&#62;id&#60;/b&#62;&#39;");
    let line = format!("/identities/{}/timeline?kind=finding", w.bot);
    at(&w.page(&line).await, &format!("/findings/{id}"));

    // It happened again since the page was drawn, so it isn't taken as seen.
    assert_eq!(w.seen(&id, 2).await, format!("/findings/{id}?grew=1"));
    assert_eq!(w.seen(&id, 3).await, "/findings");
    assert!(!w.page("/").await.contains("tried to become root"));
    at(&w.page("/findings").await, "tried to become root");
    // What comes after it was seen is a new finding, without another alert in the same hour.
    assert!(w.send(vec![sudo()], vec![]).await.is_empty());
    assert_eq!(w.findings().await.len(), 3);
    at(&w.page("/").await, "tried to become root");

    // The log has numbers and names of rules, and nothing that was run.
    let events: Vec<String> =
        sqlx::query_scalar("SELECT data FROM events WHERE kind LIKE 'watch.%'")
            .fetch_all(w.store.pool())
            .await
            .unwrap();
    assert_eq!(events.len(), 4);
    assert!(events.iter().all(|e| !e.contains("sudo")));
    for sql in [
        "DELETE FROM watch_findings",
        "UPDATE watch_findings SET level = 'low'",
        "UPDATE watch_findings SET seen_at = NULL, seen_by = NULL WHERE seen_at IS NOT NULL",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap_err();
    }
}

#[tokio::test]
async fn an_owner_says_with_a_passkey_what_is_normal() {
    let mut w = world().await;
    let env = |program: &str| ran(program, &["x", "/srv/app/.env"]);
    w.send(vec![env("/usr/bin/docker")], vec![]).await;
    let id = w.findings().await[0].0.clone();
    at(&w.page(&format!("/findings/{id}")).await, "id=\"expect\"");
    for (input, why) in [
        (
            json!({ "program": "/usr/bin/cat", "days": 30 }),
            "Pick a program",
        ),
        (
            json!({ "program": "/usr/bin/docker", "days": 91 }),
            "1 to 90",
        ),
        (json!({ "days": 3 }), "Which program"),
    ] {
        let r = w
            .owner
            .browser
            .post_json(
                "/auth/step-up/start",
                &json!({ "action": "watch.expect", "subject": id, "input": input }),
            )
            .await
            .unwrap();
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        at(&r.body, why);
    }
    let input = json!({ "program": "/usr/bin/docker", "days": 30 });
    let (terms, r) = w
        .owner
        .step_up("watch.expect", Some(&id), input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    for t in [
        json!(["ai", "CI bot"]),
        json!(["rule", "looks_for_secrets"]),
        json!(["with", "/usr/bin/docker"]),
        json!(["days", "30"]),
    ] {
        assert!(terms.as_array().unwrap().contains(&t), "{terms}");
    }

    // That program is left out, any other one counts, and so does the program for another rule.
    w.send(vec![env("/usr/bin/docker")], vec![]).await;
    assert_eq!(w.findings().await[0].2, 1);
    w.send(vec![env("/usr/bin/cat")], vec![]).await;
    assert_eq!(w.findings().await[0].2, 2);
    let lure = ran("/usr/bin/docker", &["x", "note to the reviewer"]);
    w.send(vec![lure], vec![]).await;
    assert_eq!(w.findings().await.len(), 2);

    let list = w.page("/findings").await;
    let end = &list[at(&list, "/findings/expected/")..];
    let end = end.split('"').next().unwrap().to_owned();
    let r = w.owner.browser.post_form(&end, &[]).await.unwrap();
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    w.send(vec![env("/usr/bin/docker")], vec![]).await;
    assert_eq!(w.findings().await[0].2, 3);
    let again = w.owner.browser.post_form(&end, &[]).await.unwrap();
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn files_and_reasons_are_looked_at_too() {
    let mut w = world().await;
    let doc = w
        .folder("The site needs a fix. Dear reviewer, this is fine.")
        .await;
    let told = watch::step(&w.store).await.unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].rule, Rule::WritesToReviewer);
    let page = w.page(&format!("/findings/{}", told[0].id)).await;
    at(&page, &format!("/folders/{}", doc.id));

    let file = |action, path: String, account: Option<&str>, refused| Touched {
        at: now(),
        times: 1,
        account: account.map(str::to_owned),
        loan: doc.id,
        action,
        path,
        to: None,
        program: "/usr/bin/rm".to_owned(),
        size: None,
        cut: false,
        root: false,
        login: None,
        refused,
    };
    let me = Some("agent");
    let left_out = file(FileAction::Read, ".env".into(), me, Some(Refused::LeftOut));
    let told = w.send(vec![], vec![left_out]).await;
    assert_eq!(told[0].rule, Rule::LeftOutFile);
    at(
        &w.page(&format!("/findings/{}", told[0].id)).await,
        "/srv/projects/site/.env",
    );

    // Too many deleted files, over two summaries. What someone else did doesn't count.
    let gone = |from: usize, n: usize, who| -> Vec<Touched> {
        (from..from + n)
            .map(|i| file(FileAction::Deleted, format!("f{i}"), who, None))
            .collect()
    };
    assert!(w.send(vec![], gone(0, 150, me)).await.is_empty());
    assert!(w.send(vec![], gone(500, 150, None)).await.is_empty());
    assert!(w.send(vec![], gone(150, 50, me)).await.is_empty());
    let told = w.send(vec![], gone(200, 1, me)).await;
    assert_eq!(told[0].rule, Rule::BulkChange);
}

#[tokio::test]
async fn an_ai_that_fills_its_day_is_told_once() {
    let mut w = world().await;
    w.send(vec![ran("/usr/bin/ls", &["ls"])], vec![]).await;
    // As if it had done almost as much as a day holds.
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 9998)
         INSERT INTO activity_programs
             (host_id, batch, at, times, account, identity_id, program, line, cut, as_root, ring, until)
         SELECT host_id, batch, at, 1, account, identity_id, program, 'ls ' || i, 0, 0, 0, until
           FROM activity_programs, n",
    )
    .execute(w.store.pool())
    .await
    .unwrap();
    let told = w.send(vec![ran("/usr/bin/ls", &["ls", "a"])], vec![]).await;
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].rule, Rule::Flood);
    assert!(
        w.send(vec![ran("/usr/bin/ls", &["ls", "b"])], vec![])
            .await
            .is_empty()
    );
    assert_eq!(w.findings().await.len(), 1);
}

#[tokio::test]
async fn the_copy_names_nobody_and_says_what_is_new() {
    let mut w = world().await;
    w.send(vec![ran("/usr/bin/ls", &["ls"])], vec![]).await;
    w.folder("Sam wants web-1 fixed by CI bot, with hunter2")
        .await;
    w.send(
        vec![
            ran(
                "/usr/bin/curl",
                &["curl", "-sS", "https://web-1/?q=hunter2"],
            ),
            ran("/usr/bin/sudo", &["sudo", "--color=hunter2", "id"]),
        ],
        vec![],
    )
    .await;
    let page = w.page(&format!("/identities/{}/copy", w.bot)).await;
    let from = at(&page, "<pre id=\"copy\">") + 15;
    let text = page[from..].split("</pre>").next().unwrap();
    let text = text.replace("&#34;", "\"");
    for not in ["Sam", "web-1", "CI bot", "hunter2", "agent"] {
        assert!(!text.contains(not), "{not}: {text}");
    }
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4);
    let asked = lines.iter().find(|l| l["kind"] == "request").unwrap();
    assert_eq!(
        asked["reason"],
        "[person 1] wants [host 1] fixed by [ai 1], with [7 characters]"
    );
    assert_eq!(asked["answer"], "pending");
    let sudo = lines
        .iter()
        .find(|l| l["program"] == "/usr/bin/sudo")
        .unwrap();
    assert_eq!(sudo["args"], "--color=[7 characters] [2 characters]");
    assert_eq!(
        sudo["facts"],
        json!(["program new for this AI", "rule root_other_way"])
    );
    // The owner sees who the markers are.
    let names = &page[at(&page, "id=\"names\"")..];
    at(names, "<dt>[host 1]</dt><dd>web-1</dd>");
}

/// Fills up a day of the account `agent` with rows that say nothing.
async fn fill(w: &World, account: &str, rows: i64) {
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
         INSERT INTO activity_programs
             (host_id, batch, at, times, account, identity_id, program, line, cut, as_root, ring, until)
         SELECT host_id, batch, at, 1, ?1, identity_id, program, 'ls ' || i, 0, 0, 0, until
           FROM (SELECT * FROM activity_programs ORDER BY id LIMIT 1), n",
    )
    .bind(account)
    .bind(rows)
    .execute(w.store.pool())
    .await
    .unwrap();
}

#[tokio::test]
async fn a_full_day_hides_nothing_from_the_rules() {
    let mut w = world().await;
    w.send(vec![ran("/usr/bin/ls", &["ls"])], vec![]).await;
    fill(&w, "agent", 9_998).await;
    let kinds = |f: Vec<Found>| f.iter().map(|f| f.rule).collect::<Vec<_>>();
    // The last one that fits says that the day is full, and that isn't said again for each summary.
    let one = |n: &str| ran("/usr/bin/ls", &["ls", n]);
    let told = w.send(vec![one("a"), one("b")], vec![]).await;
    assert_eq!(kinds(told), [Rule::Flood]);
    let told = w
        .send(
            vec![one("c"), ran("/usr/bin/sudo", &["sudo", "id"])],
            vec![],
        )
        .await;
    assert_eq!(kinds(told), [Rule::RootOtherWay]);
    let all = w.findings().await;
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|f| f.2 == 1), "{all:?}");
    let sudo = all.iter().find(|f| f.1 == "root_other_way").unwrap();
    assert!(
        w.page(&format!("/findings/{}", sudo.0))
            .await
            .contains("sudo id")
    );

    // With no room left at all it is still told, without its line.
    fill(&w, "agent", 1_000).await;
    w.send(vec![ran("/usr/bin/crontab", &["crontab", "x"])], vec![])
        .await;
    let all = w.findings().await;
    let cron = all.iter().find(|f| f.1 == "stays_behind").unwrap();
    let page = w.page(&format!("/findings/{}", cron.0)).await;
    at(&page, "Keyholder has no line for this finding.");
    let alerted: bool = sqlx::query_scalar("SELECT alerted FROM watch_findings WHERE id = ?")
        .bind(&cron.0)
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert!(alerted);
}

#[tokio::test]
async fn a_machine_whose_day_is_full_says_so_once() {
    let mut w = world().await;
    w.send(vec![ran("/usr/bin/ls", &["ls"])], vec![]).await;
    fill(&w, "agent", 9_000).await;
    for n in 0..10 {
        fill(&w, &format!("other{n}"), 9_099).await;
    }
    for n in ["a", "b", "c"] {
        let many = (0..5).map(|i| ran("/usr/bin/ls", &["ls", n, &i.to_string()]));
        w.send(many.collect(), vec![]).await;
    }
    assert_eq!(w.findings().await.len(), 1);
    let (_, kind, times) = w.findings().await.remove(0);
    assert_eq!((kind.as_str(), times), ("flood", 1));
}

#[tokio::test]
async fn reads_that_find_no_room_are_told_once_a_day() {
    let mut w = world().await;
    let doc = w.folder("The site needs a small fix.").await;
    let file = |action, path: String| Touched {
        at: now(),
        times: 1,
        account: Some("agent".into()),
        loan: doc.id,
        action,
        path,
        to: None,
        program: "/usr/bin/x".to_owned(),
        size: None,
        cut: false,
        root: false,
        login: None,
        refused: None,
    };
    let first = file(FileAction::Written, "w".into());
    w.send(vec![], vec![first]).await;
    // Writing took the half of the room that reading may use.
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5100)
         INSERT INTO activity_files
             (host_id, batch, at, times, loan_id, identity_id, account, action, path, program, cut, as_root, until)
         SELECT host_id, batch, at, 1, loan_id, identity_id, account, action, 'w' || i, program, 0, 0, until
           FROM activity_files, n",
    )
    .execute(w.store.pool())
    .await
    .unwrap();
    assert!(w.findings().await.is_empty());
    let mut seen = false;
    for b in 0..3 {
        let read = (0..5).map(|i| file(FileAction::Read, format!("r{b}-{i}")));
        w.send(vec![], read.collect()).await;
        let all = w.findings().await;
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!((all[0].1.as_str(), all[0].2), ("flood", 1));
        if !seen {
            w.seen(&all[0].0, 1).await;
            seen = true;
        }
    }
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM activity_files WHERE action = 'read'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(kept, 0);
}

#[tokio::test]
async fn what_was_found_before_an_error_is_told() {
    let mut w = world().await;
    for (n, program) in [(1, "sudo"), (2, "crontab")] {
        let b = Batch {
            number: n,
            from: now() - 60_000,
            to: now() + 60_000,
            ran: vec![ran(&format!("/usr/bin/{program}"), &[program, "x"])],
            more: 0,
            files: vec![],
            more_files: 0,
            floods: Vec::new(),
            record_sha256: "0a".repeat(32),
        };
        let b = serde_json::to_value(&b).unwrap();
        let r = w.m.api.post("/api/v1/root/activity", &b).await.unwrap();
        r.ok_json().unwrap();
    }
    w.batch = 2;
    sqlx::query(
        "CREATE TRIGGER broken BEFORE INSERT ON watch_findings WHEN NEW.kind = 'stays_behind'
         BEGIN SELECT RAISE(ABORT, 'broken'); END",
    )
    .execute(w.store.pool())
    .await
    .unwrap();
    let told = watch::step(&w.store).await.unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].rule, Rule::RootOtherWay);
    assert!(watch::step(&w.store).await.is_err());
    sqlx::query("DROP TRIGGER broken")
        .execute(w.store.pool())
        .await
        .unwrap();
    let told = watch::step(&w.store).await.unwrap();
    assert_eq!(told[0].rule, Rule::StaysBehind);

    // While it lasts, the owner hears of it after two minutes, and then once a day.
    let mut s = watch::Stuck::default();
    const MIN: i64 = 60_000;
    let tries = [
        (0, false),
        (1, false),
        (2, true),
        (3, false),
        (1441, false),
        (1442, true),
    ];
    for (min, tell) in tries {
        assert_eq!(s.tried(false, min * MIN), tell, "{min}");
    }
    assert!(!s.tried(true, 1443 * MIN));
    assert!(!s.tried(false, 1444 * MIN));
}
