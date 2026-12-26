//! Visits over SSH: what is refused, what the machine is told to do, and following a visit until it says it is over.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{HostId, IdentityId, PersonId, SshVisitId};
use kh_core::root::policy::Section;
use kh_core::root::ssh::{SshKey, VISIT_VERSION, VisitDoc};
use kh_lend::{
    Clock, Config, LendError, Lender, ROOT_TTL_MS, RootState, SSH_APPROVE_ACTION, VisitAsk,
    VisitReport, VisitView, VisitWork,
};
use kh_store::{Store, rows};
use kh_testkit::FakeVault;
use serde_json::json;

const T0: i64 = 1_766_160_000_000;
const MIN: i64 = 60_000;
const WHY: &str = "find out why the site is slow";
const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjfC5B3eTTgI015cQlZU2FXKHk9/jJxMFy/WSwk06Tq";
const OTHER: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdZBsrvhNic17rD40fcyVWY/oCdJp/7IzpcDov1pwxu";

#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    fn local_minute_of_day(&self) -> u16 {
        600
    }
}

struct World {
    lender: Lender<FakeVault>,
    clock: Arc<AtomicI64>,
    store: Store,
    host: HostId,
    bot: IdentityId,
    person: PersonId,
}

impl World {
    async fn new() -> Self {
        let store = Store::open_in_memory().await.unwrap();
        let bot = IdentityId::from_parts(1, [1; 10]).unwrap();
        let host = HostId::from_parts(1, [3; 10]).unwrap();
        let mut tx = store.begin_write().await.unwrap();
        rows::insert_identity(tx.conn(), bot, "bot", &Ceiling::closed(), T0)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        for (id, name, token) in [
            (host, "web", 1u8),
            (HostId::from_parts(1, [4; 10]).unwrap(), "db", 2),
        ] {
            sqlx::query("INSERT INTO hosts (id, name, created_at, token_hash, enrolled_at) VALUES (?, ?, ?, ?, ?)")
                .bind(id.to_string())
                .bind(name)
                .bind(T0)
                .bind(vec![token; 32])
                .bind(T0)
                .execute(store.pool())
                .await
                .unwrap();
        }
        // The clock goes on for longer than a report counts, so this one is from the future.
        sqlx::query("INSERT INTO host_recording (host_id, state, since, reported_at) VALUES (?, 'on', ?, ?)")
            .bind(host.to_string())
            .bind(T0)
            .bind(T0 + 24 * 60 * 60_000)
            .execute(store.pool())
            .await
            .unwrap();
        common::proofs_table(&store).await;
        let clock = Arc::new(AtomicI64::new(T0));
        let w = Self {
            lender: Lender::new(
                store.clone(),
                FakeVault::default(),
                TestClock(clock.clone()),
                Config::default(),
            ),
            clock,
            store,
            host,
            bot,
            person: PersonId::from_parts(1, [2; 10]).unwrap(),
        };
        w.sign_policy(1, true).await;
        w.lender
            .set_ssh_key(bot, SshKey::parse(KEY).unwrap())
            .await
            .unwrap();
        w
    }

    async fn sign_policy(&self, serial: u32, ssh: bool) {
        let entry = json!({ "key": KEY, "max_minutes": 60 });
        let section: Section = serde_json::from_value(json!({
            "host": self.host, "serial": serial, "tasks": {},
            "accounts": { "visitor": { "identity": self.bot, "ssh": ssh.then_some(entry) } },
        }))
        .unwrap();
        section.check().unwrap();
        sqlx::query(
            "INSERT INTO root_policies (serial, set_by, proof_id, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(serial)
        .bind(self.person.to_string())
        .bind(format!("policy-{serial}"))
        .bind(T0)
        .execute(self.store.pool())
        .await
        .unwrap();
        sqlx::query("INSERT INTO root_policy_sections (serial, host_id, section, sha256) VALUES (?, ?, ?, ?)")
            .bind(serial)
            .bind(self.host.to_string())
            .bind(section.text())
            .bind(&section.hash()[..])
            .execute(self.store.pool())
            .await
            .unwrap();
    }

    fn at(&self, ms: i64) {
        self.clock.store(ms, Ordering::SeqCst);
    }

    async fn ask_for(&self, machine: &str, minutes: u32) -> Result<VisitView, LendError> {
        let ask = VisitAsk {
            machine: machine.into(),
            account: None,
            minutes,
            reason: WHY.into(),
        };
        self.lender.visit_ask(self.bot, ask).await
    }

    fn doc(&self, r: &VisitView) -> VisitDoc {
        VisitDoc {
            v: VISIT_VERSION,
            id: r.id,
            host: self.host,
            nonce: "0".repeat(64),
            account: "visitor".into(),
            uid: 1001,
            identity: self.bot,
            serial: 1,
            key: SshKey::parse(KEY).unwrap().fingerprint(),
            from: [].into(),
            minutes: r.asked_minutes,
        }
    }

    /// Asked for, and looked at by the machine.
    async fn asked(&self) -> SshVisitId {
        let r = self.ask_for("web", 60).await.unwrap();
        let text = self.doc(&r).text();
        self.lender
            .visit_written(self.host, r.id, text)
            .await
            .unwrap();
        r.id
    }

    async fn approve(&self, id: SshVisitId, minutes: u32) -> Result<(), LendError> {
        common::store_proof_as(
            &self.store,
            SSH_APPROVE_ACTION,
            &id.to_string(),
            self.person,
            &[],
            None,
        )
        .await;
        let proof: String =
            sqlx::query_scalar("SELECT id FROM step_up_proofs ORDER BY rowid DESC LIMIT 1")
                .fetch_one(self.store.pool())
                .await
                .unwrap();
        let mut tx = self.store.begin_write().await.unwrap();
        self.lender
            .visit_approve_in(&mut tx, id, minutes, self.person, &proof)
            .await?;
        tx.commit().await.unwrap();
        Ok(())
    }

    async fn open(&self) -> SshVisitId {
        let id = self.asked().await;
        self.approve(id, 30).await.unwrap();
        self.lender.visit_start(self.host, id).await.unwrap();
        self.report(id, opened()).await.unwrap();
        id
    }

    async fn report(&self, id: SshVisitId, r: VisitReport) -> Result<(), LendError> {
        self.lender.visit_report(self.host, id, r).await
    }

    async fn phase(&self, id: SshVisitId) -> &'static str {
        self.lender.visit_get(self.bot, id).await.unwrap().phase()
    }

    /// What the machine is told, in one word for each.
    async fn work(&self) -> Vec<&'static str> {
        let all = self.lender.visit_work(self.host, Duration::ZERO).await;
        let word = |w: VisitWork| match w {
            VisitWork::Look(_) => "look",
            VisitWork::Open(_) => "open",
            VisitWork::Keep(_) => "keep",
            VisitWork::End(_) => "end",
        };
        all.unwrap().into_iter().map(word).collect()
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }

    async fn sql(&self, sql: &'static str) {
        sqlx::query(sql).execute(self.store.pool()).await.unwrap();
    }
}

fn rule<T: std::fmt::Debug>(r: Result<T, LendError>) -> String {
    match r {
        Err(LendError::RootRefused { rule, .. }) => rule,
        other => panic!("{other:?}"),
    }
}

fn opened() -> VisitReport {
    VisitReport::Opened {
        host_keys: vec![KEY.into()],
        port: 22,
    }
}

fn ended(why: &str) -> VisitReport {
    VisitReport::Ended {
        why: why.into(),
        programs_ended: 3,
    }
}

const NOTHING: [&str; 0] = [];

#[tokio::test]
async fn a_visit_from_asking_to_its_end() {
    let w = World::new().await;
    let r = w.ask_for("web", 60).await.unwrap();
    let id = r.id;
    assert_eq!((r.phase(), r.account.as_str()), ("waiting", "visitor"));
    assert_eq!(w.work().await, ["look"]);
    // Nobody can approve before the machine has looked.
    assert!(matches!(
        w.approve(id, 30).await,
        Err(LendError::BadInput(_))
    ));
    // Another request's document, and one from another machine.
    let mut other = w.doc(&r);
    other.minutes = 59;
    let written = |host, doc: VisitDoc| {
        let text = doc.text();
        let l = w.lender.clone();
        async move { l.visit_written(host, id, text).await }
    };
    assert!(matches!(
        written(w.host, other).await,
        Err(LendError::BadInput(_))
    ));
    let db = HostId::from_parts(1, [4; 10]).unwrap();
    assert!(written(db, w.doc(&r)).await.is_err());
    written(w.host, w.doc(&r)).await.unwrap();
    written(w.host, w.doc(&r)).await.unwrap();
    assert_eq!(w.work().await, NOTHING);
    let mut again = w.doc(&r);
    again.nonce = "1".repeat(64);
    assert!(written(w.host, again).await.is_err(), "written once");

    assert!(matches!(
        w.lender.visit_start(w.host, id).await,
        Err(LendError::RequestDecided)
    ));
    for minutes in [0, 61] {
        assert!(matches!(
            w.approve(id, minutes).await,
            Err(LendError::BadInput(_))
        ));
    }
    w.approve(id, 30).await.unwrap();
    assert_eq!(
        (w.work().await, w.phase(id).await),
        (vec!["open"], "opening")
    );
    assert_eq!(rule(w.ask_for("web", 5).await), "already_open");
    w.sql("UPDATE host_recording SET state = 'no_daemon'").await;
    assert!(matches!(
        w.lender.visit_start(w.host, id).await,
        Err(LendError::NotRecorded)
    ));
    w.sql("UPDATE host_recording SET state = 'on'").await;
    w.lender.visit_start(w.host, id).await.unwrap();
    assert!(w.lender.visit_start(w.host, id).await.is_err(), "only once");

    // The time starts when it is open.
    w.at(T0 + 5 * MIN);
    for bad in ["", "ssh-ed25519", "ssh-dss AAAA", "ssh-rsa AA\nssh-rsa BB"] {
        let r = VisitReport::Opened {
            host_keys: vec![bad.into()],
            port: 22,
        };
        assert!(
            matches!(w.report(id, r).await, Err(LendError::BadInput(_))),
            "{bad:?}"
        );
    }
    w.report(id, opened()).await.unwrap();
    w.report(id, opened()).await.unwrap();
    let v = w.lender.visit_get(w.bot, id).await.unwrap();
    assert_eq!(v.phase(), "open");
    let v = v.visit.unwrap();
    assert_eq!(
        (v.ends_ms, v.port, v.host_keys),
        (Some(T0 + 35 * MIN), Some(22), vec![KEY.to_owned()])
    );
    assert_eq!(w.work().await, ["keep"]);

    w.lender.visit_take_back(id, w.person).await.unwrap();
    assert_eq!((w.work().await, w.phase(id).await), (vec!["end"], "ending"));
    w.report(id, VisitReport::Stuck).await.unwrap();
    w.report(id, ended("taken_back")).await.unwrap();
    w.report(id, ended("taken_back")).await.unwrap();
    assert!(w.report(id, opened()).await.is_err());
    assert_eq!((w.work().await, w.phase(id).await), (vec![], "ended"));
    for kind in [
        "ssh.requested",
        "ssh.checked",
        "ssh.approved",
        "ssh.opened",
        "ssh.recalled",
        "ssh.stuck",
        "ssh.ended",
    ] {
        assert_eq!(w.events(kind).await, 1, "{kind}");
    }
    // And now there may be another one.
    w.ask_for("web", 5).await.unwrap();
}

#[tokio::test]
async fn what_the_rules_or_the_machine_dont_allow() {
    let w = World::new().await;
    // The same answer for a machine that isn't there, one without this AI, and an account that isn't its own.
    let ask = |machine: &str, account: Option<&str>| VisitAsk {
        machine: machine.into(),
        account: account.map(Into::into),
        minutes: 5,
        reason: WHY.into(),
    };
    let mut said = Vec::new();
    for a in [ask("none", None), ask("db", None), ask("web", Some("root"))] {
        let e = w.lender.visit_ask(w.bot, a).await.unwrap_err();
        said.push(e.to_string());
        assert_eq!(rule::<()>(Err(e)), "machine_not_listed");
    }
    assert!(said.iter().all(|s| *s == said[0]));
    assert_eq!(rule(w.ask_for("web", 61).await), "time_too_long");
    w.lender
        .set_ssh_key(w.bot, SshKey::parse(OTHER).unwrap())
        .await
        .unwrap();
    assert_eq!(rule(w.ask_for("web", 5).await), "key_not_pinned");
    w.lender
        .set_ssh_key(w.bot, SshKey::parse(KEY).unwrap())
        .await
        .unwrap();
    assert_eq!(w.events("ssh.refused").await, 2);

    w.sql("UPDATE host_recording SET reported_at = 1").await;
    assert_eq!(rule(w.ask_for("web", 5).await), "machine_away");
    w.sql("UPDATE host_recording SET reported_at = 1766160000000")
        .await;

    // The machine says no.
    let r = w.ask_for("web", 5).await.unwrap();
    let no = |rule: &'static str| w.lender.visit_refused(w.host, r.id, rule.to_owned());
    assert!(no("Not a rule").await.is_err());
    no("account_not_ready").await.unwrap();
    assert!(no("account_not_ready").await.is_err());
    let r = w.lender.visit_get(w.bot, r.id).await.unwrap();
    assert_eq!(
        (r.phase(), r.refusal_rule.as_deref()),
        ("refused", Some("account_not_ready"))
    );

    // The machine goes by older rules than Keyholder.
    let r = w.ask_for("web", 5).await.unwrap();
    w.sign_policy(2, true).await;
    let text = w.doc(&r).text();
    assert!(matches!(
        w.lender.visit_written(w.host, r.id, text).await,
        Err(LendError::TermsChanged)
    ));
    assert_eq!(w.phase(r.id).await, "refused");

    // Another AI sees none of it.
    let other = IdentityId::from_parts(1, [9; 10]).unwrap();
    assert!(w.lender.visit_get(other, r.id).await.is_err());
    assert!(w.lender.visit_done(other, r.id).await.is_err());
}

#[tokio::test]
async fn rules_that_change_while_the_owner_looks_need_a_new_request() {
    let w = World::new().await;
    let id = w.asked().await;
    w.sign_policy(2, false).await;
    assert!(matches!(
        w.approve(id, 30).await,
        Err(LendError::TermsChanged)
    ));
}

#[tokio::test]
async fn a_pause_or_a_stop_of_everything_ends_it_and_nothing_is_left_waiting() {
    let w = World::new().await;
    // Open, approved but not opened, and waiting: each is over for the machine.
    for step in 0..3 {
        let id = match step {
            0 => w.open().await,
            1 => {
                let id = w.asked().await;
                w.approve(id, 30).await.unwrap();
                id
            }
            _ => w.asked().await,
        };
        let mut tx = w.store.begin_write().await.unwrap();
        kh_lend::root::end_root_requests(&mut tx, Some(w.bot), Actor::System, "paused", T0)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if step == 0 {
            assert_eq!(w.work().await, ["end"]);
            w.report(id, ended("taken_back")).await.unwrap();
        }
        assert_eq!(w.work().await, NOTHING, "{step}");
        let phase = w.phase(id).await;
        assert_eq!(phase, if step == 2 { "expired" } else { "ended" });
        assert!(w.lender.visit_start(w.host, id).await.is_err());
    }
    // Everything is shut down: an open one ends, and none starts.
    let id = w.open().await;
    w.sql(
        "UPDATE lending_state SET shut_down_at = 1, shut_down_by = 'p_00000000000000000000000000'",
    )
    .await;
    assert_eq!(w.work().await, ["end"]);
    w.report(id, ended("taken_back")).await.unwrap();
    assert!(matches!(
        w.ask_for("web", 5).await,
        Err(LendError::Halted(_))
    ));
}

#[tokio::test]
async fn the_ai_gives_up_or_is_done() {
    let w = World::new().await;
    let id = w.asked().await;
    let r = w.lender.visit_done(w.bot, id).await.unwrap();
    assert_eq!(r.phase(), "cancelled");
    w.lender.visit_done(w.bot, id).await.unwrap();
    // The approval came, but the AI no longer wants it.
    let id = w.asked().await;
    w.approve(id, 30).await.unwrap();
    assert_eq!(
        w.lender.visit_done(w.bot, id).await.unwrap().phase(),
        "ended"
    );
    assert_eq!(w.work().await, NOTHING);
    let id = w.open().await;
    assert_eq!(w.lender.visits(w.bot).await.unwrap().len(), 1);
    assert_eq!(
        w.lender.visit_done(w.bot, id).await.unwrap().phase(),
        "ending"
    );
    assert_eq!(w.work().await, ["end"]);
}

#[tokio::test]
async fn nobody_answers() {
    let w = World::new().await;
    let sweep = || async { w.lender.sweep().await.unwrap() };
    let id = w.asked().await;
    w.at(T0 + ROOT_TTL_MS + 1);
    assert!(matches!(
        w.approve(id, 30).await,
        Err(LendError::RequestDecided)
    ));
    sweep().await;
    assert_eq!(w.phase(id).await, "expired");

    // Approved, and the machine never came for it, or couldn't open it.
    let start = T0 + ROOT_TTL_MS + 1;
    let id = w.asked().await;
    w.approve(id, 30).await.unwrap();
    w.at(start + ROOT_TTL_MS + 1);
    assert_eq!(w.work().await, NOTHING);
    sweep().await;
    assert_eq!(w.phase(id).await, "ended");
    let id = w.asked().await;
    w.approve(id, 30).await.unwrap();
    w.report(id, ended("server_not_ready")).await.unwrap();
    let r = w.lender.visit_get(w.bot, id).await.unwrap();
    assert_eq!(
        (r.phase(), r.failed_why.as_deref()),
        ("ended", Some("server_not_ready"))
    );
    assert!(w.lender.visit_start(w.host, id).await.is_err());

    // The machine goes silent during a visit. The owner is told once, and Keyholder never says that it is over.
    let id = w.open().await;
    let end = w.lender.visit_get(w.bot, id).await.unwrap();
    let end = end.visit.unwrap().ends_ms.unwrap();
    w.at(end + 5 * MIN - 1);
    sweep().await;
    assert_eq!(w.events("ssh.stuck").await, 0);
    w.at(end + 5 * MIN);
    sweep().await;
    sweep().await;
    assert_eq!(w.events("ssh.stuck").await, 1);
    assert_eq!(w.phase(id).await, "open");
}

#[tokio::test]
async fn declines_and_floods_pause_the_ai() {
    let w = World::new().await;
    let streak = Config::default().decline_streak;
    for _ in 0..streak {
        let id = w.asked().await;
        w.lender.visit_decline(id, w.person).await.unwrap();
    }
    assert!(matches!(
        w.ask_for("web", 5).await,
        Err(LendError::IdentityPaused { .. })
    ));

    let w = World::new().await;
    let mut n = 0;
    while w
        .ask_for("web", 61)
        .await
        .is_err_and(|e| matches!(e, LendError::RootRefused { .. }))
    {
        n += 1;
        assert!(n < 1000);
    }
    assert!(matches!(
        w.ask_for("web", 5).await,
        Err(LendError::IdentityPaused { .. })
    ));
}

#[tokio::test]
async fn a_waiting_call_answers_at_once_when_something_happens() {
    let w = World::new().await;
    let id = w.asked().await;
    let long = Duration::from_secs(20);
    let start = std::time::Instant::now();
    let (l, host, bot) = (w.lender.clone(), w.host, w.bot);
    let machine = tokio::spawn({
        let l = l.clone();
        async move { l.visit_work(host, long).await.unwrap() }
    });
    let ai = tokio::spawn(async move { l.visit_wait(bot, id, long).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    w.approve(id, 30).await.unwrap();
    w.lender.root_decided();
    let work = machine.await.unwrap();
    assert!(matches!(work.as_slice(), [VisitWork::Open(r)] if r.state == RootState::Approved));
    w.lender.visit_start(w.host, id).await.unwrap();
    // One that ends is news as well.
    w.report(id, opened()).await.unwrap();
    assert_eq!(ai.await.unwrap().phase(), "open");
    let l = w.lender.clone();
    let machine = tokio::spawn(async move { l.visit_work(host, long).await.unwrap() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    w.lender.visit_take_back(id, w.person).await.unwrap();
    assert!(matches!(
        machine.await.unwrap().as_slice(),
        [VisitWork::End(_)]
    ));
    assert!(start.elapsed() < Duration::from_secs(5));
    // A program outside a visit is written down, for an account in the rules.
    let stray = |account: &str| w.lender.visit_stray(w.host, account.to_owned(), 2);
    assert!(stray("visitor").await.unwrap());
    assert!(!stray("visitor").await.unwrap(), "once an hour");
    assert!(stray("sam").await.is_err());
    assert_eq!(w.events("ssh.stray").await, 2);
}

#[tokio::test]
async fn the_ai_says_what_it_was_for_once_it_is_over() {
    let w = World::new().await;
    sqlx::query("UPDATE used_for_since SET at = 0")
        .execute(w.store.pool())
        .await
        .unwrap();
    let points = ["Fixed the menu".to_owned()];
    let said = async |id| {
        let id = kh_lend::AccessId::Visit(id);
        w.lender.say_used(w.bot, id, &points).await
    };
    let id = w.asked().await;
    w.lender.visit_done(w.bot, id).await.unwrap();
    assert!(said(id).await.is_err(), "it never opened");
    let id = w.open().await;
    assert!(said(id).await.is_err(), "it is still open");
    w.lender.visit_done(w.bot, id).await.unwrap();
    let open = w.lender.unsaid(w.bot).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!((&*open[0].kind, &open[0].id), ("visit", &id.to_string()));
    said(id).await.unwrap();
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());
    assert_eq!(w.events("activity.said").await, 1);
}
