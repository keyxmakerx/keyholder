//! Root requests: what is refused before a person sees it, the brakes, approving, starting, and the result.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::time::Duration;

use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{HostId, IdentityId, PersonId, RootRunId};
use kh_core::root::policy::{Grant, Input, ONE_OFF, Section, Task};
use kh_core::root::run::{FileFact, ProgramFact, RUN_VERSION, RunDoc, plan_one_off, plan_task};
use kh_lend::{
    Clock, Config, Halt, KeyRequest, LendError, Lender, ROOT_APPROVE_ACTION, ROOT_TTL_MS, RootAsk,
    RootOutcome, RootRefusal, RootResult, RootState,
};
use kh_store::{Store, rows};
use kh_testkit::FakeVault;
use sha2::{Digest, Sha256};

const T0: i64 = 1_766_160_000_000;
const MIN: i64 = 60_000;
const WHY: &str = "restart it after the config change";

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
    stranger: IdentityId,
    person: PersonId,
    section: Section,
    next: AtomicU8,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn strs(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

impl World {
    async fn new() -> Self {
        let store = Store::open_in_memory().await.unwrap();
        let bot = IdentityId::from_parts(1, [1; 10]).unwrap();
        let stranger = IdentityId::from_parts(1, [9; 10]).unwrap();
        let host = HostId::from_parts(1, [3; 10]).unwrap();
        let person = PersonId::from_parts(1, [2; 10]).unwrap();
        let mut tx = store.begin_write().await.unwrap();
        for (id, name) in [(bot, "bot"), (stranger, "stranger")] {
            rows::insert_identity(tx.conn(), id, name, &Ceiling::closed(), T0)
                .await
                .unwrap();
        }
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
            .bind(T0 + 24 * 60 * MIN)
            .execute(store.pool())
            .await
            .unwrap();
        common::proofs_table(&store).await;
        let mut section = Section::empty(host);
        let task = |program: &str, args: &[&str], input: (&str, Input)| Task {
            title: "A task".into(),
            program: program.into(),
            args: strs(args),
            inputs: [(input.0.to_owned(), input.1)].into(),
            env: BTreeMap::new(),
            dir: "/".into(),
            timeout_secs: 60,
        };
        section.tasks = [
            (
                "restart".to_owned(),
                task(
                    "/usr/bin/systemctl",
                    &["restart", "{unit}"],
                    (
                        "unit",
                        Input::Choice {
                            values: strs(&["nginx.service"]),
                        },
                    ),
                ),
            ),
            (
                "install-conf".to_owned(),
                task(
                    "/usr/bin/install",
                    &["{conf}", "/etc/app/app.conf"],
                    ("conf", Input::File {}),
                ),
            ),
        ]
        .into();
        section.accounts = [(
            "agent".to_owned(),
            Grant {
                identity: bot,
                tasks: ["restart".into(), "install-conf".into()].into(),
                one_off: true,
                folders: BTreeMap::new(),
                ssh: None,
                deliveries: [].into(),
            },
        )]
        .into();
        let clock = Arc::new(AtomicI64::new(T0));
        let mut w = Self {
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
            stranger,
            person,
            section,
            next: AtomicU8::new(1),
        };
        w.sign_policy().await;
        w
    }

    async fn sign_policy(&mut self) {
        self.section.serial += 1;
        self.section.check().unwrap();
        let serial = i64::try_from(self.section.serial).unwrap();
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
            .bind(self.section.text())
            .bind(&self.section.hash()[..])
            .execute(self.store.pool())
            .await
            .unwrap();
    }

    fn at(&self, ms: i64) {
        self.clock.store(ms, Ordering::SeqCst);
    }

    fn id(&self) -> RootRunId {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        RootRunId::from_parts(5, [n; 10]).unwrap()
    }

    fn doc(&self, task: &str, one_off: &[&str], files: &BTreeMap<String, String>) -> RunDoc {
        let id = self.id();
        let names: Vec<&str> = files.keys().map(String::as_str).collect();
        let inputs: BTreeMap<String, String> = if task == "restart" {
            [("unit".to_owned(), "nginx.service".to_owned())].into()
        } else {
            BTreeMap::new()
        };
        let plan = if task == ONE_OFF {
            plan_one_off(
                &self.section,
                id,
                "agent",
                one_off[0],
                &strs(&one_off[1..]),
                &names,
            )
        } else {
            plan_task(&self.section, id, "agent", task, &inputs, &names)
        }
        .unwrap();
        RunDoc {
            v: RUN_VERSION,
            id,
            host: self.host,
            nonce: "0".repeat(64),
            account: "agent".into(),
            uid: 1001,
            identity: plan.identity,
            serial: self.section.serial,
            task: task.into(),
            inputs,
            program: ProgramFact {
                asked: plan.program.clone(),
                path: plan.program,
                sha256: "a".repeat(64),
                interpreter: None,
            },
            args: plan.args,
            dir: plan.dir,
            env: plan.env,
            files: files
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        FileFact {
                            size: v.len() as u64,
                            sha256: hex(&Sha256::digest(v.as_bytes())),
                        },
                    )
                })
                .collect(),
            timeout_secs: plan.timeout_secs,
        }
    }

    fn restart(&self) -> RunDoc {
        self.doc("restart", &[], &BTreeMap::new())
    }

    async fn send(&self, d: &RunDoc) -> Result<RootRunId, LendError> {
        self.send_with(d, BTreeMap::new()).await
    }

    async fn send_with(
        &self,
        d: &RunDoc,
        files: BTreeMap<String, String>,
    ) -> Result<RootRunId, LendError> {
        let ask = RootAsk {
            run_doc: d.text(),
            reason: WHY.into(),
            files,
        };
        self.lender.root_ask(self.host, ask).await.map(|v| {
            assert_eq!(v.state, RootState::Pending);
            v.id
        })
    }

    async fn asked(&self) -> RootRunId {
        self.send(&self.restart()).await.unwrap()
    }

    /// An alarm: the agent changes its own document into something on the list.
    async fn alarm(&self) -> Result<RootRunId, LendError> {
        let mut d = self.doc(ONE_OFF, &["/usr/bin/install", "/a", "/b"], &BTreeMap::new());
        d.args = strs(&["/a", "/etc/sudoers.d/x"]);
        self.send(&d).await
    }

    async fn approve(&self, id: RootRunId) -> Result<(), LendError> {
        self.approve_with(id, ROOT_APPROVE_ACTION, &id.to_string(), self.person)
            .await
    }

    async fn approve_with(
        &self,
        id: RootRunId,
        action: &str,
        subject: &str,
        signer: PersonId,
    ) -> Result<(), LendError> {
        common::store_proof_as(&self.store, action, subject, signer, &[], None).await;
        let proof: String =
            sqlx::query_scalar("SELECT id FROM step_up_proofs ORDER BY rowid DESC LIMIT 1")
                .fetch_one(self.store.pool())
                .await
                .unwrap();
        let mut tx = self.store.begin_write().await.unwrap();
        self.lender
            .root_approve_in(&mut tx, id, self.person, &proof)
            .await?;
        tx.commit().await.unwrap();
        self.lender.root_decided();
        Ok(())
    }

    async fn state(&self, id: RootRunId) -> RootState {
        self.lender.root_get(self.host, id).await.unwrap().state
    }

    async fn paused(&self) -> bool {
        self.lender.whoami(self.bot).await.unwrap().paused.is_some()
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

fn rule(r: Result<RootRunId, LendError>) -> String {
    match r {
        Err(LendError::RootRefused { rule, .. }) => rule,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn result(outcome: RootOutcome) -> RootResult {
    RootResult {
        outcome,
        duration_ms: 12,
        output_bytes: 3,
        output_sha256: [7; 32],
    }
}

#[tokio::test]
async fn asks_is_approved_runs_once_and_reports_once() {
    let w = World::new().await;
    let id = w.asked().await;
    assert!(matches!(
        w.lender.root_start(w.host, id).await,
        Err(LendError::RequestDecided)
    ));
    w.approve(id).await.unwrap();
    assert_eq!(w.state(id).await, RootState::Approved);
    w.lender.root_start(w.host, id).await.unwrap();
    assert!(matches!(
        w.lender.root_start(w.host, id).await,
        Err(LendError::RequestDecided)
    ));
    let done = result(RootOutcome::Exited(0));
    w.lender.root_finish(w.host, id, done).await.unwrap();
    w.lender.root_finish(w.host, id, done).await.unwrap();
    let other = result(RootOutcome::Exited(1));
    assert!(matches!(
        w.lender.root_finish(w.host, id, other).await,
        Err(LendError::RequestDecided)
    ));
    for k in [
        "root.requested",
        "root.approved",
        "root.started",
        "root.ran",
    ] {
        assert_eq!(w.events(k).await, 1, "{k}");
    }
}

#[tokio::test]
async fn files_reach_the_card_but_never_an_event() {
    let w = World::new().await;
    let marker = "listen 8443 marker-7f3a\n".to_owned();
    let files: BTreeMap<_, _> = [("conf".to_owned(), marker.clone())].into();
    let d = w.doc("install-conf", &[], &files);
    let changed: BTreeMap<_, _> = [("conf".to_owned(), "something else\n".to_owned())].into();
    for bad in [BTreeMap::new(), changed] {
        assert!(matches!(
            w.send_with(&d, bad).await,
            Err(LendError::BadInput(_))
        ));
    }
    w.send_with(&d, files).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT contents FROM root_request_files")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, marker);
    let leaked: i64 =
        sqlx::query_scalar("SELECT count(*) FROM events WHERE data LIKE '%marker-7f3a%'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    assert_eq!(leaked, 0);
}

#[tokio::test]
async fn a_document_must_match_the_newest_policy() {
    let mut w = World::new().await;
    let mut d = w.restart();
    d.args = strs(&["stop", "nginx.service"]);
    assert_eq!(rule(w.send(&d).await), "policy_mismatch");
    let old = w.restart();
    let waiting = w.asked().await;
    w.section.accounts.get_mut("agent").unwrap().one_off = false;
    w.sign_policy().await;
    assert_eq!(rule(w.send(&old).await), "policy_mismatch");
    // A request made under the old policy can't be approved any more.
    assert!(matches!(
        w.approve(waiting).await,
        Err(LendError::TermsChanged)
    ));
    let mut d = w.restart();
    d.task = ONE_OFF.into();
    d.inputs.clear();
    assert_eq!(rule(w.send(&d).await), "one_off_not_allowed");
    assert_eq!(w.events("root.refused").await, 3);
}

#[tokio::test]
async fn a_machine_speaks_only_for_its_own_identities() {
    let w = World::new().await;
    let mut d = w.restart();
    d.identity = w.stranger;
    for _ in 0..15 {
        d.id = w.id();
        assert_eq!(rule(w.send(&d).await), "account_not_allowed");
    }
    assert!(w.lender.whoami(w.stranger).await.unwrap().paused.is_none());
    let other = HostId::from_parts(1, [4; 10]).unwrap();
    let ask = RootAsk {
        run_doc: w.restart().text(),
        reason: WHY.into(),
        files: BTreeMap::new(),
    };
    assert!(matches!(
        w.lender.root_ask(other, ask).await,
        Err(LendError::BadInput(_))
    ));
    let id = w.asked().await;
    assert!(matches!(
        w.lender.root_get(other, id).await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        w.lender.root_cancel(other, id).await,
        Err(LendError::NotFound)
    ));
    w.approve(id).await.unwrap();
    assert!(matches!(
        w.lender.root_start(other, id).await,
        Err(LendError::NotFound)
    ));
    w.lender.root_start(w.host, id).await.unwrap();
    assert!(matches!(
        w.lender
            .root_finish(other, id, result(RootOutcome::Killed))
            .await,
        Err(LendError::NotFound)
    ));
}

#[tokio::test]
async fn three_alarms_pause_the_identity() {
    let w = World::new().await;
    assert_eq!(rule(w.alarm().await), "alarm");
    assert_eq!(rule(w.alarm().await), "alarm");
    assert!(!w.paused().await);
    assert!(matches!(
        w.alarm().await,
        Err(LendError::IdentityPaused { .. })
    ));
    assert!(w.paused().await);
    assert_eq!(w.events("root.alarm").await, 3);
}

#[tokio::test]
async fn declines_for_keys_and_for_root_count_together() {
    let w = World::new().await;
    assert_eq!(rule(w.alarm().await), "alarm");
    for _ in 0..2 {
        assert!(!w.paused().await);
        let id = w.asked().await;
        w.lender.root_decline(id, w.person).await.unwrap();
    }
    assert!(w.paused().await);

    // An approval in between starts the count again.
    let w = World::new().await;
    for approve in [false, false, true, false, false] {
        w.at(w.clock.load(Ordering::SeqCst) + 1000);
        let id = w.asked().await;
        if approve {
            w.approve(id).await.unwrap();
        } else {
            w.lender.root_decline(id, w.person).await.unwrap();
        }
    }
    assert!(!w.paused().await);
}

#[tokio::test]
async fn requests_for_keys_and_for_root_share_the_flood_brake() {
    let w = World::new().await;
    let waiting = w.asked().await;
    for _ in 0..4 {
        let ask = KeyRequest {
            key: "no-such-key".into(),
            duration_secs: 60,
            uses: 1,
            reason: WHY.into(),
            retry_of: None,
        };
        assert!(w.lender.request_key(w.bot, ask).await.is_err());
    }
    for _ in 0..5 {
        w.asked().await;
    }
    assert!(!w.paused().await);
    assert!(matches!(
        w.send(&w.restart()).await,
        Err(LendError::IdentityPaused { .. })
    ));
    // Pausing ended everything that was waiting.
    assert_eq!(w.state(waiting).await, RootState::Expired);
    assert_eq!(w.events("root.expired").await, 6);
}

#[tokio::test]
async fn pausing_and_shutting_down_stop_the_next_run() {
    let w = World::new().await;
    let approved = w.asked().await;
    w.approve(approved).await.unwrap();
    let waiting = w.asked().await;
    w.lender
        .pause_identity(w.bot, Actor::Person(w.person), "looking at it")
        .await
        .unwrap();
    assert_eq!(w.state(waiting).await, RootState::Expired);
    assert!(matches!(
        w.lender.root_start(w.host, approved).await,
        Err(LendError::IdentityPaused { .. })
    ));

    let w = World::new().await;
    let id = w.asked().await;
    w.lender.shut_down(Actor::Person(w.person)).await.unwrap();
    assert_eq!(w.state(id).await, RootState::Expired);
    w.lender.resume_identity(w.bot, w.person).await.unwrap();
    assert!(matches!(
        w.send(&w.restart()).await,
        Err(LendError::Halted(Halt::ShutDown))
    ));
}

#[tokio::test]
async fn logs_that_do_not_match_stop_root_too() {
    for (what, halt) in [
        (
            "INSERT INTO audit_findings (at, kind, what) VALUES (1, 'read', 'a key')",
            Halt::AuditMismatch,
        ),
        (
            "UPDATE anchor_state SET halted_at = 1, finding = 'x', next_epoch = 2, next_from = 1",
            Halt::LogMismatch,
        ),
        (
            "UPDATE store_state SET behind_at = 1, finding = 'x', vault_epoch = 0",
            Halt::StoreBehind,
        ),
        (
            "UPDATE store_state SET waiting_since = 1",
            Halt::StoreUnchecked,
        ),
    ] {
        let w = World::new().await;
        let approved = w.asked().await;
        w.approve(approved).await.unwrap();
        let waiting = w.asked().await;
        let mut tx = w.lender.store().begin_write().await.unwrap();
        sqlx::query(what).execute(tx.conn()).await.unwrap();
        tx.commit().await.unwrap();
        let stopped = |r: Result<(), LendError>| {
            assert!(matches!(r, Err(LendError::Halted(h)) if h == halt), "{r:?}");
        };
        stopped(w.lender.root_start(w.host, approved).await);
        stopped(w.approve(waiting).await.map(|_| ()));
        stopped(w.send(&w.restart()).await.map(|_| ()));
    }
}

#[tokio::test]
async fn approvals_need_their_own_proof_and_run_out() {
    let w = World::new().await;
    let id = w.asked().await;
    let own = id.to_string();
    let someone = PersonId::from_parts(1, [8; 10]).unwrap();
    for (action, subject, signer) in [
        ("request.approve", own.as_str(), w.person),
        (ROOT_APPROVE_ACTION, "x_other", w.person),
        (ROOT_APPROVE_ACTION, own.as_str(), someone),
    ] {
        assert!(matches!(
            w.approve_with(id, action, subject, signer).await,
            Err(LendError::TermsChanged)
        ));
    }
    w.at(T0 + ROOT_TTL_MS);
    assert!(matches!(
        w.approve(id).await,
        Err(LendError::RequestDecided)
    ));
    w.lender.sweep().await.unwrap();
    assert_eq!(w.state(id).await, RootState::Expired);

    let late = w.asked().await;
    w.approve(late).await.unwrap();
    w.at(T0 + 2 * ROOT_TTL_MS + 1);
    assert!(matches!(
        w.lender.root_start(w.host, late).await,
        Err(LendError::RequestDecided)
    ));
}

#[tokio::test]
async fn a_silent_run_is_unknown_until_it_reports() {
    let w = World::new().await;
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    w.lender.root_start(w.host, id).await.unwrap();
    let outcome = || async {
        sqlx::query_scalar::<_, Option<String>>("SELECT outcome FROM root_runs")
            .fetch_one(w.store.pool())
            .await
            .unwrap()
    };
    w.at(T0 + 10 * MIN);
    w.lender.sweep().await.unwrap();
    assert_eq!(outcome().await, None);
    w.at(T0 + 11 * MIN);
    w.lender.sweep().await.unwrap();
    assert_eq!(outcome().await.as_deref(), Some("unknown"));
    w.lender
        .root_finish(w.host, id, result(RootOutcome::TimedOut))
        .await
        .unwrap();
    assert_eq!(outcome().await.as_deref(), Some("timed_out"));
}

#[tokio::test]
async fn a_waiting_helper_hears_the_decision_at_once() {
    let w = World::new().await;
    let id = w.asked().await;
    let (seen, ()) = tokio::join!(
        w.lender.root_wait(w.host, id, Duration::from_secs(20)),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            w.lender.root_decline(id, w.person).await.unwrap();
        }
    );
    assert_eq!(seen.unwrap().state, RootState::Declined);
    let id = w.asked().await;
    let r = w
        .lender
        .root_wait(w.host, id, Duration::from_millis(20))
        .await
        .unwrap();
    assert_eq!(r.state, RootState::Pending);
}

#[tokio::test]
async fn refusals_at_the_machine_are_recorded_and_counted() {
    let w = World::new().await;
    let refuse = |account: &str, rule: &str| RootRefusal {
        id: w.id(),
        account: account.into(),
        task: ONE_OFF.into(),
        reason: WHY.into(),
        rule: rule.into(),
    };
    let r = refuse("agent", "path_ai_can_change");
    let id = r.id;
    match w.lender.root_refused(w.host, r).await {
        Err(LendError::RootRefused { rule, request, .. }) => {
            assert_eq!(rule, "path_ai_can_change");
            assert_eq!(request, Some(id));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        w.lender
            .root_refused(w.host, refuse("someone", "alarm"))
            .await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        w.lender
            .root_refused(w.host, refuse("agent", "<b>free text</b>"))
            .await,
        Err(LendError::BadInput(_))
    ));
    assert_eq!(w.events("root.refused").await, 1);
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
        let id = kh_lend::AccessId::Run(id);
        w.lender.say_used(w.bot, id, &points).await
    };
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    w.lender.root_start(w.host, id).await.unwrap();
    assert!(said(id).await.is_err(), "it still runs");
    let done = result(RootOutcome::Exited(0));
    w.lender.root_finish(w.host, id, done).await.unwrap();
    let open = w.lender.unsaid(w.bot).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!((&*open[0].kind, &open[0].id), ("root", &id.to_string()));
    said(id).await.unwrap();
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());
    assert_eq!(w.events("activity.said").await, 1);
}
