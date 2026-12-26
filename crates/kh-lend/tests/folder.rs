//! Folder loans: what is refused, approving for less time, and following a loan until the machine says it is over.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::time::Duration;

use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderLoanId, HostId, IdentityId, PersonId};
use kh_core::root::folder::{FOLDER_VERSION, FolderDoc, Listed};
use kh_core::root::policy::Section;
use kh_lend::folder::folder_request;
use kh_lend::{
    Clock, Config, FOLDER_APPROVE_ACTION, FolderAsk, FolderLoanState, FolderOrder, FolderRefusal,
    FolderReport, FolderView, LendError, Lender, ROOT_TTL_MS, RootState,
};
use kh_store::{Store, rows};
use kh_testkit::FakeVault;
use serde_json::json;

const T0: i64 = 1_766_160_000_000;
const MIN: i64 = 60_000;
const WHY: &str = "fix the menu on small screens";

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
    next: AtomicU8,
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
            next: AtomicU8::new(1),
        };
        w.sign_policy(1).await;
        w
    }

    async fn sign_policy(&self, serial: u32) {
        let section: Section = serde_json::from_value(json!({
            "host": self.host, "serial": serial, "tasks": {},
            "accounts": { "agent": { "identity": self.bot, "folders": {
                "/srv/projects": { "write": true, "max_minutes": 120 },
                "/srv/docs": { "write": false, "max_minutes": 120 },
            } } },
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

    fn id(&self) -> FolderLoanId {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        FolderLoanId::from_parts(5, [n; 10]).unwrap()
    }

    fn doc(&self) -> FolderDoc {
        FolderDoc {
            v: FOLDER_VERSION,
            id: self.id(),
            host: self.host,
            nonce: "0".repeat(64),
            account: "agent".into(),
            uid: 1001,
            identity: self.bot,
            serial: 1,
            path: "/srv/projects/site".into(),
            dev: 1,
            inode: 2,
            owner: "sam".into(),
            write: true,
            minutes: 60,
            files: 0,
            folders: 0,
            bytes: 0,
            largest: vec![],
            left_out: Listed::default(),
            included: BTreeSet::new(),
            git: false,
            starts_programs: Listed::default(),
            already_open: false,
        }
    }

    async fn send(&self, d: &FolderDoc) -> Result<FolderLoanId, LendError> {
        let ask = FolderAsk {
            folder_doc: d.text(),
            reason: WHY.into(),
        };
        self.lender.folder_ask(self.host, ask).await.map(|r| r.id)
    }

    async fn asked(&self) -> FolderLoanId {
        self.send(&self.doc()).await.unwrap()
    }

    async fn proof(&self, action: &str, subject: &str) -> String {
        common::store_proof_as(&self.store, action, subject, self.person, &[], None).await;
        sqlx::query_scalar("SELECT id FROM step_up_proofs ORDER BY rowid DESC LIMIT 1")
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }

    async fn approve(&self, id: FolderLoanId, minutes: u32) -> Result<(), LendError> {
        let proof = self.proof(FOLDER_APPROVE_ACTION, &id.to_string()).await;
        let mut tx = self.store.begin_write().await.unwrap();
        self.lender
            .folder_approve_in(&mut tx, id, minutes, self.person, &proof)
            .await?;
        tx.commit().await.unwrap();
        Ok(())
    }

    async fn report(&self, id: FolderLoanId, r: FolderReport) {
        self.lender.folder_report(self.host, id, r).await.unwrap();
    }

    async fn open(&self) -> FolderLoanId {
        let id = self.asked().await;
        self.approve(id, 30).await.unwrap();
        self.lender.folder_start(self.host, id).await.unwrap();
        self.report(id, FolderReport::Opened).await;
        id
    }

    async fn see(&self, id: FolderLoanId) -> FolderView {
        let mut c = self.store.pool().acquire().await.unwrap();
        folder_request(&mut c, id).await.unwrap().unwrap()
    }

    async fn order(&self, id: FolderLoanId) -> FolderOrder {
        self.lender.folder_order(self.host, id).await.unwrap().1
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

fn rule<T: std::fmt::Debug>(r: Result<T, LendError>) -> String {
    match r {
        Err(LendError::RootRefused { rule, .. }) => rule,
        other => panic!("{other:?}"),
    }
}

fn ended(why: &str) -> FolderReport {
    FolderReport::Ended {
        why: why.into(),
        handed_over: 2,
        programs_ended: 1,
        linked_outside: 0,
        not_found: 0,
    }
}

#[tokio::test]
async fn a_loan_from_asking_to_taken_back() {
    let w = World::new().await;
    let id = w.asked().await;
    assert_eq!(w.order(id).await, FolderOrder::Wait);
    // Nothing opens before the approval, and the owner can't give more than was asked for.
    assert!(matches!(
        w.lender.folder_start(w.host, id).await,
        Err(LendError::RequestDecided)
    ));
    for minutes in [0, 61] {
        assert!(matches!(
            w.approve(id, minutes).await,
            Err(LendError::BadInput(_))
        ));
    }
    w.approve(id, 30).await.unwrap();
    assert_eq!(w.order(id).await, FolderOrder::Lend);
    let recording = async |state: &'static str| {
        sqlx::query("UPDATE host_recording SET state = ?")
            .bind(state)
            .execute(w.store.pool())
            .await
            .unwrap();
    };
    recording("no_daemon").await;
    assert!(matches!(
        w.lender.folder_start(w.host, id).await,
        Err(LendError::NotRecorded)
    ));
    recording("on").await;
    w.lender.folder_start(w.host, id).await.unwrap();
    assert!(matches!(
        w.lender.folder_start(w.host, id).await,
        Err(LendError::RequestDecided)
    ));
    // The time starts when the folder is open, not when it was approved.
    w.at(T0 + 5 * MIN);
    w.report(id, FolderReport::Opened).await;
    let loan = w.see(id).await.loan.unwrap();
    assert_eq!(
        (loan.state, loan.ends_ms),
        (FolderLoanState::Open, Some(T0 + 35 * MIN))
    );

    w.report(
        id,
        FolderReport::Closed {
            why: "recording_stopped".into(),
        },
    )
    .await;
    w.at(T0 + 10 * MIN);
    w.report(id, FolderReport::Opened).await;
    assert_eq!(
        w.see(id).await.loan.unwrap().ends_ms,
        Some(T0 + 35 * MIN),
        "opening again gives no more time"
    );

    w.lender.folder_take_back(id, w.person).await.unwrap();
    assert_eq!(w.order(id).await, FolderOrder::End);
    let loan = w.see(id).await.loan.unwrap();
    assert!(
        loan.state == FolderLoanState::Open && loan.recalled,
        "only the machine says that it is back"
    );
    w.report(id, ended("taken_back")).await;
    w.report(id, ended("taken_back")).await;
    assert_eq!(w.see(id).await.loan.unwrap().state, FolderLoanState::Ended);
    assert!(matches!(
        w.lender
            .folder_report(w.host, id, FolderReport::Opened)
            .await,
        Err(LendError::RequestDecided)
    ));
    for kind in [
        "grant.requested",
        "grant.approved",
        "grant.opened",
        "grant.closed",
        "grant.reopened",
        "grant.recalled",
        "grant.ended",
    ] {
        assert_eq!(w.events(kind).await, 1, "{kind}");
    }
}

#[tokio::test]
async fn what_the_policy_does_not_allow_is_refused_and_recorded() {
    let w = World::new().await;
    let with = |change: fn(&mut FolderDoc)| {
        let mut d = w.doc();
        change(&mut d);
        d
    };
    for (d, want) in [
        (with(|d| d.path = "/srv/other".into()), "folder_not_listed"),
        (with(|d| d.path = "/srv/docs".into()), "folder_read_only"),
        (with(|d| d.minutes = 121), "time_too_long"),
        (with(|d| d.serial = 2), "policy_mismatch"),
    ] {
        assert_eq!(rule(w.send(&d).await), want);
    }
    assert_eq!(w.events("grant.refused").await, 4);
    // A machine speaks only for the AIs the owner gave it, and for itself.
    let d = with(|d| d.identity = IdentityId::from_parts(1, [9; 10]).unwrap());
    assert_eq!(rule(w.send(&d).await), "account_not_allowed");
    let d = with(|d| d.host = HostId::from_parts(1, [4; 10]).unwrap());
    assert!(matches!(w.send(&d).await, Err(LendError::BadInput(_))));
    let r = FolderRefusal {
        id: w.id(),
        account: "agent".into(),
        path: "/srv/projects/a\u{202e}b".into(),
        write: true,
        reason: WHY.into(),
        rule: "belongs_to_root".into(),
    };
    assert_eq!(
        rule(w.lender.folder_refused(w.host, r.clone()).await),
        "belongs_to_root"
    );
    let shown: String = sqlx::query_scalar("SELECT path FROM folder_requests WHERE id = ?")
        .bind(r.id.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(shown, "/srv/projects/a\\u{202e}b");
}

#[tokio::test]
async fn another_machine_can_do_nothing_with_a_loan() {
    let w = World::new().await;
    let other = HostId::from_parts(1, [4; 10]).unwrap();
    let id = w.open().await;
    let l = &w.lender;
    assert!(matches!(
        l.folder_get(other, id).await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        l.folder_order(other, id).await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        l.folder_start(other, id).await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        l.folder_report(other, id, ended("time_up")).await,
        Err(LendError::NotFound)
    ));
    let waiting = w.asked().await;
    assert!(matches!(
        l.folder_cancel(other, waiting).await,
        Err(LendError::NotFound)
    ));
    l.folder_cancel(w.host, waiting).await.unwrap();
    assert_eq!(w.see(waiting).await.state, RootState::Cancelled);
}

#[tokio::test]
async fn an_identity_gets_three_folders_at_a_time() {
    let w = World::new().await;
    let first = w.open().await;
    w.open().await;
    let waiting = w.asked().await;
    assert_eq!(rule(w.send(&w.doc()).await), "too_many_folders");
    w.lender.folder_decline(waiting, w.person).await.unwrap();
    w.report(first, ended("given_back")).await;
    w.asked().await;
}

#[tokio::test]
async fn a_pause_and_a_shutdown_call_every_folder_back() {
    let w = World::new().await;
    let (id, waiting) = (w.open().await, w.asked().await);
    w.lender
        .pause_identity(w.bot, Actor::Person(w.person), "looking at it")
        .await
        .unwrap();
    assert_eq!(w.order(id).await, FolderOrder::End);
    assert_eq!(w.see(waiting).await.state, RootState::Expired);
    // Resuming the AI doesn't give the folder back to it.
    w.lender.resume_identity(w.bot, w.person).await.unwrap();
    assert_eq!(w.order(id).await, FolderOrder::End);

    let w = World::new().await;
    let id = w.open().await;
    w.lender.shut_down(Actor::Person(w.person)).await.unwrap();
    assert_eq!(w.order(id).await, FolderOrder::End);
    w.report(id, ended("taken_back")).await;
}

#[tokio::test]
async fn a_halt_closes_folders_until_it_is_over() {
    let w = World::new().await;
    let id = w.open().await;
    let set = async |sql: &'static str| {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    };
    set("UPDATE anchor_state SET halted_at = 1, finding = 'x', next_epoch = 2, next_from = 1")
        .await;
    assert_eq!(w.order(id).await, FolderOrder::Close);
    set("UPDATE anchor_state SET halted_at = NULL, finding = NULL, next_epoch = NULL, next_from = NULL").await;
    assert_eq!(w.order(id).await, FolderOrder::Lend);
}

#[tokio::test]
async fn requests_and_silent_machines_run_out_of_time() {
    let w = World::new().await;
    let (waiting, approved) = (w.asked().await, w.asked().await);
    w.approve(approved, 10).await.unwrap();
    let id = w.open().await;
    w.at(T0 + ROOT_TTL_MS + 1);
    w.lender.sweep().await.unwrap();
    assert_eq!(w.see(waiting).await.state, RootState::Expired);
    assert_eq!(w.order(approved).await, FolderOrder::End);
    assert!(matches!(
        w.lender.folder_start(w.host, approved).await,
        Err(LendError::RequestDecided)
    ));
    // The loan ended at 30 minutes. Five later the owner hears that the machine didn't say so, once.
    w.at(T0 + 34 * MIN);
    w.lender.sweep().await.unwrap();
    assert!(!w.see(id).await.loan.unwrap().stuck);
    w.at(T0 + 35 * MIN);
    w.lender.sweep().await.unwrap();
    w.lender.sweep().await.unwrap();
    assert!(w.see(id).await.loan.unwrap().stuck);
    assert_eq!(w.events("grant.stuck").await, 1);
    w.report(id, ended("time_up")).await;
    assert!(!w.see(id).await.loan.unwrap().stuck);
}

#[tokio::test]
async fn an_approval_is_for_one_request_and_the_newest_policy() {
    let w = World::new().await;
    let (id, other) = (w.asked().await, w.asked().await);
    let wrong = w.proof(FOLDER_APPROVE_ACTION, &other.to_string()).await;
    let mut tx = w.store.begin_write().await.unwrap();
    assert!(matches!(
        w.lender
            .folder_approve_in(&mut tx, id, 10, w.person, &wrong)
            .await,
        Err(LendError::TermsChanged)
    ));
    drop(tx);
    w.sign_policy(2).await;
    assert!(matches!(
        w.approve(id, 10).await,
        Err(LendError::TermsChanged)
    ));
}

#[tokio::test]
async fn a_waiting_machine_hears_at_once() {
    let w = World::new().await;
    let id = w.open().await;
    let wait = w
        .lender
        .folder_wait(w.host, id, FolderOrder::Lend, Duration::from_secs(20));
    let back = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        w.lender.folder_take_back(id, w.person).await.unwrap();
    };
    let begun = std::time::Instant::now();
    let (r, ()) = tokio::join!(wait, back);
    assert_eq!(r.unwrap().1, FolderOrder::End);
    assert!(begun.elapsed() < Duration::from_secs(2));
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
        let id = kh_lend::AccessId::Folder(id);
        w.lender.say_used(w.bot, id, &points).await
    };
    let id = w.asked().await;
    w.approve(id, 30).await.unwrap();
    w.lender.folder_start(w.host, id).await.unwrap();
    assert!(said(id).await.is_err(), "it never opened");
    w.report(id, FolderReport::Opened).await;
    assert!(said(id).await.is_err(), "it is still open");
    w.report(id, ended("done")).await;
    let open = w.lender.unsaid(w.bot).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!((&*open[0].kind, &open[0].id), ("folder", &id.to_string()));
    said(id).await.unwrap();
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());
    assert_eq!(w.events("activity.said").await, 1);
}
