//! The audit match: which reads and mints in the vault's log are taken as approved, what is a
//! finding, and what must never halt lending by mistake.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};

use kh_core::ceiling::{Ceiling, Scope};
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId, UseId};
use kh_core::model::{ExposureTier, KeyKind, Terms};
use kh_core::text::{AiText, TextField};
use kh_lend::audit::{self, BLIND_AFTER_MS, MINT_WINDOW_MS, USE_WINDOW_MS};
use kh_lend::{
    ApprovalInput, AuditReport, BrokerAsk, Clock, Config, Halt, KeyRequest, LendError, Lender,
};
use kh_store::Store;
use kh_store::rows::{self, NewKey};
use kh_testkit::FakeVault;
use kh_vault::auditlog::{Batch, Cursor, Entry, What};

const T0: i64 = 1_766_160_000_000;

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
    vault: FakeVault,
    clock: Arc<AtomicI64>,
    store: Store,
    bot: IdentityId,
    person: PersonId,
    key: KeyId,
    other: KeyId,
    next: AtomicU32,
}

impl World {
    /// A world whose match is running.
    async fn new() -> Self {
        let w = Self::idle().await;
        w.step(Batch {
            started: true,
            ..Batch::default()
        })
        .await;
        w.pass(1000);
        w
    }

    /// A world whose match has seen nothing yet.
    async fn idle() -> Self {
        let store = Store::open_in_memory().await.unwrap();
        let clock = Arc::new(AtomicI64::new(T0));
        let vault = FakeVault::default();
        let folder = FolderId::from_parts(1, [1; 10]).unwrap();
        let bot = IdentityId::from_parts(1, [2; 10]).unwrap();
        let key = KeyId::from_parts(1, [3; 10]).unwrap();
        let other = KeyId::from_parts(1, [4; 10]).unwrap();
        let person = PersonId::from_parts(1, [5; 10]).unwrap();
        let ceiling = Ceiling {
            max_terms: Terms::new(7200, 50).unwrap(),
            max_open_loans: 9,
            scope: Scope {
                folders: [folder].into(),
                ..Scope::default()
            },
            max_tier: ExposureTier::Exposed,
            ..Ceiling::closed()
        };
        let mut tx = store.begin_write().await.unwrap();
        rows::insert_folder(tx.conn(), folder, "ci", T0)
            .await
            .unwrap();
        rows::insert_identity(tx.conn(), bot, "CI bot", &ceiling, T0)
            .await
            .unwrap();
        for (id, name) in [(key, "forge-token"), (other, "db-login")] {
            let k = NewKey {
                id,
                name,
                folder: Some(folder),
                kind: KeyKind::ApiKey,
                tier: ExposureTier::Brokered,
                description: "",
                admin: false,
                canary: false,
            };
            rows::insert_key(tx.conn(), &k, T0).await.unwrap();
            let d = common::destination(KeyKind::ApiKey);
            rows::insert_destination(tx.conn(), id, &d, person, T0)
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        vault.put(key, "v");
        Self {
            lender: Lender::new(
                store.clone(),
                vault.clone(),
                TestClock(clock.clone()),
                Config::default(),
            ),
            vault,
            clock,
            store,
            bot,
            person,
            key,
            other,
            next: AtomicU32::new(1),
        }
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn pass(&self, ms: i64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn n(&self) -> u32 {
        self.next.fetch_add(1, Ordering::SeqCst)
    }

    /// Approves a loan of the key and issues it.
    async fn try_lend(&self) -> Result<LoanId, LendError> {
        let loan = self.approve().await?;
        self.lender.issue(loan, None).await.map(|l| l.id)
    }

    /// Approves a loan and leaves it issuing.
    async fn approve(&self) -> Result<LoanId, LendError> {
        let r = self
            .lender
            .request_key(
                self.bot,
                KeyRequest {
                    key: "forge-token".into(),
                    duration_secs: 3600,
                    uses: 5,
                    reason: "push the release tag to the forge".into(),
                    retry_of: None,
                },
            )
            .await?;
        let input = ApprovalInput {
            terms: Terms::new(3600, 5).unwrap(),
            new_key: None,
        };
        let p = common::proof(&self.lender, r.id, self.person, &input).await;
        let mut tx = self.store.begin_write().await.unwrap();
        let a = self
            .lender
            .approve_in(&mut tx, r.id, self.person, &input, &p)
            .await?;
        tx.commit().await.unwrap();
        Ok(a.loan)
    }

    /// A loan whose mint the log shows.
    async fn lend(&self) -> LoanId {
        let l = self.try_lend().await.unwrap();
        let r = self.step(batch([self.mint(&self.accessor(l).await)])).await;
        assert_eq!(r, AuditReport::default());
        l
    }

    async fn accessor(&self, l: LoanId) -> String {
        sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
            .bind(l.to_string())
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }

    /// Records a use, as whatever reads for the AI does before it asks the vault.
    async fn record_use(&self, l: LoanId, n: u32) {
        let id = UseId::from_parts(1, [u8::try_from(self.n()).unwrap(); 10]).unwrap();
        let reason = AiText::new(TextField::Reason, "push the release tag now").unwrap();
        let mut tx = self.store.begin_write().await.unwrap();
        rows::record_use(tx.conn(), id, l, n, &reason, None, self.now())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    fn entry(&self, what: What, accessor: &str) -> Entry {
        Entry {
            audit_id: format!("req-{}", self.n()),
            at_ms: self.now(),
            what,
            accessor: Some(accessor.to_owned()),
            remote: "10.0.0.9".into(),
        }
    }

    fn read(&self, key: KeyId, accessor: &str) -> Entry {
        self.entry(
            What::Read {
                key: key.to_string(),
            },
            accessor,
        )
    }

    fn mint(&self, accessor: &str) -> Entry {
        self.entry(What::Mint, accessor)
    }

    async fn step(&self, mut b: Batch) -> AuditReport {
        b.plain = true;
        self.lender.match_audit(&b).await.unwrap()
    }

    async fn halted(&self) -> Option<Halt> {
        self.lender.halted().await.unwrap()
    }

    async fn one_finding(&self, b: Batch) -> String {
        let r = self.step(b).await;
        assert_eq!(r.findings.len(), 1, "{r:?}");
        assert_eq!(self.halted().await, Some(Halt::AuditMismatch));
        r.findings[0].clone()
    }

    async fn no_finding(&self, b: Batch) {
        let r = self.step(b).await;
        assert_eq!(r.findings, Vec::<String>::new());
        assert_eq!(self.halted().await, None);
    }

    async fn ack(&self) {
        let mut tx = self.store.begin_write().await.unwrap();
        assert!(
            audit::acknowledge_in(&mut tx, self.person, "proof", self.now())
                .await
                .unwrap()
                > 0
        );
        tx.commit().await.unwrap();
    }

    async fn loan_state(&self, l: LoanId) -> String {
        sqlx::query_scalar("SELECT state FROM loans WHERE id = ?")
            .bind(l.to_string())
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

fn batch(entries: impl Into<Vec<Entry>>) -> Batch {
    Batch {
        entries: entries.into(),
        caught_up: true,
        ..Batch::default()
    }
}

#[tokio::test]
async fn an_approved_read_matches_once() {
    let w = World::new().await;
    let l = w.lend().await;
    let acc = w.accessor(l).await;
    w.record_use(l, 1).await;
    w.pass(300);
    let read = w.read(w.key, &acc);
    w.no_finding(batch([read.clone()])).await;
    // The same entry read again, as after a restart, is not a second read.
    w.no_finding(batch([read])).await;
    // A second read with no use of its own is one.
    let what = w.one_finding(batch([w.read(w.key, &acc)])).await;
    assert!(
        what.contains("forge-token") && what.contains("CI bot") && what.contains("10.0.0.9"),
        "{what}"
    );
    // The loan's token is in other hands, so the loan ends and the token goes.
    assert_eq!(w.loan_state(l).await, "ended");
    assert!(w.vault.revoked().contains(&acc));
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_request_through_the_broker_covers_one_read() {
    let w = World::new().await;
    let l = w.lend().await;
    let acc = w.accessor(l).await;
    let loan = l.to_string();
    let ask = BrokerAsk {
        loan: &loan,
        host: "forge.example",
        method: "GET",
        path: "/api/v1/version",
        query: None,
    };
    w.lender.broker_begin(w.bot, ask).await.unwrap();
    // The broker may take 30 seconds to start its read, and the vault 30 more to answer it.
    w.pass(60_000);
    w.no_finding(batch([w.read(w.key, &acc)])).await;
    w.one_finding(batch([w.read(w.key, &acc)])).await;
}

#[tokio::test]
async fn a_use_covers_a_read_for_a_minute_only() {
    let w = World::new().await;
    let l = w.lend().await;
    let acc = w.accessor(l).await;
    w.record_use(l, 1).await;
    w.pass(USE_WINDOW_MS - 1000);
    w.no_finding(batch([w.read(w.key, &acc)])).await;
    w.record_use(l, 2).await;
    w.pass(USE_WINDOW_MS + 10_000);
    w.one_finding(batch([w.read(w.key, &acc)])).await;
}

#[tokio::test]
async fn a_use_with_no_read_is_not_a_finding() {
    let w = World::new().await;
    let l = w.lend().await;
    w.record_use(l, 1).await;
    w.pass(10 * USE_WINDOW_MS);
    w.no_finding(batch([])).await;
    w.record_use(l, 2).await;
    let acc = w.accessor(l).await;
    w.no_finding(batch([w.read(w.key, &acc)])).await;
}

#[tokio::test]
async fn a_read_with_a_token_nobody_lent_halts_until_a_person_looks() {
    let w = World::new().await;
    let l = w.lend().await;
    let what = w.one_finding(batch([w.read(w.key, "stranger")])).await;
    assert!(
        what.contains("forge-token") && what.contains("did not lend"),
        "{what}"
    );
    // Only a loan's own token is ever revoked: this one may be an administrator's.
    assert!(w.vault.revoked().is_empty());
    assert_eq!(w.loan_state(l).await, "active");
    assert!(matches!(
        w.try_lend().await,
        Err(LendError::Halted(Halt::AuditMismatch))
    ));
    w.step(batch([])).await;
    assert_eq!(w.halted().await, Some(Halt::AuditMismatch));
    w.ack().await;
    w.no_finding(batch([])).await;
    w.lend().await;
}

#[tokio::test]
async fn a_loan_token_that_read_another_key_is_a_finding() {
    let w = World::new().await;
    let l = w.lend().await;
    w.record_use(l, 1).await;
    let acc = w.accessor(l).await;
    let what = w.one_finding(batch([w.read(w.other, &acc)])).await;
    assert!(
        what.contains("db-login") && what.contains("another key"),
        "{what}"
    );
    assert_eq!(w.loan_state(l).await, "ended");
}

#[tokio::test]
async fn a_token_nobody_asked_for_is_a_finding_and_is_revoked() {
    let w = World::new().await;
    w.vault.set_unreachable(true);
    let what = w.one_finding(batch([w.mint("thief")])).await;
    assert!(what.contains("did not ask for"), "{what}");
    assert!(w.vault.revoked().is_empty());
    // Tried again once the vault answers.
    w.vault.set_unreachable(false);
    w.step(batch([])).await;
    w.step(batch([])).await;
    assert_eq!(w.vault.revoked(), ["thief"]);
}

#[tokio::test]
async fn a_mint_seen_before_its_loan_knows_it_waits() {
    let w = World::new().await;
    let l = w.approve().await.unwrap();
    w.no_finding(batch([w.mint("fake-acc-0"), w.mint("thief")]))
        .await;
    w.lender.issue(l, None).await.unwrap();
    assert_eq!(w.accessor(l).await, "fake-acc-0");
    // The loan's own is settled; the one that hid behind it is not.
    w.one_finding(batch([])).await;
    assert_eq!(w.vault.revoked(), ["thief"]);
}

#[tokio::test]
async fn a_mint_whose_answer_was_lost_is_revoked_without_a_halt() {
    let w = World::new().await;
    w.vault.lose_next_mint();
    w.try_lend().await.unwrap_err();
    w.pass(500);
    w.no_finding(batch([w.mint("fake-acc-0")])).await;
    assert_eq!(w.vault.revoked(), ["fake-acc-0"]);
    // One lost loan explains one mint.
    w.one_finding(batch([w.mint("thief")])).await;
}

#[tokio::test]
async fn a_loan_missing_from_the_log_means_the_match_is_blind() {
    let w = World::new().await;
    let l = w.try_lend().await.unwrap();
    w.pass(BLIND_AFTER_MS - 1000);
    w.no_finding(batch([])).await;
    w.pass(2000);
    // Not while there is more to read.
    let mut behind = batch([]);
    behind.caught_up = false;
    w.no_finding(behind).await;
    let what = w.one_finding(batch([])).await;
    assert!(what.contains("not seeing what the vault does"), "{what}");
    w.ack().await;
    w.pass(BLIND_AFTER_MS * 2);
    w.no_finding(batch([])).await;
    assert_eq!(w.loan_state(l).await, "active");
}

#[tokio::test]
async fn a_gap_alerts_and_does_not_halt() {
    let w = World::new().await;
    w.try_lend().await.unwrap();
    let r = w
        .step(Batch {
            gap: Some("the file was emptied".into()),
            caught_up: true,
            ..Batch::default()
        })
        .await;
    assert!(r.gap.is_some() && r.findings.is_empty());
    // The mint may have been in the part that is gone.
    w.pass(2 * BLIND_AFTER_MS);
    w.no_finding(batch([])).await;
}

#[tokio::test]
async fn a_log_that_cannot_be_read_halts_after_a_while() {
    let w = World::new().await;
    let r = w
        .lender
        .audit_unreadable("permission denied")
        .await
        .unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(w.halted().await, None);
    // A short failure passes.
    w.pass(BLIND_AFTER_MS - 1);
    w.no_finding(batch([])).await;
    w.pass(BLIND_AFTER_MS);
    let r = w
        .lender
        .audit_unreadable("permission denied")
        .await
        .unwrap();
    assert!(r.findings.is_empty());
    w.pass(BLIND_AFTER_MS);
    let r = w
        .lender
        .audit_unreadable("permission denied")
        .await
        .unwrap();
    assert!(r.findings[0].contains("permission denied"), "{r:?}");
    assert_eq!(w.halted().await, Some(Halt::AuditMismatch));
    // Said once, until a person acknowledges it and it is still so.
    let again = w
        .lender
        .audit_unreadable("permission denied")
        .await
        .unwrap();
    assert!(again.findings.is_empty());
    w.ack().await;
    let again = w
        .lender
        .audit_unreadable("permission denied")
        .await
        .unwrap();
    assert_eq!(again.findings.len(), 1);
}

#[tokio::test]
async fn a_vault_that_hides_accessors_never_starts_the_match() {
    let w = World::idle().await;
    let hidden = |w: &World| {
        let mut e = w.read(w.key, "x");
        e.accessor = None;
        Batch {
            hidden: true,
            ..batch([e])
        }
    };
    w.lender.match_audit(&hidden(&w)).await.unwrap();
    let watch = audit::watch(&mut w.store.pool().acquire().await.unwrap())
        .await
        .unwrap();
    assert_eq!(watch.running_since, None);
    assert_eq!(w.halted().await, None);
    // Once it has run, a hidden accessor means the vault's settings were changed.
    w.step(batch([])).await;
    let r = w.lender.match_audit(&hidden(&w)).await.unwrap();
    assert!(r.findings[0].contains("hid which token"), "{r:?}");
}

#[tokio::test]
async fn entries_from_before_the_first_look_are_left_alone() {
    let w = World::new().await;
    let mut old = w.read(w.key, "administrator");
    old.at_ms = T0 - 3_600_000;
    w.no_finding(batch([old])).await;
}

#[tokio::test]
async fn the_place_in_the_file_is_kept() {
    let w = World::new().await;
    assert_eq!(w.lender.audit_cursor().await.unwrap(), None);
    let c = Cursor {
        inode: u64::MAX - 3,
        pos: 4096,
        head: Some([7; 32]),
    };
    w.step(Batch {
        cursor: Some(c),
        ..batch([])
    })
    .await;
    assert_eq!(w.lender.audit_cursor().await.unwrap(), Some(c));
}

#[tokio::test]
async fn a_mint_waits_for_a_stuck_loan_no_longer_than_its_window() {
    let w = World::new().await;
    w.approve().await.unwrap();
    w.no_finding(batch([w.mint("late")])).await;
    w.pass(MINT_WINDOW_MS + 1);
    w.one_finding(batch([])).await;
}
