//! The lending core against a fake vault: every rule, and the order of writes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::destination;
use kh_core::broker::{Access, Attach, Denied, Destination, Host};
use kh_core::ceiling::{Ceiling, Refusal, Scope};
use kh_core::desk::{Finish, Grant, Outcome};
use kh_core::event::Actor;
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId, UseId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, LoanState, RequestState, Terms};
use kh_lend::{
    AccessId, ApprovalInput, Backend, BrokerAsk, Clock, Config, FailureKind, Halt, KeyFolder,
    KeyRequest, LendError, Lender, MintTerms, Minted, NewKeyInput, NewKeyRequest, Revocation,
    SAY_WINDOW_MS, Said, ValueSource, VaultFailure, VaultState,
};
use kh_store::Store;
use kh_store::rows::{self, NewKey};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zeroize::Zeroizing;

const T0: i64 = 1_766_160_000_000;
const SECRET: &str = "marker-secret-value-7f3a";

static N: AtomicU8 = AtomicU8::new(1);
fn rnd() -> [u8; 10] {
    [N.fetch_add(1, Ordering::Relaxed); 10]
}

// ---- the fake vault ----

#[derive(Default)]
struct FakeState {
    values: BTreeMap<String, String>,
    /// accessor -> (key, uses left, revoked)
    tokens: BTreeMap<String, (String, u32, bool)>,
    files: BTreeMap<String, String>,
    revoked: Vec<String>,
    reads: u32,
    sealed_calls: u32,
}

#[derive(Clone, Default)]
struct Fake {
    s: Arc<Mutex<FakeState>>,
    state: Arc<AtomicU8>, // 0 ready, 1 sealed, 2 unreachable
    fail_mint: Arc<AtomicBool>,
    mismatch: Arc<AtomicBool>,
    fail_revoke: Arc<AtomicBool>,
    fail_write: Arc<AtomicBool>,
    next: Arc<AtomicU32>,
}

fn down(what: &str) -> VaultFailure {
    VaultFailure::new(FailureKind::Unreachable, what)
}

impl Fake {
    /// What the broker does with a grant: one read with the loan's token.
    fn broker_read(&self, token: &str, key: KeyId) -> String {
        let mut s = self.s.lock().unwrap();
        s.reads += 1;
        let accessor = token.strip_prefix("tok-").unwrap().to_owned();
        let entry = s.tokens.get_mut(&accessor).expect("known token");
        // Every request spends a use, whatever the answer.
        assert!(!entry.2, "read with a revoked token");
        assert!(entry.1 > 0, "read with a spent token");
        entry.1 -= 1;
        if entry.1 == 0 {
            entry.2 = true;
        }
        assert_eq!(entry.0, key.to_string());
        s.values.get(&key.to_string()).cloned().unwrap_or_default()
    }
}

impl Backend for Fake {
    type Wrapped = String;
    type Token = String;

    fn state(&self) -> VaultState {
        match self.state.load(Ordering::SeqCst) {
            0 => VaultState::Ready,
            1 => VaultState::Sealed,
            _ => VaultState::Unreachable,
        }
    }

    async fn write_value(&self, key: KeyId, value: &str) -> Result<(), VaultFailure> {
        if self.fail_write.load(Ordering::SeqCst) {
            return Err(down("write"));
        }
        self.s
            .lock()
            .unwrap()
            .values
            .insert(key.to_string(), value.to_owned());
        Ok(())
    }

    async fn mint(&self, t: MintTerms) -> Result<Minted<String>, VaultFailure> {
        if self.fail_mint.load(Ordering::SeqCst) {
            return Err(down("mint failed"));
        }
        assert!(t.ttl_secs >= 60 && t.ttl_secs <= 86_400);
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        let accessor = format!("acc{n}");
        self.s
            .lock()
            .unwrap()
            .tokens
            .insert(accessor.clone(), (t.key.to_string(), t.uses, false));
        Ok(Minted {
            accessor: accessor.clone(),
            wrapped: format!("wrap-{accessor}"),
        })
    }

    async fn unwrap_checked(
        &self,
        _t: MintTerms,
        accessor: &str,
        wrapped: String,
    ) -> Result<String, VaultFailure> {
        assert_eq!(wrapped, format!("wrap-{accessor}"));
        if self.mismatch.load(Ordering::SeqCst) {
            return Err(VaultFailure::new(
                FailureKind::Mismatch { revoked: false },
                "policies differ",
            ));
        }
        Ok(format!("tok-{accessor}"))
    }

    async fn revoke(&self, accessor: &str) -> Result<(), VaultFailure> {
        if self.fail_revoke.load(Ordering::SeqCst) || self.state() != VaultState::Ready {
            return Err(down("vault unreachable"));
        }
        let mut s = self.s.lock().unwrap();
        if let Some(t) = s.tokens.get_mut(accessor) {
            t.2 = true;
        }
        s.revoked.push(accessor.to_owned());
        Ok(())
    }

    async fn seal(&self) -> Result<(), VaultFailure> {
        self.s.lock().unwrap().sealed_calls += 1;
        self.state.store(1, Ordering::SeqCst);
        Ok(())
    }

    fn store_token(&self, loan: LoanId, _a: &str, token: &String) -> Result<(), VaultFailure> {
        self.s
            .lock()
            .unwrap()
            .files
            .insert(loan.to_string(), token.clone());
        Ok(())
    }

    fn load_token(&self, loan: LoanId, _a: &str) -> Result<String, VaultFailure> {
        self.s
            .lock()
            .unwrap()
            .files
            .get(&loan.to_string())
            .cloned()
            .ok_or_else(|| VaultFailure::new(FailureKind::TokenFile, "no file"))
    }

    fn delete_token(&self, loan: LoanId) -> Result<(), VaultFailure> {
        self.s.lock().unwrap().files.remove(&loan.to_string());
        Ok(())
    }
}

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

// ---- the world ----

struct World {
    lender: Lender<Fake>,
    fake: Fake,
    clock: Arc<AtomicI64>,
    store: Store,
    bot: IdentityId,
    other: IdentityId,
    key: KeyId,
    outside: KeyId,
    person: PersonId,
}

impl World {
    fn advance(&self, secs: i64) {
        self.clock.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

fn ceiling(folder: FolderId) -> Ceiling {
    Ceiling {
        max_terms: Terms {
            duration_secs: 7200,
            uses: 50,
        },
        max_open_loans: 3,
        scope: Scope {
            folders: [folder].into(),
            keys: BTreeSet::new(),
        },
        max_tier: ExposureTier::Exposed,
        new_key_kinds: [KeyKind::ApiKey].into(),
        allow_ssh: false,
        allow_admin: false,
        hours: None,
        max_requests_per_hour: None,
        max_refusals_per_hour: None,
    }
}

async fn world_with(config: Config) -> World {
    let store = Store::open_in_memory().await.unwrap();
    let clock = Arc::new(AtomicI64::new(T0));
    let fake = Fake::default();
    let folder = FolderId::from_parts(1, rnd()).unwrap();
    let elsewhere = FolderId::from_parts(1, rnd()).unwrap();
    let bot = IdentityId::from_parts(1, rnd()).unwrap();
    let other = IdentityId::from_parts(1, rnd()).unwrap();
    let key = KeyId::from_parts(1, rnd()).unwrap();
    let login = KeyId::from_parts(1, rnd()).unwrap();
    let outside = KeyId::from_parts(1, rnd()).unwrap();
    let canary = KeyId::from_parts(1, rnd()).unwrap();
    let person = PersonId::from_parts(1, rnd()).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_folder(tx.conn(), folder, "ci", T0)
        .await
        .unwrap();
    rows::insert_folder(tx.conn(), elsewhere, "prod", T0)
        .await
        .unwrap();
    rows::insert_identity(tx.conn(), bot, "CI bot", &ceiling(folder), T0)
        .await
        .unwrap();
    rows::insert_identity(tx.conn(), other, "Other bot", &ceiling(folder), T0)
        .await
        .unwrap();
    for (id, name, f, kind, canary_flag) in [
        (key, "forge-token", folder, KeyKind::ApiKey, false),
        (login, "db-login", folder, KeyKind::Login, false),
        (outside, "prod-token", elsewhere, KeyKind::ApiKey, false),
        (canary, "backup-root", folder, KeyKind::ApiKey, true),
    ] {
        rows::insert_key(
            tx.conn(),
            &NewKey {
                id,
                name,
                folder: Some(f),
                kind,
                tier: ExposureTier::Brokered,
                description: "",
                admin: false,
                canary: canary_flag,
            },
            T0,
        )
        .await
        .unwrap();
        let d = destination(kind);
        rows::insert_destination(tx.conn(), id, &d, person, T0)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    {
        let mut s = fake.s.lock().unwrap();
        s.values.insert(key.to_string(), SECRET.into());
        s.values.insert(
            login.to_string(),
            format!(r#"{{"username":"svc","password":"{SECRET}"}}"#),
        );
    }
    let lender = Lender::new(
        store.clone(),
        fake.clone(),
        TestClock(clock.clone()),
        config,
    );
    World {
        lender,
        fake,
        clock,
        store,
        bot,
        other,
        key,
        outside,
        person,
    }
}

async fn world() -> World {
    world_with(Config::default()).await
}

fn ask(key: &str, secs: u32, uses: u32) -> KeyRequest {
    KeyRequest {
        key: key.into(),
        duration_secs: secs,
        uses,
        reason: "push the release tag to the forge".into(),
        retry_of: None,
    }
}

async fn begin(w: &World, who: IdentityId, loan: &str, path: &str) -> Result<Grant, LendError> {
    let ask = BrokerAsk {
        loan,
        host: "forge.example",
        method: "GET",
        path,
        query: Some("q=in-the-query"),
    };
    w.lender.broker_begin(who, ask).await
}

fn answered(use_id: UseId) -> Finish {
    Finish {
        use_id,
        outcome: Outcome::Answered,
        status: Some(200),
        sent: 0,
        received: 12,
    }
}

/// One whole request, as the broker carries it.
async fn use_loan(w: &World, loan: LoanId) -> Result<Grant, LendError> {
    let g = begin(w, w.bot, &loan.to_string(), "/user").await?;
    w.fake.broker_read(g.loan_token.expose(), g.key);
    w.lender.broker_finish(answered(g.use_id)).await.unwrap();
    Ok(g)
}

async fn approve(w: &World, req: kh_core::id::RequestId, terms: Terms) -> LoanId {
    let input = ApprovalInput {
        terms,
        new_key: None,
    };
    let p = common::proof(&w.lender, req, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, req, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let l = w.lender.issue(a.loan, None).await.unwrap();
    assert_eq!(l.state, LoanState::Active);
    a.loan
}

async fn lend(w: &World, key: &str, uses: u32) -> LoanId {
    let r = w
        .lender
        .request_key(w.bot, ask(key, 3600, uses))
        .await
        .unwrap();
    approve(w, r.id, Terms::new(3600, uses).unwrap()).await
}

async fn events(store: &Store, kind: &str) -> Vec<serde_json::Value> {
    let rows = sqlx::query("SELECT data FROM events WHERE kind = ? ORDER BY seq")
        .bind(kind)
        .fetch_all(store.pool())
        .await
        .unwrap();
    rows.iter()
        .map(|r| serde_json::from_str(&r.get::<String, _>("data")).unwrap())
        .collect()
}

async fn all_text(store: &Store) -> String {
    let mut out = String::new();
    for sql in [
        "SELECT kind || actor || coalesce(subject, '') || data FROM events",
        "SELECT command_line FROM use_commands",
        "SELECT reason || coalesce(command_line, '') FROM uses",
    ] {
        let rows: Vec<String> = sqlx::query_scalar(sql)
            .fetch_all(store.pool())
            .await
            .unwrap();
        for r in rows {
            out.push_str(&r);
            out.push('\n');
        }
    }
    out
}

// ---- asking ----

#[tokio::test]
async fn missing_out_of_scope_and_canary_look_the_same() {
    let w = world().await;
    let mut answers = Vec::new();
    for key in [
        "no-such-key".to_owned(),
        w.outside.to_string(),
        "backup-root".to_owned(),
    ] {
        match w.lender.request_key(w.bot, ask(&key, 600, 1)).await {
            Err(LendError::Refused { refusal, request }) => {
                let e = LendError::Refused { refusal, request };
                answers.push((refusal, e.status(), e.code(), e.to_string()));
                // A refused request is stored for all three, with no key.
                let r = w.lender.get_request(w.bot, request).await.unwrap();
                assert_eq!(r.state, RequestState::Refused);
                assert_eq!(r.refusal_rule.as_deref(), Some("key_not_allowed"));
                assert!(r.key.is_none());
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[1], answers[2]);
    assert_eq!(answers[0].0, Refusal::KeyNotAllowed);
    assert_eq!(answers[0].1, 403);
    // Only the canary paused the identity.
    let who = w.lender.whoami(w.bot).await.unwrap();
    assert_eq!(who.paused.unwrap().reason, kh_lend::CANARY_PAUSE);
    assert_eq!(events(&w.store, "canary.tripped").await.len(), 1);
    // A canary is never shown as in scope.
    assert!(who.ceiling.keys.iter().all(|k| k.name != "backup-root"));
}

#[tokio::test]
async fn an_agent_is_told_the_names_in_its_folders_without_the_canary() {
    let w = world().await;
    let who = w.lender.whoami(w.bot).await.unwrap();
    assert_eq!(who.ceiling.folders.len(), 1);
    let ci = &who.ceiling.folders[0];
    assert_eq!(ci.keys, ["db-login", "forge-token"]);
    assert!(!ci.more_keys);
    sqlx::query("UPDATE keys SET deleted_at = ? WHERE name = 'db-login'")
        .bind(T0)
        .execute(w.store.pool())
        .await
        .unwrap();
    let who = w.lender.whoami(w.bot).await.unwrap();
    assert_eq!(who.ceiling.folders[0].keys, ["forge-token"]);
}

/// What the agent hears when it asks for this key in a new world, after `before` other requests and as a retry or not.
async fn heard(key: &str, before: u32, as_retry: bool) -> (String, Duration, usize) {
    let w = world().await;
    for _ in 0..before {
        let _ = w.lender.request_key(w.bot, ask("nothing", 600, 1)).await;
    }
    let mut req = ask(key, 600, 1);
    if as_retry {
        req.retry_of = Some(failed_and_invited(&w).await.1);
    }
    let began = std::time::Instant::now();
    let e = w.lender.request_key(w.bot, req).await.unwrap_err();
    let took = began.elapsed();
    let said = match &e {
        LendError::Refused { refusal, .. } => format!("{refusal:?} {} {e}", e.code()),
        _ => format!("{e:?} {} {e}", e.code()),
    };
    (said, took, events(&w.store, "canary.tripped").await.len())
}

#[tokio::test]
async fn a_canary_answers_like_a_missing_key_also_when_something_else_is_wrong() {
    let limit = Config::default().flood_requests;
    for (before, as_retry) in [(0, false), (limit, false), (0, true)] {
        let missing = heard("no-such-key", before, as_retry).await;
        let canary = heard("backup-root", before, as_retry).await;
        assert_eq!(missing.0, canary.0);
        assert_eq!((missing.2, canary.2), (0, 1), "only the canary trips");
        for took in [missing.1, canary.1] {
            assert!(took >= Duration::from_millis(50), "{took:?}");
        }
    }
}

#[tokio::test]
async fn canary_takes_everything_back() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    let pending = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let r = w
        .lender
        .request_key(w.bot, ask("backup-root", 600, 1))
        .await;
    assert!(matches!(r, Err(LendError::Refused { .. })));
    // The take-backs run after the answer; running them again is safe.
    w.lender
        .take_everything(w.bot, Actor::System)
        .await
        .unwrap();
    let l = w.lender.status(w.bot).await.unwrap();
    let ended = l.loans.iter().find(|x| x.id == loan).unwrap();
    assert_eq!(ended.end_reason, Some(LoanEnd::Shutdown));
    assert_eq!(
        w.lender.get_request(w.bot, pending.id).await.unwrap().state,
        RequestState::Expired
    );
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(w.fake.s.lock().unwrap().files.is_empty());
    // Every later call is refused as paused.
    assert!(matches!(
        begin(&w, w.bot, &loan.to_string(), "/user").await,
        Err(LendError::IdentityPaused { .. })
    ));
    // The other identity is untouched.
    assert!(w.lender.whoami(w.other).await.unwrap().paused.is_none());
}

#[tokio::test]
async fn an_incomplete_canary_take_back_is_recorded() {
    let w = world().await;
    lend(&w, "forge-token", 5).await;
    w.fake.fail_revoke.store(true, Ordering::SeqCst);
    let r = w
        .lender
        .request_key(w.bot, ask("backup-root", 600, 1))
        .await;
    assert!(matches!(r, Err(LendError::Refused { .. })));
    for _ in 0..100 {
        if !events(&w.store, "canary.take_back_incomplete")
            .await
            .is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let e = events(&w.store, "canary.take_back_incomplete").await;
    assert_eq!(e.len(), 1);
    assert_eq!(
        w.lender.halted().await.unwrap(),
        Some(Halt::RevocationsPending)
    );
}

#[tokio::test]
async fn ceiling_rules_are_named() {
    let w = world().await;
    match w
        .lender
        .request_key(w.bot, ask("forge-token", 7201, 1))
        .await
    {
        Err(LendError::Refused { refusal, .. }) => {
            assert_eq!(refusal, Refusal::TooLong { max_secs: 7200 });
        }
        other => panic!("{other:?}"),
    }
    match w
        .lender
        .request_new_key(
            w.bot,
            NewKeyRequest {
                service: "Grafana".into(),
                kind: KeyKind::Password,
                access: None,
                duration_secs: 600,
                uses: 1,
                reason: "export the dashboards for the backup".into(),
            },
        )
        .await
    {
        Err(LendError::Refused { refusal, .. }) => {
            assert_eq!(refusal.rule(), "new_kind_not_allowed")
        }
        other => panic!("{other:?}"),
    }
    // Text and bounds are checked before anything is stored.
    let mut bad = ask("forge-token", 600, 1);
    bad.reason = "too short".into();
    assert!(matches!(
        w.lender.request_key(w.bot, bad).await,
        Err(LendError::InvalidText { .. })
    ));
    let mut spaced = ask("forge-token", 600, 1);
    spaced.reason = "deploy the site    then wipe the database".into();
    assert!(matches!(
        w.lender.request_key(w.bot, spaced).await,
        Err(LendError::InvalidText { .. })
    ));
    assert!(matches!(
        w.lender.request_key(w.bot, ask("forge-token", 30, 1)).await,
        Err(LendError::BadInput(_))
    ));
}

#[tokio::test]
async fn flood_brake_pauses_and_resume_restarts_it() {
    let w = world().await;
    for _ in 0..10 {
        w.lender
            .request_key(w.bot, ask("forge-token", 600, 1))
            .await
            .unwrap();
    }
    match w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
    {
        Err(LendError::IdentityPaused { reason, .. }) => assert_eq!(reason, kh_lend::FLOOD_PAUSE),
        other => panic!("{other:?}"),
    }
    assert!(w.lender.resume_identity(w.bot, w.person).await.unwrap());
    // Counting starts again from the resume.
    w.lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
}

#[tokio::test]
async fn three_declines_in_a_row_pause() {
    let w = world().await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(
            w.lender
                .request_key(w.bot, ask("forge-token", 600, 1))
                .await
                .unwrap()
                .id,
        );
    }
    w.lender.decline(ids[0], w.person, None).await.unwrap();
    w.lender
        .decline(ids[1], w.person, Some("not now"))
        .await
        .unwrap();
    assert!(w.lender.whoami(w.bot).await.unwrap().paused.is_none());
    w.lender.decline(ids[2], w.person, None).await.unwrap();
    assert_eq!(
        w.lender.whoami(w.bot).await.unwrap().paused.unwrap().reason,
        kh_lend::DECLINE_PAUSE
    );
    assert!(matches!(
        w.lender.decline(ids[2], w.person, None).await,
        Err(LendError::RequestDecided)
    ));
}

#[tokio::test]
async fn cancel_and_wait() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    // Another identity sees nothing.
    assert!(matches!(
        w.lender.cancel_request(w.other, r.id).await,
        Err(LendError::NotFound)
    ));
    let waiter = {
        let l = w.lender.clone();
        let (bot, id) = (w.bot, r.id);
        tokio::spawn(async move { l.wait_request(bot, id, Duration::from_secs(10)).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let c = w.lender.cancel_request(w.bot, r.id).await.unwrap();
    assert_eq!(c.state, RequestState::Cancelled);
    let waited = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(waited.state, RequestState::Cancelled);
    assert!(matches!(
        w.lender.cancel_request(w.bot, r.id).await,
        Err(LendError::RequestDecided)
    ));
}

// ---- approving ----

#[tokio::test]
async fn approval_lowers_but_never_raises() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 3600, 5))
        .await
        .unwrap();
    let high = ApprovalInput {
        terms: Terms::new(3600, 6).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, r.id, w.person, &high).await;
    let mut tx = w.store.begin_write().await.unwrap();
    assert!(matches!(
        w.lender
            .approve_in(&mut tx, r.id, w.person, &high, &p)
            .await,
        Err(LendError::Approval(_))
    ));
    drop(tx);
    let loan = approve(&w, r.id, Terms::new(600, 2).unwrap()).await;
    let r = w.lender.get_request(w.bot, r.id).await.unwrap();
    assert_eq!(r.state, RequestState::Approved);
    assert_eq!(r.approved, Terms::new(600, 2));
    let l = r.loan.unwrap();
    assert_eq!(l.id, loan);
    assert_eq!(l.terms, Terms::new(600, 2).unwrap());
    assert_eq!(l.uses_left(), 2);
    assert_eq!(l.expires_ms, T0 + 600_000);
}

#[tokio::test]
async fn approval_fields_come_from_the_records() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 3600, 5))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(1800, 2).unwrap(),
        new_key: None,
    };
    let mut conn = w.store.pool().acquire().await.unwrap();
    let a = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap();
    let b = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap();
    assert_eq!(a, b);
    let names: Vec<&str> = a.iter().map(|(k, _)| *k).collect();
    assert_eq!(
        names,
        [
            "request",
            "identity",
            "identity_name",
            "key",
            "key_name",
            "kind",
            "tier",
            "reason",
            "requested_at",
            "duration_secs",
            "uses",
            "max_duration_secs",
            "max_uses",
            "max_open_loans",
            "open_loans",
            "sent_to",
            "sent_as",
            "may",
            "may_not",
            "certificates",
            "one_use",
            "destination_sha256",
        ]
    );
    let get = |k: &str| a.iter().find(|(n, _)| *n == k).unwrap().1.clone();
    assert_eq!(get("key"), w.key.to_string());
    assert_eq!(get("duration_secs"), "1800");
    assert_eq!(get("open_loans"), "0");
    // A change in the records changes the fields.
    drop(conn);
    lend(&w, "db-login", 1).await;
    let mut conn = w.store.pool().acquire().await.unwrap();
    let c = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap();
    assert_ne!(a, c);
}

#[tokio::test]
async fn new_key_is_saved_and_lent_in_one_step() {
    let w = world().await;
    let r = w
        .lender
        .request_new_key(
            w.bot,
            NewKeyRequest {
                service: "Grafana on the lab network".into(),
                kind: KeyKind::ApiKey,
                access: Some("read-only".into()),
                duration_secs: 600,
                uses: 1,
                reason: "export the dashboards for the backup".into(),
            },
        )
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: Some(NewKeyInput {
            name: "grafana-reader".into(),
            folder: None,
            tier: ExposureTier::Brokered,
            admin: false,
            value_source: ValueSource::Entered,
            destination: Some(destination(KeyKind::ApiKey)),
        }),
    };
    let mut conn = w.store.pool().acquire().await.unwrap();
    let f = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap();
    drop(conn);
    assert!(f.contains(&("key", "new".to_owned())));
    assert!(f.contains(&("value_source", "entered".to_owned())));
    assert!(f.iter().any(|(k, _)| *k == "new_key_folder"));
    assert!(f.contains(&("new_key_admin", "false".to_owned())));
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.lender
        .issue(a.loan, Some(Zeroizing::new("new-value-123456".into())))
        .await
        .unwrap();
    assert!(f.contains(&("sent_to", "forge.example".to_owned())));
    assert!(f.contains(&("may", "GET HEAD /** ?*; git-push /me/app ?*".to_owned())));
    assert!(f.contains(&("may_not", "GET /admin/**".to_owned())));
    let g = begin(&w, w.bot, &a.loan.to_string(), "/user")
        .await
        .unwrap();
    assert_eq!(g.destination, destination(KeyKind::ApiKey));
    assert_eq!(
        w.fake.broker_read(g.loan_token.expose(), g.key),
        "new-value-123456"
    );
    assert!(!all_text(&w.store).await.contains("new-value-123456"));
}

#[tokio::test]
async fn a_mismatched_token_is_lost_and_revoked() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.fake.mismatch.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.lender.issue(a.loan, None).await,
        Err(LendError::Vault(_))
    ));
    let l = w.lender.status(w.bot).await.unwrap();
    assert_eq!(l.loans[0].end_reason, Some(LoanEnd::Lost));
    assert_eq!(w.fake.s.lock().unwrap().revoked, vec!["acc0".to_owned()]);
    // The accessor was stored before the unwrap.
    let acc: Option<String> = sqlx::query_scalar("SELECT token_accessor FROM loans")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(acc.as_deref(), Some("acc0"));
}

#[tokio::test]
async fn a_failed_mint_loses_the_loan() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    w.fake.fail_mint.store(true, Ordering::SeqCst);
    assert!(w.lender.issue(a.loan, None).await.is_err());
    assert_eq!(
        w.lender.status(w.bot).await.unwrap().loans[0].end_reason,
        Some(LoanEnd::Lost)
    );
    // Nothing was queued: there was no accessor. The event says a token may exist anyway.
    assert!(w.lender.halted().await.unwrap().is_none());
    let lost = events(&w.store, "loan.lost").await;
    assert_eq!(lost[0]["token_may_exist_unrevocable"], true);
}

#[tokio::test]
async fn loans_left_issuing_are_lost_at_start() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // As if Keyholder stopped after storing the accessor, before the unwrap.
    sqlx::query("UPDATE loans SET token_accessor = 'acc-left' WHERE id = ?")
        .bind(a.loan.to_string())
        .execute(w.store.pool())
        .await
        .unwrap();
    assert_eq!(w.lender.recover_issuing().await.unwrap(), 1);
    assert_eq!(
        w.lender.status(w.bot).await.unwrap().loans[0].end_reason,
        Some(LoanEnd::Lost)
    );
    assert_eq!(
        w.fake.s.lock().unwrap().revoked,
        vec!["acc-left".to_owned()]
    );
    assert!(matches!(
        w.lender.issue(a.loan, None).await,
        Err(LendError::LoanNotUsable)
    ));
}

// ---- using ----

#[tokio::test]
async fn a_request_is_recorded_before_the_token_is_handed_over() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 2).await;
    let g = begin(&w, w.bot, &loan.to_string(), "/me/app")
        .await
        .unwrap();
    assert_eq!((g.key, g.kind), (w.key, KeyKind::ApiKey));
    assert_eq!(g.destination, destination(KeyKind::ApiKey));
    let row: (String, String, String, String, bool, i64) = sqlx::query_as(
        "SELECT b.action, b.method, b.host, b.path, b.has_query, u.n
         FROM broker_requests b JOIN uses u ON u.id = b.use_id WHERE b.use_id = ?",
    )
    .bind(g.use_id.to_string())
    .fetch_one(w.store.pool())
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "GET".into(),
            "GET".into(),
            "forge.example".into(),
            "/me/app".into(),
            true,
            1
        )
    );
    let ev = &events(&w.store, "broker.request").await[0];
    assert_eq!(ev["path"], "/me/app");
    assert_eq!(ev["loan"], loan.to_string());
    assert!(w.lender.broker_alive(g.use_id).await.unwrap());

    // The token works for one read of this key.
    assert_eq!(w.fake.broker_read(g.loan_token.expose(), g.key), SECRET);
    w.lender.broker_finish(answered(g.use_id)).await.unwrap();
    // A second report, as after a lost answer, changes nothing.
    let mut again = answered(g.use_id);
    again.status = Some(500);
    w.lender.broker_finish(again).await.unwrap();
    let results = events(&w.store, "broker.result").await;
    assert_eq!(results.len(), 1);
    assert_eq!(
        (&results[0]["status"], &results[0]["received"]),
        (&200.into(), &12.into())
    );
    assert!(!w.lender.broker_alive(g.use_id).await.unwrap());

    // Nothing Keyholder writes holds the value, a token or a query.
    let text = all_text(&w.store).await;
    for secret in [SECRET, g.loan_token.expose(), "in-the-query"] {
        assert!(!text.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn the_last_use_ends_the_loan_only_once_its_read_is_over() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 1).await;
    let g = begin(&w, w.bot, &loan.to_string(), "/user").await.unwrap();
    let state = async || {
        let r: (String, Option<String>) =
            sqlx::query_as("SELECT state, end_reason FROM loans WHERE id = ?")
                .bind(loan.to_string())
                .fetch_one(w.store.pool())
                .await
                .unwrap();
        r
    };
    // Ending it now would revoke the token the broker is about to use.
    w.lender.sweep().await.unwrap();
    assert_eq!(state().await, ("active".into(), None));
    assert!(matches!(
        begin(&w, w.bot, &loan.to_string(), "/user").await,
        Err(LendError::LoanNotUsable)
    ));
    // The read is over but the answer is still running: the loan ends, the request goes on.
    w.advance(61);
    w.lender.sweep().await.unwrap();
    assert_eq!(state().await, ("ended".into(), Some("spent".into())));
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(w.lender.broker_alive(g.use_id).await.unwrap());
    w.lender.broker_finish(answered(g.use_id)).await.unwrap();

    // With the result in, it ends at the next sweep.
    let loan = lend(&w, "forge-token", 1).await;
    use_loan(&w, loan).await.unwrap();
    w.lender.sweep().await.unwrap();
    let l = w.lender.status(w.bot).await.unwrap().loans;
    let l = l.iter().find(|x| x.id == loan).unwrap();
    assert_eq!(l.end_reason, Some(LoanEnd::Spent));
}

#[tokio::test]
async fn a_request_nobody_reports_on_is_marked_unknown() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    begin(&w, w.bot, &loan.to_string(), "/user").await.unwrap();
    w.advance(3000);
    w.lender.sweep().await.unwrap();
    assert!(events(&w.store, "broker.result").await.is_empty());
    w.advance(1000);
    w.lender.sweep().await.unwrap();
    w.lender.sweep().await.unwrap();
    let r = events(&w.store, "broker.result").await;
    assert_eq!((r.len(), &r[0]["outcome"]), (1, &"unknown".into()));
}

#[tokio::test]
async fn only_your_own_loan() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await.to_string();
    let missing = LoanId::from_parts(1, rnd()).unwrap().to_string();
    for (who, l) in [
        (w.other, &loan),
        (w.bot, &missing),
        (w.bot, &"l_".to_owned()),
    ] {
        assert!(matches!(
            begin(&w, who, l, "/user").await,
            Err(LendError::NoUsableLoan)
        ));
    }
    assert!(events(&w.store, "broker.request").await.is_empty());
    let unknown = answered(UseId::from_parts(1, rnd()).unwrap());
    assert!(matches!(
        w.lender.broker_finish(unknown).await,
        Err(LendError::NotFound)
    ));
    assert!(!w.lender.broker_alive(unknown.use_id).await.unwrap());
}

#[tokio::test]
async fn a_loan_without_a_destination_is_never_carried() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    // As lent before destinations existed. Nothing in the code can make such a loan now.
    for sql in [
        "DROP TRIGGER loans_destination_fixed",
        "UPDATE loans SET destination_id = NULL",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    }
    assert!(matches!(
        begin(&w, w.bot, &loan.to_string(), "/user").await,
        Err(LendError::NoDestination)
    ));
}

#[tokio::test]
async fn refused_requests_are_recorded_spend_nothing_and_pause_the_loan() {
    let w = world_with(Config {
        broker_refusals_per_hour: 4,
        ..Config::default()
    })
    .await;
    let loan = lend(&w, "forge-token", 10).await;
    let id = loan.to_string();
    let go = |host: &'static str, method: &'static str, path: &'static str| {
        let ask = BrokerAsk {
            loan: &id,
            host,
            method,
            path,
            query: None,
        };
        w.lender.broker_begin(w.bot, ask)
    };
    for (host, method, path, rule) in [
        ("evil.example", "GET", "/user", "host_not_allowed"),
        ("forge.example", "GET", "/admin/users", "denied_by_rule"),
        ("forge.example", "POST", "/user/repos", "not_allowed"),
        (
            "forge.example",
            "GET",
            "/a/../admin/users",
            "ambiguous_path",
        ),
    ] {
        let e = go(host, method, path).await.unwrap_err();
        assert_eq!((e.code(), e.status()), (rule, 403));
    }
    let seen = events(&w.store, "broker.refused").await;
    assert_eq!(seen.len(), 4);
    assert_eq!(seen[0]["host"], "evil.example");
    // A path that cannot be read one way is not repeated in the record.
    assert!(seen[3].get("path").is_none());
    let made: i64 = sqlx::query_scalar("SELECT uses_made FROM loans")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(made, 0);
    // The fourth paused it; even an allowed request waits for a person now.
    assert!(matches!(
        go("forge.example", "GET", "/user").await,
        Err(LendError::LoanPaused { .. })
    ));
    w.lender.resume_loan(loan, w.person).await.unwrap();
    go("evil.example", "GET", "/user").await.unwrap_err();
    go("forge.example", "GET", "/user").await.unwrap();
}

#[tokio::test]
async fn the_request_limit_pauses_until_a_person_lets_it_go_on() {
    let w = world_with(Config {
        broker_requests_per_hour: 3,
        ..Config::default()
    })
    .await;
    let loan = lend(&w, "forge-token", 10).await;
    for _ in 0..3 {
        use_loan(&w, loan).await.unwrap();
    }
    for _ in 0..2 {
        assert!(matches!(
            use_loan(&w, loan).await,
            Err(LendError::LoanPaused { .. })
        ));
    }
    assert_eq!(w.fake.s.lock().unwrap().reads, 3);
    let l = w.lender.resume_loan(loan, w.person).await.unwrap();
    assert_eq!(l.state, LoanState::Active);
    use_loan(&w, loan).await.unwrap();
}

#[tokio::test]
async fn a_ceiling_lowers_the_limits_and_never_raises_them() {
    let w = world_with(Config {
        broker_requests_per_hour: 3,
        ..Config::default()
    })
    .await;
    for (own, allowed) in [(1, 1), (9, 3)] {
        sqlx::query("UPDATE identities SET ceiling = json_set(ceiling, '$.max_requests_per_hour', ?) WHERE id = ?")
            .bind(own)
            .bind(w.bot.to_string())
            .execute(w.store.pool())
            .await
            .unwrap();
        assert_eq!(
            w.lender.whoami(w.bot).await.unwrap().requests_per_hour,
            allowed
        );
        let loan = lend(&w, "forge-token", 10).await;
        for _ in 0..allowed {
            use_loan(&w, loan).await.unwrap();
        }
        assert!(use_loan(&w, loan).await.is_err());
    }
}

#[tokio::test]
async fn a_take_back_or_a_pause_stops_a_running_request() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    let id = loan.to_string();
    let g = begin(&w, w.bot, &id, "/user").await.unwrap();
    w.lender.take_back(loan, w.person).await.unwrap();
    assert!(!w.lender.broker_alive(g.use_id).await.unwrap());

    let loan = lend(&w, "forge-token", 5).await;
    let g = begin(&w, w.bot, &loan.to_string(), "/user").await.unwrap();
    w.advance(3600);
    assert!(!w.lender.broker_alive(g.use_id).await.unwrap());

    let loan = lend(&w, "forge-token", 5).await;
    let g = begin(&w, w.bot, &loan.to_string(), "/user").await.unwrap();
    sqlx::query("UPDATE identities SET paused_at = 1, paused_reason = 'x' WHERE id = ?")
        .bind(w.bot.to_string())
        .execute(w.store.pool())
        .await
        .unwrap();
    assert!(!w.lender.broker_alive(g.use_id).await.unwrap());
}

#[tokio::test]
async fn a_missing_token_file_is_a_recorded_failure() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    w.fake.s.lock().unwrap().files.clear();
    let e = use_loan(&w, loan).await.unwrap_err();
    assert_eq!(e.code(), "vault_failed");
    let r = events(&w.store, "broker.result").await;
    assert_eq!(r[0]["outcome"], "vault_failed");
}

#[tokio::test]
async fn expiry_ends_loans_and_requests() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    let pending = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    w.advance(3600);
    assert!(matches!(
        begin(&w, w.bot, &loan.to_string(), "/user").await,
        Err(LendError::LoanNotUsable)
    ));
    w.advance(86_400);
    w.lender.sweep().await.unwrap();
    let s = w.lender.status(w.bot).await.unwrap();
    assert!(s.loans.is_empty() || s.loans.iter().all(|l| l.state == LoanState::Ended));
    let ended: String = sqlx::query_scalar("SELECT end_reason FROM loans WHERE id = ?")
        .bind(loan.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(ended, "expired");
    assert_eq!(
        w.lender.get_request(w.bot, pending.id).await.unwrap().state,
        RequestState::Expired
    );
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
}

// ---- taking back ----

#[tokio::test]
async fn take_back_queues_when_the_vault_is_away_and_halts_lending() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    let other = lend(&w, "db-login", 3).await;
    w.fake.fail_revoke.store(true, Ordering::SeqCst);
    let (l, rev) = w.lender.take_back(loan, w.person).await.unwrap();
    assert_eq!(l.end_reason, Some(LoanEnd::TakenBack));
    assert_eq!(rev, Revocation::Queued);
    // The token file is gone even though the vault did not answer.
    assert!(
        !w.fake
            .s
            .lock()
            .unwrap()
            .files
            .contains_key(&loan.to_string())
    );
    assert_eq!(
        w.lender.halted().await.unwrap(),
        Some(Halt::RevocationsPending)
    );
    // Nothing is lent or read while anything is queued.
    assert!(matches!(
        begin(&w, w.bot, &other.to_string(), "/user").await,
        Err(LendError::Halted(Halt::RevocationsPending))
    ));
    assert!(matches!(
        w.lender
            .request_key(w.bot, ask("forge-token", 600, 1))
            .await,
        Err(LendError::Halted(_))
    ));
    // Giving things up still works.
    let (_, r2) = w.lender.return_loan(w.bot, other).await.unwrap();
    assert_eq!(r2, Revocation::Queued);
    w.fake.fail_revoke.store(false, Ordering::SeqCst);
    let d = w.lender.drain_revocations().await.unwrap();
    assert_eq!(d.done, 2);
    assert_eq!(d.left, 0);
    assert!(w.lender.halted().await.unwrap().is_none());
    assert!(matches!(
        w.lender.take_back(loan, w.person).await,
        Err(LendError::LoanEnded)
    ));
}

#[tokio::test]
async fn return_is_only_for_your_own_loan() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    assert!(matches!(
        w.lender.return_loan(w.other, loan).await,
        Err(LendError::NotFound)
    ));
    let (l, rev) = w.lender.return_loan(w.bot, loan).await.unwrap();
    assert_eq!(l.end_reason, Some(LoanEnd::Returned));
    assert_eq!(rev, Revocation::Revoked);
}

#[tokio::test]
async fn sealed_vault_halts_lending() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    w.fake.state.store(1, Ordering::SeqCst);
    assert!(matches!(
        use_loan(&w, loan).await,
        Err(LendError::Halted(Halt::Sealed))
    ));
    assert_eq!(
        w.lender.whoami(w.bot).await.unwrap().halted,
        Some(Halt::Sealed)
    );
    w.fake.state.store(0, Ordering::SeqCst);
    use_loan(&w, loan).await.unwrap();
}

#[tokio::test]
async fn shut_it_all_down() {
    let w = world().await;
    let a = lend(&w, "forge-token", 3).await;
    let r = w
        .lender
        .request_key(w.other, ask("db-login", 600, 1))
        .await
        .unwrap();
    let report = w.lender.shut_down(Actor::Person(w.person)).await.unwrap();
    assert_eq!(report.loans, 1);
    assert_eq!(report.requests, 1);
    assert_eq!(report.identities, 2);
    // Revoked at the vault before it was sealed, so nothing is left to drain.
    assert_eq!(report.revoked, 1);
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(report.sealed);
    assert_eq!(w.fake.s.lock().unwrap().sealed_calls, 1);
    assert!(w.fake.s.lock().unwrap().files.is_empty());
    let end: String = sqlx::query_scalar("SELECT end_reason FROM loans WHERE id = ?")
        .bind(a.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(end, "shutdown");
    assert_eq!(
        w.lender.get_request(w.other, r.id).await.unwrap().state,
        RequestState::Expired
    );
    assert_eq!(w.lender.halted().await.unwrap(), Some(Halt::ShutDown));

    // Unsealing gives nothing back.
    w.fake.state.store(0, Ordering::SeqCst);
    w.lender.drain_revocations().await.unwrap();
    assert_eq!(w.lender.halted().await.unwrap(), Some(Halt::ShutDown));
    assert!(w.lender.reopen(w.person).await.unwrap());
    assert!(w.lender.halted().await.unwrap().is_none());
    assert_eq!(
        w.lender.whoami(w.bot).await.unwrap().paused.unwrap().reason,
        kh_lend::SHUTDOWN_PAUSE
    );
    w.store.verify(&[]).await.unwrap();
}

fn new_key_ask() -> NewKeyRequest {
    NewKeyRequest {
        service: "Grafana on the lab network".into(),
        kind: KeyKind::ApiKey,
        access: Some("read-only".into()),
        duration_secs: 600,
        uses: 1,
        reason: "export the dashboards for the backup".into(),
    }
}

#[tokio::test]
async fn approval_needs_a_proof_of_these_terms() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 3600, 5))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 2).unwrap(),
        new_key: None,
    };
    let mut conn = w.store.pool().acquire().await.unwrap();
    let fields = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap();
    drop(conn);
    // Signed for other terms than the ones approved.
    let mut changed = fields.clone();
    for (k, v) in &mut changed {
        if *k == "uses" {
            *v = "5".into();
        }
    }
    let other_terms = common::store_proof(&w.store, r.id, w.person, &changed).await;
    // Signed for another request, and by another person.
    let r2 = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let other_request = common::store_proof(&w.store, r2.id, w.person, &fields).await;
    let someone = PersonId::from_parts(1, [9; 10]).unwrap();
    let other_person = common::store_proof(&w.store, r.id, someone, &fields).await;
    let missing = kh_lend::ProofId::new("proof-none").unwrap();
    for p in [&other_terms, &other_request, &other_person, &missing] {
        let mut tx = w.store.begin_write().await.unwrap();
        assert!(matches!(
            w.lender
                .approve_in(&mut tx, r.id, w.person, &input, p)
                .await,
            Err(LendError::TermsChanged)
        ));
        drop(tx);
    }
    // A stored row whose hash does not match its text.
    let bad_hash =
        common::store_proof_with_hash(&w.store, r.id, w.person, &fields, Some([0; 32])).await;
    let mut tx = w.store.begin_write().await.unwrap();
    assert!(matches!(
        w.lender
            .approve_in(&mut tx, r.id, w.person, &input, &bad_hash)
            .await,
        Err(LendError::TermsChanged)
    ));
    drop(tx);
    assert_eq!(
        w.lender.get_request(w.bot, r.id).await.unwrap().state,
        RequestState::Pending
    );
    approve(&w, r.id, Terms::new(600, 2).unwrap()).await;
}

#[tokio::test]
async fn a_value_for_an_existing_key_is_refused() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let before = w.fake.s.lock().unwrap().values.clone();
    assert!(matches!(
        w.lender
            .issue(a.loan, Some(Zeroizing::new("overwrite-attempt".into())))
            .await,
        Err(LendError::BadInput(_))
    ));
    assert_eq!(w.fake.s.lock().unwrap().values, before);
    assert_eq!(
        w.lender.status(w.bot).await.unwrap().loans[0].end_reason,
        Some(LoanEnd::Lost)
    );
}

#[tokio::test]
async fn a_new_key_whose_value_is_not_written_is_removed() {
    let w = world().await;
    let r = w
        .lender
        .request_new_key(w.bot, new_key_ask())
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: Some(NewKeyInput {
            name: "grafana-reader".into(),
            folder: None,
            tier: ExposureTier::Brokered,
            admin: false,
            value_source: ValueSource::Entered,
            destination: Some(destination(KeyKind::ApiKey)),
        }),
    };
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(matches!(
        w.lender
            .issue(a.loan, Some(Zeroizing::new(String::new())))
            .await,
        Err(LendError::BadInput(_))
    ));
    assert_eq!(events(&w.store, "key.valueless").await.len(), 1);
    let deleted: Option<i64> =
        sqlx::query_scalar("SELECT deleted_at FROM keys WHERE name = 'grafana-reader'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    assert!(deleted.is_some());
    assert!(matches!(
        begin(&w, w.bot, &a.loan.to_string(), "/user").await,
        Err(LendError::LoanNotUsable)
    ));
}

/// Ends a loan straight in the records and queues its revocation, as a crash between the two
/// steps of a take-back would leave it.
async fn queue_only(w: &World, loan: LoanId) {
    let acc: String = sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
        .bind(loan.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let now = w.clock.load(Ordering::SeqCst);
    let mut tx = w.store.begin_write().await.unwrap();
    rows::end_loan(
        tx.conn(),
        loan,
        LoanEnd::TakenBack,
        Actor::Person(w.person),
        now,
    )
    .await
    .unwrap();
    kh_lend::queue_revocation(&mut tx, loan, &acc, now)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn a_fresh_revocation_halts_only_after_the_grace() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    queue_only(&w, loan).await;
    assert!(w.lender.halted().await.unwrap().is_none());
    w.advance(6);
    assert_eq!(
        w.lender.halted().await.unwrap(),
        Some(Halt::RevocationsPending)
    );
    let d = w.lender.drain_revocations().await.unwrap();
    assert_eq!((d.done, d.left), (1, 0));
    assert!(w.lender.halted().await.unwrap().is_none());
}

#[tokio::test]
async fn a_revocation_past_any_ttl_is_marked_done() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    w.fake.fail_revoke.store(true, Ordering::SeqCst);
    queue_only(&w, loan).await;
    let d = w.lender.drain_revocations().await.unwrap();
    assert_eq!((d.done, d.left), (0, 1));
    assert_eq!(
        w.lender.halted().await.unwrap(),
        Some(Halt::RevocationsPending)
    );
    // The loan runs an hour from T0; its token is dead by then plus a minute of skew.
    w.advance(3600 + 61);
    let d = w.lender.drain_revocations().await.unwrap();
    assert_eq!((d.done, d.left), (1, 0));
    assert_eq!(events(&w.store, "revocation.expired_out").await.len(), 1);
    assert!(w.lender.halted().await.unwrap().is_none());
}

// ---- "didn't work" reports and invited retries (issue 17) ----

const NOTE: &str = "the forge answered 401 unauthorized";

fn retry(key: &str, of: kh_core::id::RequestId) -> KeyRequest {
    KeyRequest {
        retry_of: Some(of),
        ..ask(key, 3600, 3)
    }
}

async fn request_of(w: &World, loan: LoanId) -> kh_core::id::RequestId {
    let id: String = sqlx::query_scalar("SELECT request_id FROM loans WHERE id = ?")
        .bind(loan.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    kh_core::id::RequestId::parse(&id).unwrap()
}

/// A loan that was read once, reported as not working, and invited to retry.
async fn failed_and_invited(w: &World) -> (LoanId, kh_core::id::RequestId) {
    let loan = lend(w, "forge-token", 3).await;
    use_loan(w, loan).await.unwrap();
    w.lender.report_failure(w.bot, loan, NOTE).await.unwrap();
    w.lender.invite_retry(loan, w.person).await.unwrap();
    (loan, request_of(w, loan).await)
}

#[tokio::test]
async fn a_report_takes_the_loan_back() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    use_loan(&w, loan).await.unwrap();
    // Only the loan's own identity may report it, with a note that follows the reason rules.
    assert!(matches!(
        w.lender.report_failure(w.other, loan, NOTE).await,
        Err(LendError::NotFound)
    ));
    assert!(matches!(
        w.lender.report_failure(w.bot, loan, "401").await,
        Err(LendError::InvalidText { .. })
    ));
    assert!(matches!(
        w.lender
            .report_failure(w.bot, loan, "the forge said\n401 unauthorized")
            .await,
        Err(LendError::InvalidText { .. })
    ));
    let (l, rev) = w.lender.report_failure(w.bot, loan, NOTE).await.unwrap();
    assert_eq!(l.state, LoanState::Ended);
    assert_eq!(l.end_reason, Some(LoanEnd::Returned));
    assert_eq!(l.reported_ms, Some(T0));
    assert!(l.retry.is_none());
    assert_eq!(rev, Revocation::Revoked);
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(
        !w.fake
            .s
            .lock()
            .unwrap()
            .files
            .contains_key(&loan.to_string())
    );
    // One report per loan.
    assert!(matches!(
        w.lender.report_failure(w.bot, loan, NOTE).await,
        Err(LendError::AlreadyReported)
    ));
    // The note is in the report row and nowhere in the event chain.
    let note: String = sqlx::query_scalar("SELECT note FROM loan_reports WHERE loan_id = ?")
        .bind(loan.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(note, NOTE);
    let ev = events(&w.store, "loan.reported").await;
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["outcome"], "failed");
    assert_eq!(ev[0]["ended_loan"], true);
    assert!(!all_text(&w.store).await.contains("401"));
    // The value went to the service only, so nothing says to rotate the key.
    let used: i64 = sqlx::query_scalar("SELECT used_since_rotation FROM keys WHERE id = ?")
        .bind(w.key.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(used, 0);
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_spent_loan_can_be_reported_for_an_hour() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 1).await;
    use_loan(&w, loan).await.unwrap();
    w.lender.sweep().await.unwrap();
    let late = lend(&w, "db-login", 1).await;
    w.lender.return_loan(w.bot, late).await.unwrap();
    w.advance(1800);
    let (l, rev) = w.lender.report_failure(w.bot, loan, NOTE).await.unwrap();
    assert_eq!(l.end_reason, Some(LoanEnd::Spent));
    assert_eq!(rev, Revocation::Revoked);
    assert_eq!(
        events(&w.store, "loan.reported").await[0]["ended_loan"],
        false
    );
    w.advance(1801);
    assert!(matches!(
        w.lender.report_failure(w.bot, late, NOTE).await,
        Err(LendError::LoanEnded)
    ));
}

#[tokio::test]
async fn a_report_works_while_paused_and_halted() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    w.lender
        .pause_identity(w.bot, Actor::Person(w.person), "looking into it")
        .await
        .unwrap();
    w.fake.fail_revoke.store(true, Ordering::SeqCst);
    w.fake.state.store(1, Ordering::SeqCst);
    let (l, rev) = w.lender.report_failure(w.bot, loan, NOTE).await.unwrap();
    assert_eq!(l.state, LoanState::Ended);
    assert_eq!(rev, Revocation::Queued);
}

#[tokio::test]
async fn one_retry_is_invited_for_an_hour() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    let req = request_of(&w, loan).await;
    // Only a reported loan can be invited, and a retry needs the invitation.
    assert!(matches!(
        w.lender.invite_retry(loan, w.person).await,
        Err(LendError::BadInput(_))
    ));
    w.lender.report_failure(w.bot, loan, NOTE).await.unwrap();
    assert!(matches!(
        w.lender.request_key(w.bot, retry("forge-token", req)).await,
        Err(LendError::RetryNotInvited)
    ));
    let inv = w.lender.invite_retry(loan, w.person).await.unwrap();
    assert_eq!(inv.retry_of, req);
    assert_eq!(inv.expires_ms, T0 + 3_600_000);
    assert!(matches!(
        w.lender.invite_retry(loan, w.person).await,
        Err(LendError::BadInput(_))
    ));
    // Another identity cannot use it, and the retry is for the same key.
    assert!(matches!(
        w.lender
            .request_key(w.other, retry("forge-token", req))
            .await,
        Err(LendError::RetryNotInvited)
    ));
    assert!(matches!(
        w.lender.request_key(w.bot, retry("db-login", req)).await,
        Err(LendError::BadInput(_))
    ));
    // Nothing was used by those, so the hour still counts from the tap.
    w.advance(3601);
    assert!(matches!(
        w.lender.request_key(w.bot, retry("forge-token", req)).await,
        Err(LendError::RetryNotInvited)
    ));
    assert_eq!(events(&w.store, "loan.retry_invited").await.len(), 1);
}

#[tokio::test]
async fn an_invited_retry_skips_the_flood_brake_once() {
    let w = world().await;
    let (loan, req) = failed_and_invited(&w).await;
    // One request so far; nine more reach the flood limit.
    for _ in 0..9 {
        w.lender
            .request_key(w.bot, ask("db-login", 600, 1))
            .await
            .unwrap();
    }
    let r = w
        .lender
        .request_key(w.bot, retry("forge-token", req))
        .await
        .unwrap();
    assert_eq!(r.state, RequestState::Pending);
    assert_eq!(r.retry_of, Some(req));
    assert!(w.lender.whoami(w.bot).await.unwrap().paused.is_none());
    let inv = w.lender.retry_invitation(loan).await.unwrap().unwrap();
    assert_eq!(inv.used_by, Some(r.id));
    let ev = events(&w.store, "request.created").await;
    assert_eq!(ev.last().unwrap()["retry_of"], req.to_string());
    // It is used up.
    assert!(matches!(
        w.lender.request_key(w.bot, retry("forge-token", req)).await,
        Err(LendError::RetryNotInvited)
    ));
    // Anything else still trips the brake.
    assert!(matches!(
        w.lender.request_key(w.bot, ask("db-login", 600, 1)).await,
        Err(LendError::IdentityPaused { .. })
    ));
}

#[tokio::test]
async fn an_invited_retry_is_left_out_of_the_decline_streak() {
    let w = world().await;
    let (_, req) = failed_and_invited(&w).await;
    w.advance(1);
    let a = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let b = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let r = w
        .lender
        .request_key(w.bot, retry("forge-token", req))
        .await
        .unwrap();
    let c = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    // The first loan's approval came before these, so the streak starts here.
    for id in [a.id, b.id, r.id] {
        w.advance(1);
        w.lender.decline(id, w.person, None).await.unwrap();
    }
    assert!(w.lender.whoami(w.bot).await.unwrap().paused.is_none());
    // The retry neither counted nor broke the streak.
    w.advance(1);
    w.lender.decline(c.id, w.person, None).await.unwrap();
    assert_eq!(
        w.lender.whoami(w.bot).await.unwrap().paused.unwrap().reason,
        kh_lend::DECLINE_PAUSE
    );
}

#[tokio::test]
async fn a_retry_still_needs_a_passkey_and_shows_what_changed() {
    let w = world().await;
    let (loan, req) = failed_and_invited(&w).await;
    let r = w
        .lender
        .request_key(w.bot, retry("forge-token", req))
        .await
        .unwrap();
    // The person sees the loan that failed, and what differs now.
    let input = ApprovalInput {
        terms: Terms::new(3600, 3).unwrap(),
        new_key: None,
    };
    let mut conn = w.store.pool().acquire().await.unwrap();
    let fields: BTreeMap<_, _> = w
        .lender
        .approval_fields(&mut conn, r.id, &input)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(fields["retry_of"], req.to_string());
    assert_eq!(fields["failed_loan"], loan.to_string());
    assert_eq!(fields["failed_uses_made"], "1");
    assert_eq!(fields["failed_note"], NOTE);
    assert_eq!(fields["changed_since"], "nothing");
    let lower = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    sqlx::query("UPDATE keys SET rotated_at = ? WHERE id = ?")
        .bind(T0 + 1)
        .bind(w.key.to_string())
        .execute(&mut *conn)
        .await
        .unwrap();
    let fields: BTreeMap<_, _> = w
        .lender
        .approval_fields(&mut conn, r.id, &lower)
        .await
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(fields["changed_since"], "terms, key rotated");
    assert_eq!(fields["key_rotated_since"], "yes");
    assert_eq!(fields["ceiling_changed_since"], "no");
    drop(conn);
    // Without a proof of those terms there is no approval.
    let p = common::proof(&w.lender, r.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    assert!(matches!(
        w.lender
            .approve_in(&mut tx, r.id, w.person, &lower, &p)
            .await,
        Err(LendError::TermsChanged)
    ));
    drop(tx);
    let p = common::proof(&w.lender, r.id, w.person, &lower).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let a = w
        .lender
        .approve_in(&mut tx, r.id, w.person, &lower, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let l = w.lender.issue(a.loan, None).await.unwrap();
    assert_eq!(l.state, LoanState::Active);
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn invitations_are_used_once_and_never_change() {
    let w = world().await;
    let (loan, req) = failed_and_invited(&w).await;
    let r = w
        .lender
        .request_key(w.bot, retry("forge-token", req))
        .await
        .unwrap();
    for sql in [
        "UPDATE retry_invitations SET retry_request = NULL, used_at = NULL",
        "UPDATE retry_invitations SET expires_at = expires_at + 1",
        "DELETE FROM retry_invitations",
        "UPDATE loan_reports SET note = 'something else entirely'",
        "DELETE FROM loan_reports",
    ] {
        assert!(
            sqlx::query(sql).execute(w.store.pool()).await.is_err(),
            "{sql}"
        );
    }
    let inv = w.lender.retry_invitation(loan).await.unwrap().unwrap();
    assert_eq!(inv.used_by, Some(r.id));
}

#[tokio::test]
async fn a_report_note_loses_secret_shapes() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    let note = format!("the forge refused Authorization: Bearer {SECRET} with 401");
    w.lender.report_failure(w.bot, loan, &note).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT note FROM loan_reports")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert!(!stored.contains(SECRET), "{stored}");
    assert!(stored.starts_with("the forge refused"), "{stored}");
}

#[test]
fn note_redaction_shapes() {
    use kh_lend::redact::redact_note;
    for (note, kept) in [
        (
            format!("got 401 with Authorization: Bearer {SECRET} today"),
            "got 401 with Authorization: Bearer [redacted] today",
        ),
        (
            format!("X-Api-Key: {SECRET} was refused"),
            "X-Api-Key: [redacted] was refused",
        ),
        (
            format!("ran mysql -p {SECRET} and it failed"),
            "ran mysql -p [redacted] and it failed",
        ),
        (
            format!("the url https://svc:{SECRET}@db.example/x gave 403"),
            "the url https://svc:[redacted]@db.example/x gave 403",
        ),
        (
            format!("env API_TOKEN={SECRET} was rejected"),
            "env API_TOKEN=[redacted] was rejected",
        ),
        (
            "the forge answered 401 unauthorized".to_owned(),
            "the forge answered 401 unauthorized",
        ),
    ] {
        assert_eq!(redact_note(&note), kept);
    }
}

#[tokio::test]
async fn the_database_refuses_a_retry_for_another_key() {
    let w = world().await;
    let (loan, _) = failed_and_invited(&w).await;
    w.advance(1);
    let other = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let mine = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let used = |r: kh_core::id::RequestId, at: i64| {
        sqlx::query("UPDATE retry_invitations SET retry_request = ?, used_at = ? WHERE loan_id = ?")
            .bind(r.to_string())
            .bind(at)
            .bind(loan.to_string())
    };
    // Another key, by the identity itself, at the right moment: refused.
    assert!(
        used(other.id, other.created_ms)
            .execute(w.store.pool())
            .await
            .is_err()
    );
    // The loan's own key passes the same trigger.
    used(mine.id, mine.created_ms)
        .execute(w.store.pool())
        .await
        .unwrap();
}

// ---- adding keys and replacing values ----

fn add(name: &str, kind: KeyKind) -> kh_lend::AddKey {
    kh_lend::AddKey {
        name: name.into(),
        folder: KeyFolder::None,
        kind,
        tier: ExposureTier::Brokered,
        destination: Some(destination(kind)),
        admin: false,
        decoy: false,
        description: String::new(),
        generated: false,
    }
}

async fn replace_proof(w: &World, key: KeyId) -> kh_lend::ProofId {
    let mut conn = w.store.pool().acquire().await.unwrap();
    let fields = w.lender.replace_value_fields(&mut conn, key).await.unwrap();
    drop(conn);
    common::store_proof_as(
        &w.store,
        kh_lend::REPLACE_ACTION,
        &key.to_string(),
        w.person,
        &fields,
        None,
    )
    .await
}

#[tokio::test]
async fn an_added_key_is_kept_only_once_the_vault_has_its_value() {
    let w = world().await;
    let v = || Zeroizing::new("added-value-31c9-aa07".to_owned());
    for (k, why) in [
        (add("", KeyKind::ApiKey), "empty name"),
        (
            add("k_01jfz3q8w2k7m4n6p8r0s2t4v6", KeyKind::ApiKey),
            "id-like name",
        ),
        (add("forge-token", KeyKind::ApiKey), "taken name"),
        (
            kh_lend::AddKey {
                tier: ExposureTier::Minted,
                ..add("minted", KeyKind::ApiKey)
            },
            "minted",
        ),
        (
            kh_lend::AddKey {
                destination: None,
                ..add("nowhere", KeyKind::ApiKey)
            },
            "brokered with no destination",
        ),
        (
            kh_lend::AddKey {
                tier: ExposureTier::Exposed,
                ..add("kept", KeyKind::ApiKey)
            },
            "a destination on a key that is not brokered",
        ),
        (
            kh_lend::AddKey {
                decoy: true,
                ..add("decoy", KeyKind::ApiKey)
            },
            "a decoy that could be sent somewhere",
        ),
        (
            kh_lend::AddKey {
                destination: Some(destination(KeyKind::ApiKey)),
                ..add("login", KeyKind::Login)
            },
            "a login sent as a bearer token",
        ),
    ] {
        assert!(w.lender.add_key(w.person, k, v()).await.is_err(), "{why}");
    }
    assert!(matches!(
        w.lender
            .add_key(w.person, add("db-admin", KeyKind::Login), v())
            .await,
        Err(LendError::BadInput(_))
    ));
    let keys = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM keys")
            .fetch_one(w.store.pool())
            .await
            .unwrap()
    };
    let before = keys().await;
    w.fake.fail_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.lender
            .add_key(w.person, add("new-token", KeyKind::ApiKey), v())
            .await,
        Err(LendError::Vault(_))
    ));
    assert_eq!(keys().await, before);
    assert!(events(&w.store, "key.created").await.is_empty());
    w.fake.fail_write.store(false, Ordering::SeqCst);
    let id = w
        .lender
        .add_key(w.person, add("new-token", KeyKind::ApiKey), v())
        .await
        .unwrap();
    assert_eq!(
        w.fake.s.lock().unwrap().values[&id.to_string()],
        "added-value-31c9-aa07"
    );
    assert_eq!(
        events(&w.store, "key.created").await[0]["value_source"],
        "entered"
    );
    let set = &events(&w.store, "key.destination_set").await[0];
    assert_eq!(
        (&set["version"], &set["sent_to"]),
        (&1.into(), &"forge.example".into())
    );
    assert!(!all_text(&w.store).await.contains("added-value"));
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_replaced_value_needs_a_proof_of_the_key_as_it_is() {
    let w = world().await;
    let new = || Zeroizing::new("replaced-value-5d2e-0b41".to_owned());
    // While it is out, there are no fields to sign.
    let loan = lend(&w, "forge-token", 3).await;
    let mut conn = w.store.pool().acquire().await.unwrap();
    assert!(matches!(
        w.lender.replace_value_fields(&mut conn, w.key).await,
        Err(LendError::BadInput(_))
    ));
    drop(conn);
    use_loan(&w, loan).await.unwrap();
    w.lender.return_loan(w.bot, loan).await.unwrap();

    let p = replace_proof(&w, w.key).await;
    // Another person's proof, or one for another key, does nothing.
    assert!(matches!(
        w.lender
            .replace_value(w.key, PersonId::from_parts(1, rnd()).unwrap(), &p, new())
            .await,
        Err(LendError::TermsChanged)
    ));
    assert!(matches!(
        w.lender.replace_value(w.outside, w.person, &p, new()).await,
        Err(LendError::TermsChanged)
    ));
    // The vault fails: nothing changes.
    w.fake.fail_write.store(true, Ordering::SeqCst);
    assert!(matches!(
        w.lender.replace_value(w.key, w.person, &p, new()).await,
        Err(LendError::Vault(_))
    ));
    assert!(events(&w.store, "key.value_replaced").await.is_empty());
    w.fake.fail_write.store(false, Ordering::SeqCst);
    w.advance(1);
    w.lender
        .replace_value(w.key, w.person, &p, new())
        .await
        .unwrap();
    assert_eq!(
        w.fake.s.lock().unwrap().values[&w.key.to_string()],
        "replaced-value-5d2e-0b41"
    );
    let (rotated, used): (Option<i64>, i64) =
        sqlx::query_as("SELECT rotated_at, used_since_rotation FROM keys WHERE id = ?")
            .bind(w.key.to_string())
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    assert_eq!((rotated, used), (Some(T0 + 1000), 0));
    let ev = events(&w.store, "key.value_replaced").await;
    assert_eq!(ev[0]["step_up"], p.as_str());
    // The same proof is spent: the key's rotation time is in its terms.
    w.advance(1);
    assert!(matches!(
        w.lender.replace_value(w.key, w.person, &p, new()).await,
        Err(LendError::TermsChanged)
    ));
    // A login keeps its shape.
    let login: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'db-login'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let login = KeyId::parse(&login).unwrap();
    let p = replace_proof(&w, login).await;
    assert!(matches!(
        w.lender.replace_value(login, w.person, &p, new()).await,
        Err(LendError::BadInput(_))
    ));
    assert!(!all_text(&w.store).await.contains("replaced-value"));
    w.store.verify(&[]).await.unwrap();
}

// ---- folders ----

async fn move_fields(
    w: &World,
    key: KeyId,
    to: &KeyFolder,
) -> Result<Vec<(&'static str, String)>, LendError> {
    let mut conn = w.store.pool().acquire().await.unwrap();
    w.lender.move_fields(&mut conn, key, to).await
}

async fn move_proof(w: &World, key: KeyId, to: &KeyFolder) -> kh_lend::ProofId {
    let fields = move_fields(w, key, to).await.unwrap();
    let action = kh_lend::MOVE_ACTION;
    common::store_proof_as(&w.store, action, &key.to_string(), w.person, &fields, None).await
}

async fn move_key(
    w: &World,
    key: KeyId,
    to: &KeyFolder,
    proof: &kh_lend::ProofId,
) -> Result<(), LendError> {
    let mut tx = w.store.begin_write().await.unwrap();
    let ended = w
        .lender
        .move_key_in(&mut tx, key, w.person, to, proof)
        .await?;
    tx.commit().await.unwrap();
    w.lender.moved(&ended).await.unwrap();
    Ok(())
}

#[tokio::test]
async fn a_key_moves_to_another_folder_only_with_a_passkey_over_who_may_ask_there() {
    let w = world().await;
    let sees = || w.lender.whoami(w.bot);
    assert!(!format!("{:?}", sees().await.unwrap()).contains("prod-token"));
    let home: String = sqlx::query_scalar("SELECT folder_id FROM keys WHERE id = ?")
        .bind(w.key.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    let allowed = FolderId::parse(&home).unwrap();
    let field =
        |f: &[(&str, String)], k: &str| f.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());

    // Into the folder that the AI may ask from: the signed terms name the AI.
    let to = KeyFolder::In(allowed);
    let fields = move_fields(&w, w.outside, &to).await.unwrap();
    assert_eq!(field(&fields, "to_folder_id"), Some(allowed.to_string()));
    assert_eq!(
        field(&fields, "who_gains_it").as_deref(),
        Some("CI bot, Other bot")
    );
    assert_eq!(field(&fields, "who_loses_it").as_deref(), Some("none"));
    let p = move_proof(&w, w.outside, &to).await;
    // The proof is for this folder and this key only.
    let new = KeyFolder::New("spare".into());
    for (key, other) in [(w.outside, &new), (w.outside, &KeyFolder::None)] {
        assert!(matches!(
            move_key(&w, key, other, &p).await,
            Err(LendError::TermsChanged)
        ));
    }
    // If someone else may ask there by the time it is signed, it is not what was signed.
    sqlx::query("UPDATE identities SET name = 'someone-else' WHERE id = ?")
        .bind(w.bot.to_string())
        .execute(w.store.pool())
        .await
        .unwrap();
    assert!(matches!(
        move_key(&w, w.outside, &to, &p).await,
        Err(LendError::TermsChanged)
    ));
    let p = move_proof(&w, w.outside, &to).await;
    move_key(&w, w.outside, &to, &p).await.unwrap();
    assert!(format!("{:?}", sees().await.unwrap()).contains("prod-token"));
    let ev = events(&w.store, "key.moved").await;
    assert_eq!(ev[0]["to_folder_id"], allowed.to_string());
    assert_eq!(ev[0]["step_up"], p.as_str());
    assert!(matches!(
        move_key(&w, w.outside, &to, &p).await,
        Err(LendError::BadInput(_))
    ));

    // Into a new folder, which nobody may ask from yet. What is out ends, and what waits can't be approved.
    let loan = lend(&w, "prod-token", 5).await;
    let waits = w
        .lender
        .request_key(w.other, ask("prod-token", 600, 1))
        .await
        .unwrap();
    use_loan(&w, loan).await.unwrap();
    let kept = lend(&w, "forge-token", 5).await;
    let fields = move_fields(&w, w.outside, &new).await.unwrap();
    assert_eq!(
        field(&fields, "who_loses_it").as_deref(),
        Some("Other bot, someone-else")
    );
    let ends = field(&fields, "loans_that_end");
    assert_eq!(ends, Some(format!("{loan} of someone-else")));
    let p = move_proof(&w, w.outside, &new).await;
    move_key(&w, w.outside, &new, &p).await.unwrap();
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(use_loan(&w, loan).await.is_err());
    use_loan(&w, kept).await.unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let p = common::proof(&w.lender, waits.id, w.person, &input).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let r = w
        .lender
        .approve_in(&mut tx, waits.id, w.person, &input, &p)
        .await;
    assert!(r.is_err(), "{r:?}");
    drop(tx);
    assert!(!format!("{:?}", sees().await.unwrap()).contains("prod-token"));
    assert_eq!(events(&w.store, "folder.created").await[0]["name"], "spare");
    // And out of all of them.
    let p = move_proof(&w, w.outside, &KeyFolder::None).await;
    move_key(&w, w.outside, &KeyFolder::None, &p).await.unwrap();

    let long = "x".repeat(121);
    for name in [
        "spare",
        "SPARE",
        "",
        " spare2",
        "None",
        "no folder",
        "a\nb",
        &long,
    ] {
        let r = move_fields(&w, w.outside, &KeyFolder::New(name.into())).await;
        assert!(matches!(r, Err(LendError::BadInput(_))), "{name:?}");
    }
    let nowhere = KeyFolder::In(FolderId::from_parts(5, [9; 10]).unwrap());
    assert!(matches!(
        move_fields(&w, w.outside, &nowhere).await,
        Err(LendError::BadInput(_))
    ));
    w.store.verify(&[]).await.unwrap();
}

// ---- destinations ----

async fn destination_proof(w: &World, key: KeyId, to: &Destination) -> kh_lend::ProofId {
    let mut conn = w.store.pool().acquire().await.unwrap();
    let fields = w
        .lender
        .destination_fields(&mut conn, key, to)
        .await
        .unwrap();
    drop(conn);
    let action = kh_lend::DESTINATION_ACTION;
    common::store_proof_as(&w.store, action, &key.to_string(), w.person, &fields, None).await
}

async fn set_destination(
    w: &World,
    key: KeyId,
    to: &Destination,
    proof: &kh_lend::ProofId,
) -> Result<(), LendError> {
    let mut tx = w.store.begin_write().await.unwrap();
    w.lender
        .set_destination_in(&mut tx, key, w.person, to, proof)
        .await?;
    tx.commit().await.unwrap();
    Ok(())
}

fn elsewhere() -> Destination {
    Destination::new(
        vec![Host::parse("other.example").unwrap()],
        Attach::Bearer,
        Access::read_only(),
        None,
    )
    .unwrap()
}

#[tokio::test]
async fn a_new_destination_needs_its_own_proof_and_leaves_loans_as_approved() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    let to = elsewhere();
    let proof = destination_proof(&w, w.key, &to).await;
    // A proof of one destination does not set another.
    assert!(matches!(
        set_destination(&w, w.key, &destination(KeyKind::ApiKey), &proof).await,
        Err(LendError::TermsChanged)
    ));
    set_destination(&w, w.key, &to, &proof).await.unwrap();
    // Nor does it work twice: what the key had before has changed.
    assert!(matches!(
        set_destination(&w, w.key, &to, &proof).await,
        Err(LendError::TermsChanged)
    ));
    let ev = &events(&w.store, "key.destination_set").await[0];
    assert_eq!(
        (&ev["version"], &ev["step_up"]),
        (&2.into(), &proof.as_str().into())
    );

    // The loan already out goes only where it was approved for.
    let g = use_loan(&w, loan).await.unwrap();
    assert_eq!(g.destination, destination(KeyKind::ApiKey));
    // The next one goes to the new place, and not the old.
    let next = lend(&w, "forge-token", 5).await;
    assert_eq!(
        use_loan(&w, next).await.unwrap_err().code(),
        "host_not_allowed"
    );
}

#[tokio::test]
async fn an_approval_is_void_if_the_destination_changes_after_the_tap() {
    let w = world().await;
    let r = w
        .lender
        .request_key(w.bot, ask("forge-token", 600, 1))
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let approval = common::proof(&w.lender, r.id, w.person, &input).await;
    let to = elsewhere();
    let p = destination_proof(&w, w.key, &to).await;
    set_destination(&w, w.key, &to, &p).await.unwrap();
    let mut tx = w.store.begin_write().await.unwrap();
    assert!(matches!(
        w.lender
            .approve_in(&mut tx, r.id, w.person, &input, &approval)
            .await,
        Err(LendError::TermsChanged)
    ));
}

#[tokio::test]
async fn a_key_is_never_sent_to_keyholder_itself() {
    let own = |hosts: &[&str]| Config {
        own_hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
        ..Config::default()
    };
    let w = world_with(own(&["Forge.example"])).await;
    let value = Zeroizing::new("value-of-the-new-key".to_owned());
    let refused = w
        .lender
        .add_key(w.person, add("own", KeyKind::ApiKey), value)
        .await;
    assert!(matches!(refused, Err(LendError::BadInput(_))));
    let mut conn = w.store.pool().acquire().await.unwrap();
    let to = destination(KeyKind::ApiKey);
    let refused = w.lender.destination_fields(&mut conn, w.key, &to).await;
    assert!(matches!(refused, Err(LendError::BadInput(_))));
    drop(conn);
    // A destination from before the settings changed is refused when it is used.
    let loan = lend(&w, "forge-token", 3).await;
    assert!(matches!(
        begin(&w, w.bot, &loan.to_string(), "/user").await,
        Err(LendError::RequestNotAllowed(Denied::Host))
    ));
}

#[tokio::test]
async fn an_exposed_key_becomes_brokered_when_it_gets_a_destination() {
    let w = world().await;
    let mut kept = add("old-token", KeyKind::ApiKey);
    kept.tier = ExposureTier::Exposed;
    kept.destination = None;
    let value = Zeroizing::new("value-from-before".to_owned());
    let key = w.lender.add_key(w.person, kept, value).await.unwrap();
    let to = destination(KeyKind::ApiKey);
    // Until then it cannot be lent: an agent could do nothing with it.
    sqlx::query(
        "UPDATE keys SET folder_id = (SELECT folder_id FROM keys WHERE id = ?) WHERE id = ?",
    )
    .bind(w.key.to_string())
    .bind(key.to_string())
    .execute(w.store.pool())
    .await
    .unwrap();
    let r = w.lender.request_key(w.bot, ask("old-token", 600, 1)).await;
    let input = ApprovalInput {
        terms: Terms::new(600, 1).unwrap(),
        new_key: None,
    };
    let mut conn = w.store.pool().acquire().await.unwrap();
    let refused = w
        .lender
        .approval_fields(&mut conn, r.unwrap().id, &input)
        .await;
    assert!(matches!(refused, Err(LendError::NoDestination)));
    drop(conn);
    let p = destination_proof(&w, key, &to).await;
    set_destination(&w, key, &to, &p).await.unwrap();
    let tier: String = sqlx::query_scalar("SELECT tier FROM keys WHERE id = ?")
        .bind(key.to_string())
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(tier, "brokered");
}

fn points(p: &[&str]) -> Vec<String> {
    p.iter().map(|p| (*p).to_owned()).collect()
}

async fn asked_since(w: &World, at: i64) {
    sqlx::query("UPDATE used_for_since SET at = ?")
        .bind(at)
        .execute(w.store.pool())
        .await
        .unwrap();
}

async fn said(w: &World, loan: LoanId, now: i64) -> Option<Said> {
    let mut conn = w.store.pool().acquire().await.unwrap();
    kh_lend::said(&mut conn, AccessId::Loan(loan), now)
        .await
        .unwrap()
}

#[tokio::test]
async fn an_ai_says_once_what_it_used_a_key_for() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 3).await;
    let it = AccessId::Loan(loan);
    use_loan(&w, loan).await.unwrap();
    let say = async |who, p: &[&str]| w.lender.say_used(who, it, &points(p)).await;
    assert!(matches!(
        say(w.bot, &["Pushed the tag"]).await,
        Err(LendError::NotOver)
    ));
    assert_eq!(said(&w, loan, T0).await, None);
    w.lender.return_loan(w.bot, loan).await.unwrap();

    // It ended before anyone was asked, so nobody says that the AI kept silent.
    assert_eq!(said(&w, loan, T0).await, None);
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());
    asked_since(&w, T0).await;
    assert_eq!(said(&w, loan, T0).await, Some(Said::NotYet));
    let hour = SAY_WINDOW_MS;
    assert_eq!(said(&w, loan, T0 + hour + 1).await, Some(Said::Nothing));
    let open = w.lender.unsaid(w.bot).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        (open[0].id.as_str(), open[0].kind.as_str(), &*open[0].name),
        (&*loan.to_string(), "key", "forge-token")
    );
    assert!(w.lender.unsaid(w.other).await.unwrap().is_empty());

    assert!(matches!(
        say(w.other, &["Pushed the tag"]).await,
        Err(LendError::NotFound)
    ));
    for bad in [&[][..], &["one", "two", "three", "four"]] {
        assert!(matches!(say(w.bot, bad).await, Err(LendError::BadInput(_))));
    }
    let long = "x".repeat(81);
    for bad in ["ok", "two\nlines", "back\u{202e}wards", long.as_str()] {
        assert!(matches!(
            say(w.bot, &[bad]).await,
            Err(LendError::InvalidText { .. })
        ));
    }
    let mine = ["Pushed the tag", "Logged in with password=hunter2hunter2"];
    say(w.bot, &mine).await.unwrap();
    assert!(matches!(
        say(w.bot, &["Something else"]).await,
        Err(LendError::AlreadySaid)
    ));
    let Some(Said::Points { points, unchanged }) = said(&w, loan, T0 + 9 * hour).await else {
        panic!("it was said")
    };
    assert!(unchanged && points[0] == mine[0] && points.len() == 2);
    assert!(!points[1].contains("hunter2"), "{points:?}");
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());

    // The event has the hash and not the words, so words that were changed later show.
    let ev = events(&w.store, "activity.said").await;
    assert_eq!(ev.len(), 1);
    assert_eq!(
        (&ev[0]["access"], &ev[0]["points"]),
        (&"key".into(), &2.into())
    );
    assert!(!all_text(&w.store).await.contains("Pushed the tag"));
    for sql in [
        "UPDATE used_for SET points = '[\"Nothing bad\"]'",
        "DELETE FROM used_for",
    ] {
        assert!(sqlx::query(sql).execute(w.store.pool()).await.is_err());
    }
    for sql in [
        "DROP TRIGGER used_for_no_update",
        "UPDATE used_for SET points = '[\"Nothing bad\"]'",
    ] {
        sqlx::query(sql).execute(w.store.pool()).await.unwrap();
    }
    assert!(matches!(
        said(&w, loan, T0).await,
        Some(Said::Points {
            unchanged: false,
            ..
        })
    ));
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn nobody_is_asked_about_a_key_that_was_not_used_or_did_not_work() {
    let w = world().await;
    asked_since(&w, T0).await;
    let unused = lend(&w, "forge-token", 3).await;
    w.lender.return_loan(w.bot, unused).await.unwrap();
    let failed = lend(&w, "db-login", 3).await;
    use_loan(&w, failed).await.unwrap();
    w.lender.report_failure(w.bot, failed, NOTE).await.unwrap();
    assert!(w.lender.unsaid(w.bot).await.unwrap().is_empty());
    assert_eq!(said(&w, unused, T0).await, None);
    assert_eq!(said(&w, failed, T0).await, None);

    // Too late is too late, also while it could still be asked about.
    w.advance(3601);
    let late = w
        .lender
        .say_used(w.bot, AccessId::Loan(unused), &points(&["Nothing at all"]))
        .await;
    assert!(matches!(late, Err(LendError::TooLate)));
}

#[tokio::test]
async fn the_owner_pauses_one_ai_and_only_that_one() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    let waits = w
        .lender
        .request_key(w.bot, ask("db-login", 600, 1))
        .await
        .unwrap();
    let others = w
        .lender
        .request_key(w.other, ask("db-login", 600, 1))
        .await
        .unwrap();
    assert!(w.lender.shut_down_one(w.bot, w.person).await.unwrap());

    // Everything it had is gone at the vault too, and what waited is over.
    let mine = w.lender.status(w.bot).await.unwrap();
    let ended = mine.loans.iter().find(|l| l.id == loan).unwrap();
    assert_eq!(ended.end_reason, Some(LoanEnd::Shutdown));
    assert_eq!(w.fake.s.lock().unwrap().revoked.len(), 1);
    assert!(w.fake.s.lock().unwrap().files.is_empty());
    assert_eq!(
        w.lender.get_request(w.bot, waits.id).await.unwrap().state,
        RequestState::Expired
    );
    let refused = w.lender.request_key(w.bot, ask("db-login", 600, 1)).await;
    let Err(LendError::IdentityPaused { reason, .. }) = refused else {
        panic!("{refused:?}")
    };
    assert_eq!(reason, kh_lend::OWNER_PAUSE);

    // The vault stays open, and the other AI goes on.
    assert!(w.lender.halted().await.unwrap().is_none());
    assert_eq!(w.fake.s.lock().unwrap().sealed_calls, 0);
    assert_eq!(
        w.lender
            .get_request(w.other, others.id)
            .await
            .unwrap()
            .state,
        RequestState::Pending
    );

    // A second time changes nothing. Going on gives nothing back.
    assert!(!w.lender.shut_down_one(w.bot, w.person).await.unwrap());
    let paused = "SELECT count(*) FROM events WHERE kind = 'identity.paused'";
    let n: i64 = sqlx::query_scalar(paused)
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert!(w.lender.resume_identity(w.bot, w.person).await.unwrap());
    let mine = w.lender.status(w.bot).await.unwrap();
    assert!(mine.loans.iter().all(|l| l.state == LoanState::Ended));
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_pause_takes_back_what_an_automatic_pause_left() {
    let w = world().await;
    let loan = lend(&w, "forge-token", 5).await;
    w.lender
        .pause_identity(w.bot, Actor::System, kh_lend::DECLINE_PAUSE)
        .await
        .unwrap();
    assert!(!w.lender.shut_down_one(w.bot, w.person).await.unwrap());
    let who = w.lender.whoami(w.bot).await.unwrap();
    assert_eq!(who.paused.unwrap().reason, kh_lend::DECLINE_PAUSE);
    let l = w.lender.status(w.bot).await.unwrap();
    let l = l.loans.iter().find(|l| l.id == loan).unwrap();
    assert_eq!(l.state, LoanState::Ended);
    let nobody = IdentityId::parse(kh_store::DELIVERIES_IDENTITY).unwrap();
    assert!(matches!(
        w.lender.shut_down_one(nobody, w.person).await,
        Err(LendError::NotFound)
    ));
}
