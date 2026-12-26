//! Deliveries: what is refused, the one fetch and the loan behind it, and following a delivery until it is gone.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use kh_core::broker::Host;
use kh_core::ceiling::Ceiling;
use kh_core::desk::Delivery;
use kh_core::event::Actor;
use kh_core::id::{DeliveryId, HostId, IdentityId, KeyId, PersonId};
use kh_core::model::{ExposureTier, KeyKind};
use kh_core::root::delivery::{
    DELIVERY_APPROVE_ACTION, DELIVERY_RENEW_ACTION, DELIVERY_VERSION, DeliveryDoc, ServiceFact,
    ServiceFile, renewal_list,
};
use kh_core::root::policy::Section;
use kh_lend::{
    BrokerAsk, Clock, Config, DeliveryAsk, DeliveryOrder, DeliveryRefusal, DeliveryReport,
    LendError, Lender, ROOT_TTL_MS, StandingState,
};
use kh_store::{DELIVERIES_IDENTITY, Store, rows};
use kh_testkit::FakeVault;
use serde_json::json;

const T0: i64 = 1_766_160_000_000;
const MIN: i64 = 60_000;
const WHY: &str = "the site needs its database password";
const VALUE: &str = "the-database-password";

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
    host: HostId,
    other: HostId,
    bot: IdentityId,
    person: PersonId,
    key: KeyId,
    n: std::sync::atomic::AtomicU8,
}

impl World {
    async fn new() -> Self {
        let store = Store::open_in_memory().await.unwrap();
        let bot = IdentityId::from_parts(1, [1; 10]).unwrap();
        let key = KeyId::from_parts(1, [5; 10]).unwrap();
        let (host, other) = (
            HostId::from_parts(1, [3; 10]).unwrap(),
            HostId::from_parts(1, [4; 10]).unwrap(),
        );
        let mut tx = store.begin_write().await.unwrap();
        rows::insert_identity(tx.conn(), bot, "bot", &Ceiling::closed(), T0)
            .await
            .unwrap();
        rows::insert_key(
            tx.conn(),
            &rows::NewKey {
                id: key,
                name: "db-password",
                folder: None,
                kind: KeyKind::Password,
                tier: ExposureTier::Brokered,
                description: "",
                admin: false,
                canary: false,
            },
            T0,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        for (id, name, token) in [(host, "web", 1u8), (other, "db", 2)] {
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
        common::proofs_table(&store).await;
        let clock = Arc::new(AtomicI64::new(T0));
        let vault = FakeVault::default();
        vault.put(key, VALUE);
        let w = Self {
            lender: Lender::new(
                store.clone(),
                vault.clone(),
                TestClock(clock.clone()),
                Config::default(),
            ),
            vault,
            clock,
            store,
            host,
            other,
            bot,
            person: PersonId::from_parts(1, [2; 10]).unwrap(),
            key,
            n: 0.into(),
        };
        w.sign_policy(1, true).await;
        w
    }

    fn section(&self, serial: u32, listed: bool) -> Section {
        let mut deliveries = json!({});
        if listed {
            deliveries["site-db"] = json!({
                "key": self.key, "key_name": "db-password", "service": "site.service",
                "to": { "as": "credential", "name": "db_password" }, "restart": false });
        }
        let may: &[&str] = if listed { &["site-db"] } else { &[] };
        serde_json::from_value(json!({
            "host": self.host, "serial": serial, "tasks": {}, "deliveries": deliveries,
            "accounts": { "agent": { "identity": self.bot, "deliveries": may } },
        }))
        .unwrap()
    }

    async fn sign_policy(&self, serial: u32, listed: bool) {
        let section = self.section(serial, listed);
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

    fn doc(&self) -> DeliveryDoc {
        let n = self.n.fetch_add(1, Ordering::SeqCst);
        let found = |path: &str| ServiceFile {
            path: path.into(),
            owner: 0,
            sha256: "ab".repeat(32),
        };
        DeliveryDoc {
            v: DELIVERY_VERSION,
            id: DeliveryId::from_parts(1, [n; 10]).unwrap(),
            host: self.host,
            nonce: "cd".repeat(32),
            account: "agent".into(),
            uid: 1001,
            identity: self.bot,
            serial: 1,
            delivery: "site-db".into(),
            rule: self.section(1, true).deliveries["site-db"].clone(),
            service: ServiceFact {
                user: "www-data".into(),
                uid: 33,
                groups: ["www-data".to_owned()].into(),
                unit: vec![found("/etc/systemd/system/site.service")],
                programs: vec![found("/usr/bin/site")],
                ports: [8080].into(),
            },
            encrypted: true,
            seal_to: "ef".repeat(32),
        }
    }

    async fn ask(&self, doc: &DeliveryDoc) -> Result<DeliveryId, LendError> {
        let ask = DeliveryAsk {
            delivery_doc: doc.text(),
            reason: WHY.into(),
            renews: None,
        };
        Ok(self.lender.delivery_ask(self.host, ask).await?.id)
    }

    async fn asked(&self) -> DeliveryId {
        self.ask(&self.doc()).await.unwrap()
    }

    async fn approve(&self, id: DeliveryId) -> Result<(), LendError> {
        let proof = common::store_proof_as(
            &self.store,
            DELIVERY_APPROVE_ACTION,
            &id.to_string(),
            self.person,
            &[],
            None,
        )
        .await;
        let mut tx = self.store.begin_write().await.unwrap();
        self.lender
            .delivery_approve_in(&mut tx, id, self.person, proof.as_str())
            .await?;
        tx.commit().await.unwrap();
        self.lender.root_decided();
        Ok(())
    }

    /// The key's value is changed, a minute later.
    async fn rotate(&self) {
        self.at(self.clock.load(Ordering::SeqCst) + MIN);
        sqlx::query("UPDATE keys SET rotated_at = ? WHERE id = ?")
            .bind(self.clock.load(Ordering::SeqCst))
            .bind(self.key.to_string())
            .execute(self.store.pool())
            .await
            .unwrap();
        self.clock.fetch_add(1000, Ordering::SeqCst);
    }

    async fn renew(&self, doc: &DeliveryDoc, old: DeliveryId) -> Result<DeliveryId, LendError> {
        let ask = DeliveryAsk {
            delivery_doc: doc.text(),
            reason: String::new(),
            renews: Some(old),
        };
        Ok(self.lender.delivery_ask(self.host, ask).await?.id)
    }

    /// One signature over these documents, for these requests.
    async fn approve_all(
        &self,
        signed: &[&DeliveryDoc],
        ids: &[DeliveryId],
    ) -> Result<(), LendError> {
        let texts: Vec<String> = signed.iter().map(|d| d.text()).collect();
        let list = renewal_list(texts.iter().map(String::as_str));
        let proof = common::store_proof_as(
            &self.store,
            DELIVERY_RENEW_ACTION,
            &self.key.to_string(),
            self.person,
            &[("deliveries", list)],
            None,
        )
        .await;
        let mut tx = self.store.begin_write().await.unwrap();
        let ids = ids.iter().copied().collect();
        self.lender
            .delivery_renew_in(&mut tx, self.key, &ids, self.person, proof.as_str())
            .await?;
        tx.commit().await.unwrap();
        self.lender.root_decided();
        Ok(())
    }

    async fn work(&self) -> Vec<(DeliveryId, DeliveryOrder)> {
        self.lender
            .delivery_work(self.host, Duration::ZERO)
            .await
            .unwrap()
    }

    async fn fetch(&self, id: DeliveryId) -> Result<Delivery, LendError> {
        self.lender.delivery_fetch(self.host, id).await
    }

    async fn written(&self) -> DeliveryId {
        let id = self.asked().await;
        self.approve(id).await.unwrap();
        self.fetch(id).await.unwrap();
        self.report(id, DeliveryReport::Written { restarted: false })
            .await
            .unwrap();
        id
    }

    async fn report(&self, id: DeliveryId, r: DeliveryReport) -> Result<bool, LendError> {
        self.lender.delivery_report(self.host, id, r).await
    }

    async fn order(&self, id: DeliveryId) -> DeliveryOrder {
        self.lender.delivery_order(self.host, id).await.unwrap().1
    }

    async fn state(&self, id: DeliveryId) -> (String, Option<StandingState>, bool) {
        let (r, _) = self.lender.delivery_order(self.host, id).await.unwrap();
        (
            r.state.as_str().to_owned(),
            r.standing.as_ref().map(|s| s.state),
            r.standing.is_some_and(|s| s.stuck),
        )
    }

    async fn events(&self, id: DeliveryId) -> Vec<String> {
        sqlx::query_scalar("SELECT kind FROM events WHERE subject = ? ORDER BY seq")
            .bind(id.to_string())
            .fetch_all(self.store.pool())
            .await
            .unwrap()
    }

    async fn one<T>(&self, sql: &'static str) -> T
    where
        T: Send + Unpin + for<'r> sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
    {
        sqlx::query_scalar(sql)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

fn rule<T: std::fmt::Debug>(r: Result<T, LendError>) -> String {
    match r {
        Err(LendError::RootRefused { rule, .. }) => rule,
        other => panic!("not refused: {other:?}"),
    }
}

fn removed(why: &str) -> DeliveryReport {
    DeliveryReport::Removed { why: why.into() }
}

#[tokio::test]
async fn a_delivery_from_asking_to_take_back() {
    let w = World::new().await;
    let id = w.asked().await;
    assert_eq!(w.order(id).await, DeliveryOrder::Wait);
    // Nobody fetches what nobody approved.
    assert!(matches!(w.fetch(id).await, Err(LendError::RequestDecided)));
    w.approve(id).await.unwrap();
    assert_eq!(w.order(id).await, DeliveryOrder::Fetch);
    // Nothing is made for it yet.
    assert_eq!(w.one::<i64>("SELECT count(*) FROM loans").await, 0);
    assert!(matches!(
        w.lender.delivery_fetch(w.other, id).await,
        Err(LendError::NotFound)
    ));

    let d = w.fetch(id).await.unwrap();
    assert_eq!((d.key, d.kind), (w.key, KeyKind::Password));
    let doc = DeliveryDoc::parse(&d.document).unwrap();
    assert_eq!((doc.id, doc.host), (id, w.host));
    // The token reads that key once.
    assert_eq!(w.vault.read(d.loan_token.expose(), w.key).unwrap(), VALUE);
    assert!(w.vault.read(d.loan_token.expose(), w.key).is_err());
    assert!(matches!(w.fetch(id).await, Err(LendError::RequestDecided)));
    assert_eq!(w.one::<i64>("SELECT count(*) FROM loans").await, 1);
    let loan: (String, i64, i64, i64) =
        sqlx::query_as("SELECT identity_id, duration_secs, max_uses, uses_made FROM loans")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
    assert_eq!(loan, (DELIVERIES_IDENTITY.to_owned(), 120, 1, 1));

    assert_eq!(w.order(id).await, DeliveryOrder::Keep);
    let work = w.lender.delivery_work(w.host, Duration::ZERO).await;
    assert_eq!(work.unwrap(), [(id, DeliveryOrder::Keep)]);
    for _ in 0..2 {
        assert!(
            !w.report(id, DeliveryReport::Written { restarted: true })
                .await
                .unwrap()
        );
    }
    // Someone else read the file: the owner hears of it.
    assert!(
        w.report(id, DeliveryReport::ReadByOther { uid: 1001 })
            .await
            .unwrap()
    );
    w.lender.delivery_take_back(id, w.person).await.unwrap();
    assert!(matches!(
        w.lender.delivery_take_back(id, w.person).await,
        Err(LendError::NotFound)
    ));
    let work = w
        .lender
        .delivery_work(w.host, Duration::from_secs(30))
        .await;
    assert_eq!(work.unwrap(), [(id, DeliveryOrder::Remove)]);
    w.report(id, removed("taken_back")).await.unwrap();
    w.report(id, removed("taken_back")).await.unwrap();
    assert!(matches!(
        w.report(id, DeliveryReport::Stuck).await,
        Err(LendError::RequestDecided)
    ));
    assert!(
        w.lender
            .delivery_work(w.host, Duration::ZERO)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        w.events(id).await,
        [
            "delivery.requested",
            "delivery.approved",
            "delivery.fetched",
            "delivery.written",
            "delivery.read_by_other",
            "delivery.recalled",
            "delivery.removed"
        ]
    );
}

#[tokio::test]
async fn what_the_rules_dont_allow() {
    let w = World::new().await;
    let bad = |f: &dyn Fn(&mut DeliveryDoc)| {
        let mut d = w.doc();
        f(&mut d);
        d
    };
    let no = w.ask(&bad(&|d| d.delivery = "other".into())).await;
    assert_eq!(rule(no), "delivery_not_allowed");
    let no = w
        .ask(&bad(&|d| d.rule.service = "other.service".into()))
        .await;
    assert_eq!(rule(no), "policy_mismatch");
    let no = w.ask(&bad(&|d| d.serial = 2)).await;
    assert_eq!(rule(no), "policy_mismatch");
    let no = w.ask(&bad(&|d| d.service.user = "agent".into())).await;
    assert_eq!(rule(no), "service_is_an_ai");
    // Another account or identity isn't this machine's to speak for, so nothing is stored.
    let stored = "SELECT count(*) FROM delivery_requests";
    let before = w.one::<i64>(stored).await;
    let no = w
        .ask(&bad(&|d| {
            d.identity = IdentityId::from_parts(1, [9; 10]).unwrap()
        }))
        .await;
    assert_eq!(rule(no), "delivery_not_allowed");
    let deliveries = IdentityId::parse(DELIVERIES_IDENTITY).unwrap();
    let no = w.ask(&bad(&|d| d.identity = deliveries)).await;
    assert_eq!(rule(no), "delivery_not_allowed");
    assert_eq!(w.one::<i64>(stored).await, before);
    for d in [
        bad(&|d| d.host = w.other),
        bad(&|d| d.seal_to = "0".repeat(64)),
        bad(&|d| d.v = 2),
    ] {
        assert!(matches!(w.ask(&d).await, Err(LendError::BadInput(_))));
    }
    // The machine refused it by itself.
    let refusal = |rule: &str| DeliveryRefusal {
        id: DeliveryId::from_parts(1, [200; 10]).unwrap(),
        account: "agent".into(),
        delivery: "si\u{202e}te".into(),
        reason: WHY.into(),
        rule: rule.into(),
        renews: None,
    };
    let r = w.lender.delivery_refused(w.host, refusal("No Rule")).await;
    assert!(matches!(r, Err(LendError::BadInput(_))));
    let r = w
        .lender
        .delivery_refused(w.host, refusal("agent_can_change_service"))
        .await;
    assert_eq!(rule(r), "agent_can_change_service");
    let kept =
        "SELECT delivery FROM delivery_requests WHERE refusal_rule = 'agent_can_change_service'";
    assert!(!w.one::<String>(kept).await.contains('\u{202e}'));
}

#[tokio::test]
async fn one_at_a_time_and_only_a_key_that_is_there() {
    let w = World::new().await;
    let first = w.asked().await;
    assert_eq!(rule(w.ask(&w.doc()).await), "already_asked");
    w.approve(first).await.unwrap();
    assert_eq!(rule(w.ask(&w.doc()).await), "already_asked");
    w.fetch(first).await.unwrap();
    assert_eq!(rule(w.ask(&w.doc()).await), "already_asked");
    w.report(first, DeliveryReport::Written { restarted: false })
        .await
        .unwrap();
    // Once it stands, it can be asked for again, such as for a key that was changed.
    let second = w.asked().await;
    sqlx::query("UPDATE keys SET canary = 1")
        .execute(w.store.pool())
        .await
        .unwrap();
    assert!(matches!(
        w.approve(second).await,
        Err(LendError::TermsChanged)
    ));
    sqlx::query("UPDATE keys SET canary = 0")
        .execute(w.store.pool())
        .await
        .unwrap();
    w.approve(second).await.unwrap();
    sqlx::query("UPDATE keys SET deleted_at = 5")
        .execute(w.store.pool())
        .await
        .unwrap();
    assert!(matches!(
        w.fetch(second).await,
        Err(LendError::TermsChanged)
    ));
    w.report(second, removed("fetch_failed")).await.unwrap();
    assert_eq!(rule(w.ask(&w.doc()).await), "key_gone");
}

#[tokio::test]
async fn new_rules_need_a_new_request() {
    let w = World::new().await;
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    w.sign_policy(2, false).await;
    assert!(matches!(w.fetch(id).await, Err(LendError::TermsChanged)));
    // It wasn't used up, and nothing was made for it.
    assert_eq!(w.state(id).await, ("approved".into(), None, false));
    assert_eq!(w.one::<i64>("SELECT count(*) FROM loans").await, 0);
}

#[tokio::test]
async fn a_failed_fetch_is_not_tried_again() {
    let w = World::new().await;
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    w.vault.lose_next_mint();
    assert!(matches!(w.fetch(id).await, Err(LendError::Vault(_))));
    assert!(matches!(w.fetch(id).await, Err(LendError::RequestDecided)));
    assert_eq!(
        w.one::<i64>("SELECT count(*) FROM loans WHERE state <> 'ended'")
            .await,
        0
    );
    // The machine never says what came of it, so the owner is told.
    w.at(T0 + 11 * MIN);
    w.lender.sweep().await.unwrap();
    assert_eq!(
        w.state(id).await,
        ("approved".into(), Some(StandingState::Fetched), true)
    );
    w.report(id, removed("fetch_failed")).await.unwrap();
    assert_eq!(
        w.state(id).await,
        ("approved".into(), Some(StandingState::Removed), false)
    );
}

#[tokio::test]
async fn the_loan_ends_by_itself_once_the_read_is_over() {
    let w = World::new().await;
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    let d = w.fetch(id).await.unwrap();
    let open = "SELECT count(*) FROM loans WHERE state <> 'ended'";
    w.lender.sweep().await.unwrap();
    // The broker may still be reading.
    assert_eq!(w.one::<i64>(open).await, 1);
    assert_eq!(w.vault.read(d.loan_token.expose(), w.key).unwrap(), VALUE);
    w.at(T0 + 61_000);
    w.lender.sweep().await.unwrap();
    assert_eq!(w.one::<i64>(open).await, 0);
    assert_eq!(
        w.one::<i64>("SELECT count(*) FROM revocations WHERE done_at IS NULL")
            .await,
        0
    );
}

#[tokio::test]
async fn nobody_can_be_the_one_that_holds_the_loan() {
    let w = World::new().await;
    let id = w.asked().await;
    w.approve(id).await.unwrap();
    // The token is still good while all of this is tried.
    let d = w.fetch(id).await.unwrap();
    let loan = w.one::<String>("SELECT id FROM loans").await;
    let holder = IdentityId::parse(DELIVERIES_IDENTITY).unwrap();
    let host = Host::parse("forge.example").unwrap().to_string();
    for who in [w.bot, holder] {
        let ask = BrokerAsk {
            loan: &loan,
            host: &host,
            method: "GET",
            path: "/",
            query: None,
        };
        let r = w.lender.broker_begin(who, ask).await;
        assert!(
            matches!(r, Err(LendError::NoUsableLoan | LendError::NotFound)),
            "{r:?}"
        );
    }
    for sql in [
        "INSERT INTO identity_tokens (id, identity_id, token_hash, issued_at, issued_by, expires_at, bound_to, bound_at)
         VALUES ('t_01jfz8x4tq0000000000000001', 'i_00000000000000000000000000', zeroblob(32), 1,
                 'p_01jfz8x4tq0000000000000001', 2, '10.0.0.1', 1)",
        "UPDATE identities SET paused_at = 1, paused_reason = 'x' WHERE id = 'i_00000000000000000000000000'",
        "UPDATE identities SET name = 'x' WHERE id = 'i_00000000000000000000000000'",
        // Without a delivery, for another key, for longer, and for an identity that has a token.
        "INSERT INTO requests (id, identity_id, asks, key_ref, key_id, requested_secs, requested_uses, reason, created_at)
         SELECT 'r_01jfz8x4tq0000000000000001', identity_id, asks, key_ref, key_id, 60, 1, reason, created_at FROM requests",
        "INSERT INTO requests (id, identity_id, asks, key_ref, key_id, requested_secs, requested_uses, reason, created_at, delivery_id)
         SELECT 'r_01jfz8x4tq0000000000000001', (SELECT id FROM identities WHERE name = 'bot'), asks, key_ref, key_id, 60, 1, reason, created_at,
                delivery_id FROM requests",
        // A second one for the same delivery.
        "INSERT INTO requests (id, identity_id, asks, key_ref, key_id, requested_secs, requested_uses, reason, created_at, delivery_id)
         SELECT 'r_01jfz8x4tq0000000000000001', identity_id, asks, key_ref, key_id, 60, 1, reason, created_at, delivery_id
           FROM requests",
        "UPDATE requests SET delivery_id = NULL",
    ] {
        assert!(
            sqlx::query(sql).execute(w.store.pool()).await.is_err(),
            "{sql}"
        );
    }
    assert_eq!(w.vault.read(d.loan_token.expose(), w.key).unwrap(), VALUE);
}

#[tokio::test]
async fn a_pause_or_a_stop_of_everything_removes_it() {
    let w = World::new().await;
    let id = w.written().await;
    let by = Actor::Person(w.person);
    w.lender.pause_identity(w.bot, by, "not now").await.unwrap();
    assert_eq!(w.order(id).await, DeliveryOrder::Remove);
    assert!(matches!(
        w.ask(&w.doc()).await,
        Err(LendError::IdentityPaused { .. })
    ));

    // Paused on its page while a value is on its way: the loan that carries it ends as well.
    let w = World::new().await;
    let stands = w.written().await;
    let coming = w.asked().await;
    w.approve(coming).await.unwrap();
    w.fetch(coming).await.unwrap();
    let live = "SELECT count(*) FROM loans WHERE state <> 'ended'";
    assert!(w.one::<i64>(live).await > 0);
    w.lender.shut_down_one(w.bot, w.person).await.unwrap();
    assert_eq!(w.one::<i64>(live).await, 0);
    assert_eq!(w.order(stands).await, DeliveryOrder::Remove);
    assert_eq!(w.order(coming).await, DeliveryOrder::Remove);

    let w = World::new().await;
    let stands = w.written().await;
    let waits = w.asked().await;
    w.lender.shut_down(by).await.unwrap();
    assert_eq!(w.order(stands).await, DeliveryOrder::Remove);
    assert_eq!(w.state(waits).await.0, "expired");
    w.report(stands, removed("taken_back")).await.unwrap();
    // The holder of the loans isn't an AI, and deliveries work again after the owner lets them.
    let paused = "SELECT count(*) FROM identities WHERE paused_at IS NOT NULL";
    assert_eq!(w.one::<i64>(paused).await, 1);
    w.vault.unseal();
    w.lender.reopen(w.person).await.unwrap();
    w.lender.resume_identity(w.bot, w.person).await.unwrap();
    w.written().await;
}

#[tokio::test]
async fn nobody_answers_or_the_ai_gives_up() {
    let w = World::new().await;
    let id = w.asked().await;
    assert!(matches!(
        w.lender.delivery_cancel(w.other, id).await,
        Err(LendError::NotFound)
    ));
    w.lender.delivery_cancel(w.host, id).await.unwrap();
    assert_eq!(w.order(id).await, DeliveryOrder::Remove);
    let waits = w.asked().await;
    w.at(T0 + ROOT_TTL_MS + 1);
    assert!(matches!(
        w.approve(waits).await,
        Err(LendError::RequestDecided)
    ));
    w.lender.sweep().await.unwrap();
    assert_eq!(w.state(waits).await.0, "expired");
    w.at(T0);
    let late = w.asked().await;
    w.approve(late).await.unwrap();
    w.at(T0 + ROOT_TTL_MS + 1);
    assert_eq!(w.order(late).await, DeliveryOrder::Remove);
    assert!(matches!(
        w.fetch(late).await,
        Err(LendError::RequestDecided)
    ));
    w.lender.sweep().await.unwrap();
    assert_eq!(w.events(late).await.last().unwrap(), "delivery.recalled");
}

#[tokio::test]
async fn declines_and_floods_pause_the_ai() {
    let w = World::new().await;
    let id = w.asked().await;
    w.lender.delivery_decline(id, w.person).await.unwrap();
    assert!(matches!(
        w.lender.delivery_decline(id, w.person).await,
        Err(LendError::RequestDecided)
    ));
    let streak = Config::default().decline_streak;
    for _ in 1..streak {
        let id = w.asked().await;
        w.lender.delivery_decline(id, w.person).await.unwrap();
    }
    assert!(matches!(
        w.ask(&w.doc()).await,
        Err(LendError::IdentityPaused { .. })
    ));

    let w = World::new().await;
    let mut last = Ok(());
    for _ in 0..=Config::default().flood_requests {
        last = w.ask(&w.doc()).await.map(|_| ());
    }
    assert!(
        matches!(last, Err(LendError::IdentityPaused { .. })),
        "{last:?}"
    );
}

#[tokio::test]
async fn a_changed_key_is_delivered_again_with_one_signature() {
    let w = World::new().await;
    w.at(T0 + MIN);
    let old = w.written().await;
    // The machine has read it, so the key isn't out and can be changed.
    let out = "SELECT count(*) FROM loans WHERE state <> 'ended'";
    assert_eq!(w.one::<i64>(out).await, 0);
    let renew_ask = async || w.lender.delivery_renew_ask(w.key, w.person).await.unwrap();
    // The value is the newest, and nobody asked, so a machine can't say that the owner did.
    assert_eq!(renew_ask().await, 0);
    let r = w.renew(&w.doc(), old).await;
    assert!(matches!(r, Err(LendError::BadInput(_))));

    w.rotate().await;
    let r = w.renew(&w.doc(), old).await;
    assert!(matches!(r, Err(LendError::BadInput(_))));
    assert_eq!(renew_ask().await, 1);
    assert_eq!(w.work().await, [(old, DeliveryOrder::Renew)]);
    let doc = w.doc();
    let new = w.renew(&doc, old).await.unwrap();
    // It is asked for once, and the old value stands meanwhile.
    assert_eq!(w.work().await, [(old, DeliveryOrder::Keep)]);
    assert_eq!(renew_ask().await, 0);
    let (view, _) = w.lender.delivery_order(w.host, new).await.unwrap();
    assert!(view.renews == Some(old) && view.reason.contains("its owner"));

    // The card for an AI's request doesn't approve it, and a signature over something else does neither.
    assert!(matches!(w.approve(new).await, Err(LendError::NotFound)));
    let other = w.doc();
    for signed in [&[&other][..], &[&doc, &other]] {
        let r = w.approve_all(signed, &[new]).await;
        assert!(matches!(r, Err(LendError::TermsChanged)));
    }
    assert!(matches!(
        w.approve_all(&[&doc], &[new, old]).await,
        Err(LendError::RequestDecided)
    ));
    w.approve_all(&[&doc], &[new]).await.unwrap();
    w.fetch(new).await.unwrap();
    w.report(new, DeliveryReport::Written { restarted: false })
        .await
        .unwrap();
    w.report(old, removed("replaced")).await.unwrap();
    assert_eq!(w.work().await, [(new, DeliveryOrder::Keep)]);
    assert_eq!(renew_ask().await, 0);
    assert_eq!(
        w.events(old).await.last().map(String::as_str),
        Some("delivery.removed")
    );
    assert!(
        w.events(old)
            .await
            .contains(&"delivery.renew_asked".to_owned())
    );
}

#[tokio::test]
async fn one_signature_for_many_gives_each_its_own_proof() {
    let w = World::new().await;
    // Two rules, one after the other, so that both stand.
    let mut two = w.section(2, true);
    let mut second = two.deliveries["site-db"].clone();
    second.service = "shop.service".into();
    two.deliveries.insert("shop-db".into(), second.clone());
    let may = &mut two.accounts.get_mut("agent").unwrap().deliveries;
    may.insert("shop-db".into());
    two.check().unwrap();
    for (sql, text) in [
        (
            "INSERT INTO root_policies (serial, set_by, proof_id, created_at) VALUES (2, ?, 'policy-2', 1)",
            w.person.to_string(),
        ),
        (
            "INSERT INTO root_policy_sections (serial, host_id, section, sha256) SELECT 2, host_id, ?, zeroblob(32) FROM root_policy_sections",
            two.text(),
        ),
    ] {
        sqlx::query(sql)
            .bind(text)
            .execute(w.store.pool())
            .await
            .unwrap();
    }
    let doc = |shop: bool| {
        let mut d = w.doc();
        d.serial = 2;
        if shop {
            d.delivery = "shop-db".into();
            d.rule = second.clone();
        }
        d
    };
    let mut old = Vec::new();
    for shop in [false, true] {
        let id = w.ask(&doc(shop)).await.unwrap();
        w.approve(id).await.unwrap();
        w.fetch(id).await.unwrap();
        w.report(id, DeliveryReport::Written { restarted: false })
            .await
            .unwrap();
        old.push(id);
    }
    w.rotate().await;
    assert_eq!(
        w.lender.delivery_renew_ask(w.key, w.person).await.unwrap(),
        2
    );
    // One can't take the other's place.
    let r = w.renew(&doc(false), old[1]).await;
    assert!(r.is_err());
    let docs = [doc(false), doc(true)];
    let mut new = Vec::new();
    for (d, old) in docs.iter().zip(&old) {
        new.push(w.renew(d, *old).await.unwrap());
    }
    w.approve_all(&[&docs[0], &docs[1]], &new).await.unwrap();
    let proofs: Vec<(String, String)> = sqlx::query_as(
        "SELECT p.id, p.terms_text FROM delivery_requests r JOIN step_up_proofs p ON p.id = r.proof_id
          WHERE r.renews IS NOT NULL ORDER BY p.id",
    )
    .fetch_all(w.store.pool())
    .await
    .unwrap();
    assert_eq!(proofs.len(), 2);
    assert!(proofs[0].0 != proofs[1].0 && proofs[0].1 == proofs[1].1);
    for id in new {
        assert_eq!(w.order(id).await, DeliveryOrder::Fetch);
    }
}

#[tokio::test]
async fn delivering_again_says_nothing_about_the_ai_and_does_not_wait_for_ever() {
    let w = World::new().await;
    let old = w.written().await;
    w.rotate().await;
    let ask = async || {
        w.clock.fetch_add(1000, Ordering::SeqCst);
        w.lender.delivery_renew_ask(w.key, w.person).await.unwrap()
    };
    for _ in 0..=Config::default().flood_requests + Config::default().decline_streak {
        assert_eq!(ask().await, 1);
        let new = w.renew(&w.doc(), old).await.unwrap();
        w.lender.delivery_decline(new, w.person).await.unwrap();
    }
    assert_eq!(
        w.one::<i64>("SELECT count(*) FROM identities WHERE paused_at IS NOT NULL")
            .await,
        0
    );
    // The machine refused, and the owner sees why. It isn't asked again and again.
    ask().await;
    let refusal = DeliveryRefusal {
        id: w.doc().id,
        account: "agent".into(),
        delivery: "site-db".into(),
        reason: String::new(),
        rule: "user_is_shared".into(),
        renews: Some(old),
    };
    let r = w.lender.delivery_refused(w.host, refusal).await;
    assert_eq!(rule(r), "user_is_shared");
    assert_eq!(w.work().await, [(old, DeliveryOrder::Keep)]);
    // A machine that was off doesn't come with it when nobody expects it any more.
    ask().await;
    assert_eq!(w.work().await, [(old, DeliveryOrder::Renew)]);
    w.at(w.clock.load(Ordering::SeqCst) + ROOT_TTL_MS);
    assert_eq!(w.work().await, [(old, DeliveryOrder::Keep)]);
    assert!(w.renew(&w.doc(), old).await.is_err());
    // Nor does one that was taken back meanwhile.
    ask().await;
    w.lender.delivery_take_back(old, w.person).await.unwrap();
    assert_eq!(w.work().await, [(old, DeliveryOrder::Remove)]);
    assert!(w.renew(&w.doc(), old).await.is_err());
}
