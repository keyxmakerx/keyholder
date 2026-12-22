//! Agent tokens: expiry, the machine they are bound to, replacing, revoking, and what is noted
//! when one is used from somewhere else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use kh_core::ceiling::Ceiling;
use kh_core::id::{IdentityId, PersonId};
use kh_core::net::Net;
use kh_lend::tokens::{self, CLAIM_MS, EXPIRY_WARNING_MS};
use kh_lend::{AuthOutcome, Caller, Clock, Config, LendError, Lender, TokenTerms};
use kh_store::{Store, rows};
use kh_testkit::FakeVault;

const T0: i64 = 1_766_160_000_000;
const DAY: i64 = 86_400_000;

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
    bot: IdentityId,
    person: PersonId,
}

impl World {
    async fn new() -> Self {
        let store = Store::open_in_memory().await.unwrap();
        let bot = IdentityId::from_parts(1, [1; 10]).unwrap();
        let mut tx = store.begin_write().await.unwrap();
        rows::insert_identity(tx.conn(), bot, "CI bot", &Ceiling::closed(), T0)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let clock = Arc::new(AtomicI64::new(T0));
        Self {
            lender: Lender::new(
                store.clone(),
                FakeVault::default(),
                TestClock(clock.clone()),
                Config::default(),
            ),
            clock,
            store,
            bot,
            person: PersonId::from_parts(1, [2; 10]).unwrap(),
        }
    }

    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn at(&self, ms: i64) {
        self.clock.store(ms, Ordering::SeqCst);
    }

    async fn try_issue(&self, days: u32, machine: Option<&str>) -> Result<String, LendError> {
        let terms = TokenTerms {
            days,
            machine: machine.map(|m| Net::parse(m).unwrap()),
        };
        let mut tx = self.store.begin_write().await.unwrap();
        let t =
            tokens::issue_token_in(&mut tx, self.bot, self.person, terms, None, self.now()).await?;
        tx.commit().await.unwrap();
        Ok(t.to_string())
    }

    async fn issue(&self, days: u32, machine: Option<&str>) -> String {
        self.try_issue(days, machine).await.unwrap()
    }

    async fn call(&self, token: &str, ip: &str) -> AuthOutcome {
        self.call_as(token, ip, true).await
    }

    async fn call_as(&self, token: &str, ip: &str, known: bool) -> AuthOutcome {
        let ip: IpAddr = ip.parse().unwrap();
        self.lender
            .authenticate(token, Caller { ip, known })
            .await
            .unwrap()
    }

    fn agent(&self) -> AuthOutcome {
        AuthOutcome::Agent(self.bot)
    }

    fn wrong(&self, first: bool) -> AuthOutcome {
        AuthOutcome::WrongMachine {
            identity: self.bot,
            name: "CI bot".into(),
            first,
        }
    }

    async fn events(&self, kind: &str) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn a_token_binds_to_the_first_machine_that_uses_it() {
    let w = World::new().await;
    let t = w.issue(30, None).await;
    assert_eq!(w.call(&t, "10.0.0.5").await, w.agent());
    assert_eq!(w.call(&t, "::ffff:10.0.0.5").await, w.agent());
    assert_eq!(w.call(&t, "10.0.0.6").await, w.wrong(true));
    assert_eq!(w.events("token.bound").await, 1);
    let who = w.lender.whoami(w.bot).await.unwrap().token.unwrap();
    assert_eq!(who.bound_to.as_deref(), Some("10.0.0.5"));
    assert_eq!(who.expires_ms, T0 + 30 * DAY);
}

#[tokio::test]
async fn a_token_for_a_named_machine_never_works_elsewhere() {
    let w = World::new().await;
    let t = w.issue(30, Some("10.0.0.5")).await;
    assert_eq!(w.call(&t, "10.0.0.6").await, w.wrong(true));
    assert_eq!(w.call(&t, "10.0.0.5").await, w.agent());
    assert_eq!(w.events("token.bound").await, 0);
    let t = w.issue(30, Some("fd00:1:2:3::/64")).await;
    assert_eq!(w.call(&t, "fd00:1:2:3:aa::9").await, w.agent());
    assert_eq!(w.call(&t, "fd00:1:2:4::9").await, w.wrong(true));
}

#[tokio::test]
async fn a_token_expires() {
    let w = World::new().await;
    let t = w.issue(1, Some("10.0.0.5")).await;
    w.at(T0 + DAY - 1);
    assert_eq!(w.call(&t, "10.0.0.5").await, w.agent());
    w.at(T0 + DAY);
    assert_eq!(w.call(&t, "10.0.0.5").await, AuthOutcome::Expired);
}

#[tokio::test]
async fn an_unused_token_dies_within_the_hour() {
    let w = World::new().await;
    let t = w.issue(30, None).await;
    w.at(T0 + CLAIM_MS);
    assert_eq!(w.call(&t, "10.0.0.5").await, AuthOutcome::Expired);
    assert_eq!(w.events("token.bound").await, 0);
}

#[tokio::test]
async fn an_unknown_proxy_cannot_bind_a_token() {
    let w = World::new().await;
    let t = w.issue(30, None).await;
    assert_eq!(
        w.call_as(&t, "10.0.0.1", false).await,
        AuthOutcome::MachineUnknown
    );
    // It is still free for the real machine.
    assert_eq!(w.call(&t, "10.0.0.5").await, w.agent());
}

#[tokio::test]
async fn replacing_and_revoking_end_a_token_at_once() {
    let w = World::new().await;
    let a = w.issue(30, Some("10.0.0.5")).await;
    let b = w.issue(30, Some("10.0.0.5")).await;
    assert_eq!(w.call(&a, "10.0.0.5").await, AuthOutcome::Unknown);
    assert_eq!(w.call(&b, "10.0.0.5").await, w.agent());

    let mut tx = w.store.begin_write().await.unwrap();
    assert!(
        tokens::revoke_token_in(&mut tx, w.bot, w.person, w.now())
            .await
            .unwrap()
    );
    assert!(
        !tokens::revoke_token_in(&mut tx, w.bot, w.person, w.now())
            .await
            .unwrap()
    );
    tx.commit().await.unwrap();
    assert_eq!(w.call(&b, "10.0.0.5").await, AuthOutcome::Unknown);
    assert_eq!(w.events("token.issued").await, 2);
    assert_eq!(w.events("token.revoked").await, 1);
    assert!(w.lender.whoami(w.bot).await.unwrap().token.is_none());
    w.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn a_flood_from_elsewhere_makes_one_event_an_address() {
    let w = World::new().await;
    let t = w.issue(30, Some("10.0.0.5")).await;
    assert_eq!(w.call(&t, "10.0.0.6").await, w.wrong(true));
    for _ in 0..20 {
        assert_eq!(w.call(&t, "10.0.0.6").await, w.wrong(false));
    }
    let tries: i64 = sqlx::query_scalar("SELECT tries FROM identity_token_refusals")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(tries, 21);
    // One attacker with many addresses is capped too.
    for n in 0..100 {
        w.call(&t, &format!("10.0.1.{n}")).await;
    }
    assert_eq!(w.events("token.refused").await, 50);
}

#[tokio::test]
async fn bad_terms_and_bad_tokens_are_refused() {
    let w = World::new().await;
    for (days, machine) in [
        (0, None),
        (91, None),
        (30, Some("10.0.0.0/24")),
        (30, Some("0.0.0.0")),
    ] {
        assert!(matches!(
            w.try_issue(days, machine).await,
            Err(LendError::BadInput(_))
        ));
    }
    let t = w.issue(30, None).await;
    let long = format!("{t}{}", "a".repeat(200));
    for bad in ["", "nope", "kh_other", &long, &t[3..]] {
        assert_eq!(w.call(bad, "10.0.0.5").await, AuthOutcome::Unknown);
    }
}

#[tokio::test]
async fn the_owner_is_told_once_a_week_before() {
    let w = World::new().await;
    let t = w.issue(30, None).await;
    w.call(&t, "10.0.0.5").await;
    let expires = T0 + 30 * DAY;
    let take = |now| tokens::take_expiring(&w.store, now);
    assert!(
        take(expires - EXPIRY_WARNING_MS - 1)
            .await
            .unwrap()
            .is_empty()
    );
    let got = take(expires - EXPIRY_WARNING_MS).await.unwrap();
    assert_eq!((got.len(), got[0].name.as_str()), (1, "CI bot"));
    assert!(take(expires - DAY).await.unwrap().is_empty());
    assert_eq!(w.events("token.expiring").await, 1);

    // A token that was short on purpose is not worth an alert.
    w.issue(7, Some("10.0.0.5")).await;
    assert!(take(T0 + 6 * DAY).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_schema_refuses_to_loosen_a_token() {
    let w = World::new().await;
    w.issue(30, Some("10.0.0.5")).await;
    for sql in [
        "UPDATE identity_tokens SET expires_at = expires_at + 1",
        "UPDATE identity_tokens SET bound_to = '10.0.0.6'",
        "UPDATE identity_tokens SET bound_to = NULL, bound_at = NULL",
        "DELETE FROM identity_tokens",
        "UPDATE identities SET token_hash = zeroblob(32)",
    ] {
        assert!(
            sqlx::query(sql).execute(w.store.pool()).await.is_err(),
            "{sql}"
        );
    }
}
