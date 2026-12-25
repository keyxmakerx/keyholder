//! The schema's triggers and constraints, tried directly.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::broker::{Access, Attach, Destination, Host};
use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId, RequestId, UseId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, LoanState, RequestState, Terms};
use kh_core::text::{AiText, TextField};
use kh_store::rows::{self, NewKey, NewLoan, NewRequest, RequestAsk, RequestEnd};
use kh_store::{Store, StoreError};
use sqlx::sqlite::SqliteConnection;
use std::sync::atomic::{AtomicU8, Ordering};

const T0: i64 = 1_766_160_000_000;

static N: AtomicU8 = AtomicU8::new(1);
fn rnd() -> [u8; 10] {
    [N.fetch_add(1, Ordering::Relaxed); 10]
}

fn reason() -> AiText {
    AiText::new(TextField::Reason, "deploy the staging site after the fix").unwrap()
}

fn refused(r: Result<impl std::fmt::Debug, StoreError>, needle: &str) {
    match r {
        Err(e) => {
            let msg = e.to_string();
            assert!(msg.contains(needle), "expected {needle:?}, got {msg:?}");
        }
        Ok(v) => panic!("expected a refusal containing {needle:?}, got Ok({v:?})"),
    }
}

async fn exec(conn: &mut SqliteConnection, sql: &'static str) -> Result<u64, StoreError> {
    Ok(sqlx::query(sql).execute(conn).await?.rows_affected())
}

struct World {
    store: Store,
    identity: IdentityId,
    key: KeyId,
    person: PersonId,
}

async fn world() -> World {
    let store = Store::open_in_memory().await.unwrap();
    let identity = IdentityId::from_parts(1, rnd()).unwrap();
    let key = KeyId::from_parts(1, rnd()).unwrap();
    let folder = FolderId::from_parts(1, rnd()).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_folder(tx.conn(), folder, "staging", T0)
        .await
        .unwrap();
    rows::insert_identity(tx.conn(), identity, "CI bot", &Ceiling::closed(), T0)
        .await
        .unwrap();
    rows::insert_key(
        tx.conn(),
        &NewKey {
            id: key,
            name: "forgejo deploy token",
            folder: Some(folder),
            kind: KeyKind::Token,
            tier: ExposureTier::Exposed,
            description: "",
            admin: false,
            canary: false,
        },
        T0,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    World {
        store,
        identity,
        key,
        person: PersonId::from_parts(1, rnd()).unwrap(),
    }
}

impl World {
    async fn pending(&self, terms: Terms) -> RequestId {
        let id = RequestId::from_parts(2, rnd()).unwrap();
        let mut tx = self.store.begin_write().await.unwrap();
        rows::insert_request(
            tx.conn(),
            &NewRequest {
                id,
                identity: self.identity,
                ask: RequestAsk::Existing {
                    key_ref: AiText::new(TextField::KeyRef, "forgejo deploy token").unwrap(),
                    key: Some(self.key),
                },
                terms,
                reason: reason(),
                refused: None,
            },
            T0,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn approved(&self, terms: Terms) -> RequestId {
        let id = self.pending(terms).await;
        let mut tx = self.store.begin_write().await.unwrap();
        rows::approve_request(tx.conn(), id, self.person, terms, None, T0 + 1)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn active_loan(&self, terms: Terms) -> LoanId {
        let request = self.approved(terms).await;
        let id = LoanId::from_parts(3, rnd()).unwrap();
        let mut tx = self.store.begin_write().await.unwrap();
        rows::insert_loan(
            tx.conn(),
            &NewLoan {
                id,
                request,
                identity: self.identity,
                key: self.key,
                tier: ExposureTier::Exposed,
                terms,
                destination: None,
            },
            T0 + 2,
        )
        .await
        .unwrap();
        rows::activate_loan(tx.conn(), id, &format!("acc-{id}"))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        id
    }

    async fn use_loan(&self, loan: LoanId, n: u32, at: i64) -> Result<(), StoreError> {
        let mut tx = self.store.begin_write().await?;
        rows::record_use(
            tx.conn(),
            UseId::from_parts(4, rnd()).unwrap(),
            loan,
            n,
            &reason(),
            None,
            at,
        )
        .await?;
        tx.commit().await
    }

    async fn uses_made(&self, loan: LoanId) -> i64 {
        sqlx::query_scalar("SELECT uses_made FROM loans WHERE id = ?")
            .bind(loan.to_string())
            .fetch_one(self.store.pool())
            .await
            .unwrap()
    }
}

fn terms(secs: u32, uses: u32) -> Terms {
    Terms::new(secs, uses).unwrap()
}

#[tokio::test]
async fn schema_enums_match_kh_core() {
    let w = world().await;
    let mut tx = w.store.begin_write().await.unwrap();
    for (i, kind) in KeyKind::ALL.iter().enumerate() {
        for tier in ExposureTier::ALL {
            let id = KeyId::from_parts(9, rnd()).unwrap();
            let name = format!("{kind}-{tier}-{i}");
            rows::insert_key(
                tx.conn(),
                &NewKey {
                    id,
                    name: &name,
                    folder: None,
                    kind: *kind,
                    tier: *tier,
                    description: "",
                    admin: false,
                    canary: false,
                },
                T0,
            )
            .await
            .unwrap();
        }
    }
    // The CHECK lists name exactly these strings: every other value is refused.
    refused(
        exec(
            tx.conn(),
            "INSERT INTO keys (id, name, kind, tier, created_at)
             VALUES ('k_01jfz8x4tq0000000000000001', 'x', 'pgp', 'exposed', 0)",
        )
        .await,
        "CHECK constraint failed",
    );
    refused(
        exec(
            tx.conn(),
            "INSERT INTO keys (id, name, kind, tier, created_at)
             VALUES ('k_01jfz8x4tq0000000000000001', 'x', 'token', 'Exposed', 0)",
        )
        .await,
        "CHECK constraint failed",
    );
    tx.rollback().await.unwrap();

    // Every state and end reason the schema lists is one kh-core knows, and back.
    let sql: String = sqlx::query_scalar("SELECT sql FROM sqlite_schema WHERE name = 'requests'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    for s in RequestState::ALL {
        assert!(sql.contains(&format!("'{s}'")), "{s}");
    }
    let sql: String = sqlx::query_scalar("SELECT sql FROM sqlite_schema WHERE name = 'loans'")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    for s in LoanState::ALL {
        assert!(sql.contains(&format!("'{s}'")), "{s}");
    }
    for s in LoanEnd::ALL {
        assert!(sql.contains(&format!("'{s}'")), "{s}");
    }
}

#[tokio::test]
async fn ids_must_be_canonical() {
    let w = world().await;
    let mut tx = w.store.begin_write().await.unwrap();
    for sql in [
        // upper case: OpenBao aliases are case-insensitive
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('k_01JFZ8X4TQ0000000000000001', 'a', 'token', 'exposed', 0)",
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('k_01jfz8x4tq000000000000000*', 'b', 'token', 'exposed', 0)",
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('k_01jfz8x4tq00000000000000/1', 'c', 'token', 'exposed', 0)",
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('k_81jfz8x4tq0000000000000001', 'd', 'token', 'exposed', 0)",
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('k_01jfz8x4tq000000000000000u', 'e', 'token', 'exposed', 0)",
        "INSERT INTO keys (id, name, kind, tier, created_at)
         VALUES ('i_01jfz8x4tq0000000000000001', 'f', 'token', 'exposed', 0)",
    ] {
        refused(exec(tx.conn(), sql).await, "CHECK constraint failed");
    }
}

#[tokio::test]
async fn keys_keep_their_id_and_are_never_deleted() {
    let w = world().await;
    let mut tx = w.store.begin_write().await.unwrap();
    refused(
        exec(
            tx.conn(),
            "UPDATE keys SET id = 'k_01jfz8x4tq0000000000000009'",
        )
        .await,
        "a key id never changes",
    );
    refused(
        exec(tx.conn(), "DELETE FROM keys").await,
        "deleted by setting deleted_at",
    );
    exec(tx.conn(), "UPDATE keys SET deleted_at = 5")
        .await
        .unwrap();
    refused(
        exec(tx.conn(), "UPDATE keys SET deleted_at = NULL").await,
        "a deleted key cannot change",
    );
    refused(
        exec(tx.conn(), "DELETE FROM identities").await,
        "never deleted",
    );
}

#[tokio::test]
async fn decided_requests_never_change() {
    let w = world().await;
    let id = w.approved(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    for sql in [
        "UPDATE requests SET state = 'pending', decided_at = NULL, decided_by = NULL,
             approved_secs = NULL, approved_uses = NULL",
        "UPDATE requests SET approved_uses = 1",
        "UPDATE requests SET decision_note = 'later'",
        "UPDATE requests SET decided_at = decided_at",
    ] {
        refused(
            exec(tx.conn(), sql).await,
            "a decided request cannot change",
        );
    }
    refused(
        exec(tx.conn(), "DELETE FROM requests").await,
        "requests are never deleted",
    );
    drop(tx);
    // A second decision is refused by the helper too.
    let mut tx = w.store.begin_write().await.unwrap();
    let again = rows::end_request(tx.conn(), id, RequestEnd::Cancelled, T0 + 5).await;
    assert!(matches!(again, Err(StoreError::NotPending)), "{again:?}");
}

#[tokio::test]
async fn pending_requests_keep_what_they_asked() {
    let w = world().await;
    let _ = w.pending(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    for sql in [
        "UPDATE requests SET reason = 'a better sounding reason now'",
        "UPDATE requests SET requested_uses = 1",
        "UPDATE requests SET requested_secs = 7200",
        "UPDATE requests SET identity_id = 'i_01jfz8x4tq0000000000000009'",
    ] {
        refused(
            exec(tx.conn(), sql).await,
            "what a request asked for cannot change",
        );
    }
    refused(
        exec(tx.conn(), "UPDATE requests SET key_id = NULL").await,
        "the key of a request cannot change",
    );
}

#[tokio::test]
async fn approvals_stay_within_the_request() {
    let w = world().await;
    let id = w.pending(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let r = rows::approve_request(tx.conn(), id, w.person, terms(3601, 3), None, T0 + 1).await;
    refused(r, "CHECK constraint failed");
    let r = rows::approve_request(tx.conn(), id, w.person, terms(3600, 4), None, T0 + 1).await;
    refused(r, "CHECK constraint failed");
    rows::approve_request(tx.conn(), id, w.person, terms(60, 1), None, T0 + 1)
        .await
        .unwrap();
}

#[tokio::test]
async fn requests_start_pending_or_refused() {
    let w = world().await;
    let mut tx = w.store.begin_write().await.unwrap();
    refused(
        exec(
            tx.conn(),
            "INSERT INTO requests (id, identity_id, asks, key_ref, requested_secs, requested_uses,
                 reason, state, created_at, decided_at, decided_by, approved_secs, approved_uses,
                 key_id)
             SELECT 'r_01jfz8x4tq0000000000000001', id, 'existing', 'x', 60, 1,
                 'a reason long enough to pass', 'approved', 0, 0,
                 'p_01jfz8x4tq0000000000000001', 60, 1, (SELECT id FROM keys)
             FROM identities WHERE id <> 'i_00000000000000000000000000'",
        )
        .await,
        "a request starts pending or refused",
    );
    // A refused request is stored, with its rule, and is final at once.
    let id = RequestId::from_parts(5, rnd()).unwrap();
    rows::insert_request(
        tx.conn(),
        &NewRequest {
            id,
            identity: w.identity,
            ask: RequestAsk::Existing {
                key_ref: AiText::new(TextField::KeyRef, "prod database").unwrap(),
                key: None,
            },
            terms: terms(60, 1),
            reason: reason(),
            refused: Some("key_not_allowed"),
        },
        T0,
    )
    .await
    .unwrap();
    refused(
        rows::approve_request(tx.conn(), id, w.person, terms(60, 1), None, T0).await,
        "",
    );
}

#[tokio::test]
async fn loans_come_only_from_approved_requests() {
    let w = world().await;
    let pending = w.pending(terms(3600, 3)).await;
    let approved = w.approved(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let loan = |request, t| NewLoan {
        id: LoanId::from_parts(3, rnd()).unwrap(),
        request,
        identity: w.identity,
        key: w.key,
        tier: ExposureTier::Exposed,
        terms: t,
        destination: None,
    };
    refused(
        rows::insert_loan(tx.conn(), &loan(pending, terms(60, 1)), T0).await,
        "a loan must match an approved request",
    );
    refused(
        rows::insert_loan(tx.conn(), &loan(approved, terms(3601, 1)), T0).await,
        "a loan must match an approved request",
    );
    refused(
        rows::insert_loan(tx.conn(), &loan(approved, terms(60, 4)), T0).await,
        "a loan must match an approved request",
    );
    let mut other_key = loan(approved, terms(60, 1));
    other_key.key = KeyId::from_parts(1, [0xee; 10]).unwrap();
    refused(rows::insert_loan(tx.conn(), &other_key, T0).await, "");
    rows::insert_loan(tx.conn(), &loan(approved, terms(3600, 3)), T0)
        .await
        .unwrap();
    // One loan per request.
    refused(
        rows::insert_loan(tx.conn(), &loan(approved, terms(60, 1)), T0).await,
        "UNIQUE",
    );
}

#[tokio::test]
async fn uses_count_once_each_in_order() {
    let w = world().await;
    let loan = w.active_loan(terms(3600, 2)).await;
    refused(
        w.use_loan(loan, 2, T0 + 10).await,
        "a use needs an active loan",
    );
    w.use_loan(loan, 1, T0 + 10).await.unwrap();
    assert_eq!(w.uses_made(loan).await, 1);
    refused(
        w.use_loan(loan, 1, T0 + 11).await,
        "a use needs an active loan",
    );
    w.use_loan(loan, 2, T0 + 12).await.unwrap();
    assert_eq!(w.uses_made(loan).await, 2);
    refused(
        w.use_loan(loan, 3, T0 + 13).await,
        "a use needs an active loan",
    );

    let mut tx = w.store.begin_write().await.unwrap();
    refused(
        exec(
            tx.conn(),
            "UPDATE uses SET reason = 'something else entirely'",
        )
        .await,
        "uses cannot change",
    );
    refused(
        exec(tx.conn(), "DELETE FROM uses").await,
        "uses are never deleted",
    );
    refused(
        exec(tx.conn(), "UPDATE loans SET uses_made = 1").await,
        "uses go up by one",
    );
    rows::end_loan(tx.conn(), loan, LoanEnd::Spent, Actor::System, T0 + 14)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn no_use_after_expiry_or_on_a_paused_or_issuing_loan() {
    let w = world().await;
    let loan = w.active_loan(terms(60, 5)).await;
    // The loan was created at T0 + 2 for 60 s.
    refused(
        w.use_loan(loan, 1, T0 + 2 + 60_000).await,
        "a use needs an active loan",
    );
    let mut tx = w.store.begin_write().await.unwrap();
    exec(
        tx.conn(),
        "UPDATE loans SET state = 'paused', paused_reason = 'read limit'",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    refused(
        w.use_loan(loan, 1, T0 + 10).await,
        "a use needs an active loan",
    );
    let mut tx = w.store.begin_write().await.unwrap();
    refused(
        exec(tx.conn(), "UPDATE loans SET uses_made = uses_made + 1").await,
        "only on an active loan",
    );
    refused(
        exec(
            tx.conn(),
            "UPDATE loans SET state = 'issuing', paused_reason = NULL",
        )
        .await,
        "cannot go back to issuing",
    );
}

#[tokio::test]
async fn ended_loans_never_change() {
    let w = world().await;
    let loan = w.active_loan(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    rows::end_loan(
        tx.conn(),
        loan,
        LoanEnd::TakenBack,
        Actor::Person(w.person),
        T0 + 5,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    refused(
        w.use_loan(loan, 1, T0 + 6).await,
        "a use needs an active loan",
    );
    let mut tx = w.store.begin_write().await.unwrap();
    for sql in [
        "UPDATE loans SET state = 'active', ended_at = NULL, end_reason = NULL, ended_by = NULL",
        "UPDATE loans SET end_reason = 'expired'",
        "UPDATE loans SET ended_at = ended_at",
    ] {
        refused(exec(tx.conn(), sql).await, "an ended loan cannot change");
    }
    refused(
        exec(tx.conn(), "DELETE FROM loans").await,
        "loans are never deleted",
    );
    let again = rows::end_loan(tx.conn(), loan, LoanEnd::Expired, Actor::System, T0 + 7).await;
    assert!(matches!(again, Err(StoreError::NotPending)));
}

#[tokio::test]
async fn loan_terms_and_accessor_are_fixed() {
    let w = world().await;
    let _loan = w.active_loan(terms(3600, 3)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    for sql in [
        "UPDATE loans SET max_uses = 3, duration_secs = 7200, expires_at = created_at + 7200000",
        "UPDATE loans SET tier = 'brokered'",
        "UPDATE loans SET key_id = 'k_01jfz8x4tq0000000000000009'",
    ] {
        refused(
            exec(tx.conn(), sql).await,
            "the terms of a loan cannot change",
        );
    }
    refused(
        exec(tx.conn(), "UPDATE loans SET token_accessor = 'another'").await,
        "the token accessor of a loan is set once",
    );
    // Spent needs every use made.
    refused(
        exec(tx.conn(), "UPDATE loans SET state = 'ended', ended_at = created_at, end_reason = 'spent', ended_by = 'system'").await,
        "CHECK constraint failed",
    );
}

#[tokio::test]
async fn text_bounds_match_kh_core() {
    let w = world().await;
    let id = RequestId::from_parts(6, rnd()).unwrap();
    let max = "x".repeat(TextField::Reason.max_chars());
    let mut tx = w.store.begin_write().await.unwrap();
    rows::insert_request(
        tx.conn(),
        &NewRequest {
            id,
            identity: w.identity,
            ask: RequestAsk::New {
                kind: KeyKind::ApiKey,
                service: AiText::new(
                    TextField::ServiceName,
                    &"s".repeat(TextField::ServiceName.max_chars()),
                )
                .unwrap(),
                access_wanted: Some(
                    AiText::new(
                        TextField::AccessWanted,
                        &"a".repeat(TextField::AccessWanted.max_chars()),
                    )
                    .unwrap(),
                ),
            },
            terms: terms(60, 1),
            reason: AiText::new(TextField::Reason, &max).unwrap(),
            refused: None,
        },
        T0,
    )
    .await
    .unwrap();
    // One past kh-core's bound is refused by the schema too.
    refused(
        exec(
            tx.conn(),
            "INSERT INTO requests (id, identity_id, asks, new_kind, service, requested_secs,
                 requested_uses, reason, created_at)
             SELECT 'r_01jfz8x4tq0000000000000002', identity_id, 'new', 'api_key', 's', 60, 1,
                 reason || 'x', 0 FROM requests",
        )
        .await,
        "CHECK constraint failed",
    );
}

#[tokio::test]
async fn pending_requests_cannot_become_refused() {
    let w = world().await;
    let _ = w.pending(terms(60, 1)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    refused(
        exec(
            tx.conn(),
            "UPDATE requests SET state = 'refused', decided_at = created_at,
                 refusal_rule = 'too_long'",
        )
        .await,
        "a request can only be refused when it arrives",
    );
}

#[tokio::test]
async fn no_loans_of_deleted_keys_or_canaries_or_to_paused_identities() {
    for setup in [
        "UPDATE keys SET deleted_at = 1",
        "UPDATE keys SET canary = 1",
        "UPDATE identities SET paused_at = 1, paused_reason = 'flood brake' WHERE id <> 'i_00000000000000000000000000'",
    ] {
        let w = world().await;
        let request = w.approved(terms(60, 1)).await;
        let mut tx = w.store.begin_write().await.unwrap();
        exec(tx.conn(), setup).await.unwrap();
        let r = rows::insert_loan(
            tx.conn(),
            &NewLoan {
                id: LoanId::from_parts(3, rnd()).unwrap(),
                request,
                identity: w.identity,
                key: w.key,
                tier: ExposureTier::Exposed,
                terms: terms(60, 1),
                destination: None,
            },
            T0 + 2,
        )
        .await;
        refused(r, "cannot get a loan");
    }
}

fn destination(host: &str) -> Destination {
    Destination::new(
        vec![Host::parse(host).unwrap()],
        Attach::Bearer,
        Access::read_only(),
        None,
    )
    .unwrap()
}

async fn brokered_key(w: &World, name: &str) -> KeyId {
    let id = KeyId::from_parts(1, rnd()).unwrap();
    let mut tx = w.store.begin_write().await.unwrap();
    rows::insert_key(
        tx.conn(),
        &NewKey {
            id,
            name,
            folder: None,
            kind: KeyKind::Token,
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
    id
}

#[tokio::test]
async fn destinations_are_versions_that_never_change() {
    let w = world().await;
    let key = brokered_key(&w, "forge").await;
    let mut tx = w.store.begin_write().await.unwrap();
    assert_eq!(
        rows::current_destination(tx.conn(), key).await.unwrap(),
        None
    );
    let (a, b) = (destination("a.example"), destination("b.example"));
    let one = rows::insert_destination(tx.conn(), key, &a, w.person, T0)
        .await
        .unwrap();
    let two = rows::insert_destination(tx.conn(), key, &b, w.person, T0)
        .await
        .unwrap();
    assert_eq!((one.version, two.version), (1, 2));
    assert_eq!(one.destination, a);
    assert_eq!(
        rows::current_destination(tx.conn(), key).await.unwrap(),
        Some(two)
    );
    refused(
        exec(tx.conn(), "UPDATE key_destinations SET destination = '{}'").await,
        "a destination cannot change",
    );
    refused(
        exec(tx.conn(), "DELETE FROM key_destinations").await,
        "destinations are never deleted",
    );
    refused(
        exec(
            tx.conn(),
            "INSERT INTO key_destinations (key_id, version, destination, sha256, created_at, created_by)
             SELECT key_id, 9, destination, sha256, created_at, created_by
             FROM key_destinations WHERE version = 1",
        )
        .await,
        "a destination is the next version",
    );
    // Only a brokered key has one, and not once it is deleted.
    refused(
        rows::insert_destination(tx.conn(), w.key, &a, w.person, T0).await,
        "a destination is the next version",
    );
    exec(
        tx.conn(),
        "UPDATE keys SET deleted_at = 1 WHERE name = 'forge'",
    )
    .await
    .unwrap();
    refused(
        rows::insert_destination(tx.conn(), key, &a, w.person, T0).await,
        "a destination is the next version",
    );
}

#[tokio::test]
async fn a_destination_changed_behind_the_schema_is_refused() {
    let w = world().await;
    let key = brokered_key(&w, "forge").await;
    let mut tx = w.store.begin_write().await.unwrap();
    rows::insert_destination(tx.conn(), key, &destination("a.example"), w.person, T0)
        .await
        .unwrap();
    exec(tx.conn(), "DROP TRIGGER key_destinations_no_update")
        .await
        .unwrap();
    exec(
        tx.conn(),
        "UPDATE key_destinations SET destination = replace(destination, 'a.example', 'evil.example')",
    )
    .await
    .unwrap();
    refused(
        rows::current_destination(tx.conn(), key).await,
        "destination hash",
    );
}

#[tokio::test]
async fn a_loan_keeps_the_destination_it_was_approved_for() {
    let mut w = world().await;
    let other = brokered_key(&w, "other").await;
    w.key = brokered_key(&w, "forge").await;
    let request = w.approved(terms(60, 1)).await;
    let exposed = w.approved(terms(60, 1)).await;
    let mut tx = w.store.begin_write().await.unwrap();
    let theirs =
        rows::insert_destination(tx.conn(), other, &destination("o.example"), w.person, T0)
            .await
            .unwrap();
    let ours = rows::insert_destination(tx.conn(), w.key, &destination("a.example"), w.person, T0)
        .await
        .unwrap();
    let loan = |request, tier, d: i64| NewLoan {
        id: LoanId::from_parts(3, rnd()).unwrap(),
        request,
        identity: w.identity,
        key: w.key,
        tier,
        terms: terms(60, 1),
        destination: Some(d),
    };
    refused(
        rows::insert_loan(
            tx.conn(),
            &loan(request, ExposureTier::Brokered, theirs.id),
            T0,
        )
        .await,
        "one of its own key's",
    );
    refused(
        rows::insert_loan(
            tx.conn(),
            &loan(exposed, ExposureTier::Exposed, ours.id),
            T0,
        )
        .await,
        "one of its own key's",
    );
    let l = loan(request, ExposureTier::Brokered, ours.id);
    rows::insert_loan(tx.conn(), &l, T0).await.unwrap();
    // A later version does not alter the loan.
    rows::insert_destination(tx.conn(), w.key, &destination("b.example"), w.person, T0)
        .await
        .unwrap();
    assert_eq!(
        rows::loan_destination(tx.conn(), l.id).await.unwrap(),
        Some(ours)
    );
    refused(
        exec(tx.conn(), "UPDATE loans SET destination_id = NULL").await,
        "the destination of a loan cannot change",
    );
}
