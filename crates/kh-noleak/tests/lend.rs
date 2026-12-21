//! No-leak scenarios for `kh-lend`: a lent value, a loan token and secrets on the command line
//! must reach no row, event, error or file Keyholder writes. The lending core never holds a value
//! after it is stored; the loan's token goes only to the broker, in a grant.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../kh-lend/tests/common/mod.rs"]
mod proofs;

use kh_core::broker::Destination;
use kh_core::ceiling::{Ceiling, Scope};
use kh_core::desk::{Finish, Outcome};
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId};
use kh_core::model::{ExposureTier, KeyKind, Terms};
use kh_lend::{
    ApprovalInput, Backend, BrokerAsk, Config, FailureKind, KeyRequest, Lender, MintTerms, Minted,
    SystemClock, VaultFailure, VaultState,
};
use kh_noleak::{Harness, Shape};
use kh_store::Store;
use kh_store::rows::{self, NewKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_766_160_000_000;

/// A vault that hands out one planted loan token.
#[derive(Clone)]
struct Fake {
    token: String,
    files: Arc<Mutex<BTreeMap<String, String>>>,
    lost_file: bool,
}

impl Backend for Fake {
    type Wrapped = ();
    type Token = String;
    fn state(&self) -> VaultState {
        VaultState::Ready
    }
    async fn write_value(&self, _k: KeyId, _v: &str) -> Result<(), VaultFailure> {
        Ok(())
    }
    async fn mint(&self, _t: MintTerms) -> Result<Minted<()>, VaultFailure> {
        Ok(Minted {
            accessor: "accessor-1".into(),
            wrapped: (),
        })
    }
    async fn unwrap_checked(
        &self,
        _t: MintTerms,
        _a: &str,
        _w: (),
    ) -> Result<String, VaultFailure> {
        Ok(self.token.clone())
    }
    async fn revoke(&self, _a: &str) -> Result<(), VaultFailure> {
        Ok(())
    }
    async fn seal(&self) -> Result<(), VaultFailure> {
        Ok(())
    }
    fn store_token(&self, l: LoanId, _a: &str, t: &String) -> Result<(), VaultFailure> {
        // The real token file is encrypted; this fake keeps it in memory, outside /data.
        self.files.lock().unwrap().insert(l.to_string(), t.clone());
        Ok(())
    }
    fn load_token(&self, l: LoanId, _a: &str) -> Result<String, VaultFailure> {
        if self.lost_file {
            return Err(VaultFailure::new(FailureKind::TokenFile, "no token file"));
        }
        Ok(self.files.lock().unwrap()[&l.to_string()].clone())
    }
    fn delete_token(&self, l: LoanId) -> Result<(), VaultFailure> {
        self.files.lock().unwrap().remove(&l.to_string());
        Ok(())
    }
}

/// The forge, for reading everything but `/admin`.
fn destination() -> Destination {
    serde_json::from_value(serde_json::json!({
        "hosts": ["forge.example"],
        "attach": { "as": "bearer" },
        "access": {
            "allow": [{ "actions": ["GET"], "path": "/**" }],
            "deny": [{ "actions": ["GET"], "path": "/admin/**" }],
        },
    }))
    .unwrap()
}

#[tokio::test]
async fn lending_and_using_leave_no_marker_behind() {
    let mut h = Harness::new();
    let loan_token = h.plant("loan token", Shape::VaultToken);
    let flag_secret = h.plant("password in a query", Shape::Secret);
    let header_secret = h.plant("token in a host name", Shape::AgentToken);

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let store = Store::open(&data.join("keyholder.db")).await.unwrap();
    let folder = FolderId::from_parts(1, [1; 10]).unwrap();
    let bot = IdentityId::from_parts(1, [2; 10]).unwrap();
    let key = KeyId::from_parts(1, [3; 10]).unwrap();
    let mut ceiling = Ceiling::closed();
    ceiling.max_terms = Terms::new(3600, 5).unwrap();
    ceiling.max_open_loans = 2;
    ceiling.max_tier = ExposureTier::Exposed;
    ceiling.scope = Scope {
        folders: [folder].into(),
        keys: Default::default(),
    };
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_folder(tx.conn(), folder, "ci", T0)
        .await
        .unwrap();
    rows::insert_identity(tx.conn(), bot, "CI bot", &ceiling, T0)
        .await
        .unwrap();
    rows::insert_key(
        tx.conn(),
        &NewKey {
            id: key,
            name: "forge-token",
            folder: Some(folder),
            kind: KeyKind::ApiKey,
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

    let fake = Fake {
        token: loan_token.value().to_owned(),
        files: Arc::default(),
        lost_file: false,
    };
    let lender = Lender::new(
        store.clone(),
        fake.clone(),
        SystemClock::default(),
        Config::default(),
    );
    let r = lender
        .request_key(
            bot,
            KeyRequest {
                key: "forge-token".into(),
                duration_secs: 600,
                uses: 3,
                reason: "push the release tag to the forge".into(),
                retry_of: None,
            },
        )
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, 3).unwrap(),
        new_key: None,
    };
    let person = PersonId::from_parts(1, [4; 10]).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_destination(tx.conn(), key, &destination(), person, T0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let p = proofs::proof(&lender, r.id, person, &input).await;
    let mut tx = store.begin_write().await.unwrap();
    let a = lender
        .approve_in(&mut tx, r.id, person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    h.observe_debug("issued loan", &lender.issue(a.loan, None).await.unwrap());

    // Requests that carry secrets where an agent may put them by mistake.
    let loan = a.loan.to_string();
    let query = format!("password={}", flag_secret.value());
    let ask = |path: &'static str| BrokerAsk {
        loan: &loan,
        host: "forge.example",
        method: "GET",
        path,
        query: Some(&query),
    };
    let grant = lender.broker_begin(bot, ask("/user")).await.unwrap();
    assert_eq!(grant.loan_token.expose(), loan_token.value());
    h.observe_debug("grant", &grant);
    lender
        .broker_finish(Finish {
            use_id: grant.use_id,
            outcome: Outcome::Answered,
            status: Some(200),
            sent: 0,
            received: 12,
        })
        .await
        .unwrap();
    let wrong_host = format!("{}.example", header_secret.value());
    let refused = [
        ask("/admin/keys"),
        BrokerAsk {
            host: &wrong_host,
            ..ask("/user")
        },
    ];
    for ask in refused {
        let e = lender.broker_begin(bot, ask).await.unwrap_err();
        h.observe_value("refusal", &e);
    }
    h.observe_debug("status", &lender.status(bot).await.unwrap());

    // The token file is gone: the error must not carry the token.
    let failing = Lender::new(
        store.clone(),
        Fake {
            lost_file: true,
            ..fake
        },
        SystemClock::default(),
        Config::default(),
    );
    let e = failing.broker_begin(bot, ask("/user")).await.unwrap_err();
    h.observe_value("token error", &e);

    for e in store.events_after(0, 10_000).await.unwrap() {
        h.observe_debug("event", &e);
        h.observe_str("event data", &e.record.data);
    }
    drop(lender);
    drop(failing);
    store.pool().close().await;
    h.observe_dir("/data", &data).unwrap();
    h.assert_clean();
}
