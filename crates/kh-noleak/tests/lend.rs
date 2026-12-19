//! No-leak scenarios for `kh-lend`: a lent value, a loan token and secrets on the command line
//! must reach no row, event, error or file Keyholder writes. Only the read's own answer carries
//! the value.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../kh-lend/tests/common/mod.rs"]
mod proofs;

use kh_core::ceiling::{Ceiling, Scope};
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId, UseId};
use kh_core::model::{ExposureTier, KeyKind, Terms};
use kh_lend::{
    ApprovalInput, Backend, Config, Expose, FailureKind, KeyRequest, Lender, MintTerms, Minted,
    ReadInput, SystemClock, VaultFailure, VaultState,
};
use kh_noleak::{Harness, Shape};
use kh_store::Store;
use kh_store::rows::{self, NewKey};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const T0: i64 = 1_766_160_000_000;

/// A vault that holds one value and hands out one planted loan token.
#[derive(Clone)]
struct Fake {
    value: String,
    token: String,
    files: Arc<Mutex<BTreeMap<String, String>>>,
    fail_read: bool,
}

struct Secret(String);
impl Expose for Secret {
    fn expose(&self) -> &str {
        &self.0
    }
}

impl Backend for Fake {
    type Wrapped = ();
    type Token = String;
    type Value = Secret;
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
    async fn read(&self, t: &String, _k: KeyId, _u: UseId) -> Result<Secret, VaultFailure> {
        assert_eq!(t, &self.token);
        if self.fail_read {
            return Err(VaultFailure::new(FailureKind::Refused, "permission denied"));
        }
        Ok(Secret(self.value.clone()))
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
        Ok(self.files.lock().unwrap()[&l.to_string()].clone())
    }
    fn delete_token(&self, l: LoanId) -> Result<(), VaultFailure> {
        self.files.lock().unwrap().remove(&l.to_string());
        Ok(())
    }
}

#[tokio::test]
async fn lending_and_reading_leave_no_marker_behind() {
    let mut h = Harness::new();
    let value = h.plant("lent value", Shape::Secret);
    let loan_token = h.plant("loan token", Shape::VaultToken);
    let flag_secret = h.plant("password on the command line", Shape::Secret);
    let header_secret = h.plant("bearer token in a header", Shape::AgentToken);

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

    let fake = Fake {
        value: value.value().to_owned(),
        token: loan_token.value().to_owned(),
        files: Arc::default(),
        fail_read: false,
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
    let p = proofs::proof(&lender, r.id, person, &input).await;
    let mut tx = store.begin_write().await.unwrap();
    let a = lender
        .approve_in(&mut tx, r.id, person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    h.observe_debug("issued loan", &lender.issue(a.loan, None).await.unwrap());

    let v = value.value();
    let argv = vec![
        "curl".to_owned(),
        format!("--password={}", flag_secret.value()),
        "-H".to_owned(),
        format!("Authorization: Bearer {}", header_secret.value()),
        format!("https://forge.example/api?data={v}"),
        v.to_owned(),
    ];
    let out = lender
        .read(
            bot,
            ReadInput {
                key: "forge-token".into(),
                loan: None,
                reason: "push the release tag to the forge".into(),
                argv: Some(argv),
                client_sha256: None,
            },
        )
        .await
        .unwrap();
    // The answer is the one place the value may be; its Debug form must not show it.
    assert_eq!(out.fields[0].1.as_str(), v);
    h.observe_debug("read output", &out);
    h.observe_debug("status", &lender.status(bot).await.unwrap());

    // A failing read: the error must not carry the value or the token.
    let failing = Lender::new(
        store.clone(),
        Fake {
            fail_read: true,
            ..fake
        },
        SystemClock::default(),
        Config::default(),
    );
    let e = failing
        .read(
            bot,
            ReadInput {
                key: "forge-token".into(),
                loan: None,
                reason: "push the release tag to the forge".into(),
                argv: None,
                client_sha256: None,
            },
        )
        .await
        .unwrap_err();
    h.observe_value("read error", &e);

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
