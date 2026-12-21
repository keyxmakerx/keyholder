//! The lending core over [`VaultBackend`] against a real OpenBao or HashiCorp Vault, laid out by
//! `deploy/openbao/setup.sh`. Run by `tests/vault-probe/run.sh`; skipped unless
//! `KH_TEST_VAULT_ADDR` is set, and failing instead when `KH_REQUIRE_VAULT=1`.
//!
//! It proves the vault itself ends access: a spent loan's token and a taken-back loan's token
//! are unknown to the vault afterwards, not only refused by Keyholder.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use kh_core::broker::{Access, Attach, Destination, Host};
use kh_core::ceiling::{Ceiling, Scope};
use kh_core::desk::{Finish, Outcome};
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, Terms};
use kh_lend::{
    ApprovalInput, Backend, BrokerAsk, Config, KeyRequest, LendError, Lender, Revocation,
    SystemClock, VaultBackend,
};
use kh_store::Store;
use kh_store::rows::{self, NewKey};
use kh_vault::health::SealState;
use kh_vault::tokenfile::TokenFiles;
use kh_vault::{Accessor, LoanReader, LoanToken, VaultClient, VaultConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Env {
    reader: LoanReader,
    lender: Lender<VaultBackend>,
    client: Arc<VaultClient>,
    store: Store,
    bot: IdentityId,
    person: PersonId,
    folder: FolderId,
    _seal: tokio::sync::watch::Sender<SealState>,
    _dir: tempfile::TempDir,
}

fn rnd() -> [u8; 10] {
    let mut b = [0u8; 10];
    getrandom::fill(&mut b).unwrap();
    b
}

fn now() -> u64 {
    u64::try_from(kh_store::now_ms()).unwrap()
}

async fn env() -> Option<Env> {
    let Ok(addr) = std::env::var("KH_TEST_VAULT_ADDR") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
        );
        eprintln!("skipped: KH_TEST_VAULT_ADDR is not set");
        return None;
    };
    let dir = tempfile::tempdir().unwrap();
    let config = VaultConfig {
        addr: addr.parse().unwrap(),
        ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
        token_file: std::env::var("KH_TEST_VAULT_TOKEN_FILE")
            .expect("KH_TEST_VAULT_TOKEN_FILE")
            .into(),
        data_dir: dir.path().to_owned(),
        timeout: Duration::from_secs(10),
    };
    let client = Arc::new(VaultClient::new(&config).unwrap());
    let files = TokenFiles::open(dir.path().join("tokens"), client.token_file_key()).unwrap();
    // A fixed seal state: these tests never seal the shared dev server.
    let (seal_tx, seal) = tokio::sync::watch::channel(SealState::Unsealed);
    let backend = VaultBackend::new(client.clone(), files, seal);
    let store = Store::open(&dir.path().join("keyholder.db")).await.unwrap();
    let folder = FolderId::from_parts(now(), rnd()).unwrap();
    let bot = IdentityId::from_parts(now(), rnd()).unwrap();
    let mut ceiling = Ceiling::closed();
    ceiling.max_terms = Terms::new(3600, 10).unwrap();
    ceiling.max_open_loans = 5;
    ceiling.scope = Scope {
        folders: [folder].into(),
        keys: Default::default(),
    };
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_folder(tx.conn(), folder, "ci", 0)
        .await
        .unwrap();
    rows::insert_identity(tx.conn(), bot, "CI bot", &ceiling, 0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let lender = Lender::new(
        store.clone(),
        backend,
        SystemClock::default(),
        Config::default(),
    );
    let reader = LoanReader::new(
        &config.addr,
        config.ca_file.as_deref(),
        Duration::from_secs(10),
    )
    .unwrap();
    Some(Env {
        lender,
        reader,
        client,
        store,
        bot,
        person: PersonId::from_parts(now(), rnd()).unwrap(),
        folder,
        _seal: seal_tx,
        _dir: dir,
    })
}

async fn add_key(e: &Env, name: &str, value: &str) -> KeyId {
    let key = KeyId::from_parts(now(), rnd()).unwrap();
    let mut tx = e.store.begin_write().await.unwrap();
    rows::insert_key(
        tx.conn(),
        &NewKey {
            id: key,
            name,
            folder: Some(e.folder),
            kind: KeyKind::ApiKey,
            tier: ExposureTier::Brokered,
            description: "",
            admin: false,
            canary: false,
        },
        0,
    )
    .await
    .unwrap();
    rows::insert_destination(tx.conn(), key, &forge(), e.person, 0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    e.lender.backend().write_value(key, value).await.unwrap();
    key
}

async fn lend(e: &Env, name: &str, uses: u32) -> (kh_core::id::LoanId, Accessor) {
    let r = e
        .lender
        .request_key(
            e.bot,
            KeyRequest {
                key: name.into(),
                duration_secs: 600,
                uses,
                reason: "real vault test of the lending core".into(),
                retry_of: None,
            },
        )
        .await
        .unwrap();
    let input = ApprovalInput {
        terms: Terms::new(600, uses).unwrap(),
        new_key: None,
    };
    let p = common::proof(&e.lender, r.id, e.person, &input).await;
    let mut tx = e.store.begin_write().await.unwrap();
    let a = e
        .lender
        .approve_in(&mut tx, r.id, e.person, &input, &p)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    e.lender.issue(a.loan, None).await.unwrap();
    let acc: String = sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
        .bind(a.loan.to_string())
        .fetch_one(e.store.pool())
        .await
        .unwrap();
    (a.loan, Accessor::parse(&acc).unwrap())
}

fn forge() -> Destination {
    Destination::new(
        vec![Host::parse("forge.example").unwrap()],
        Attach::Bearer,
        Access::read_only(),
        None,
    )
    .unwrap()
}

/// One request as the broker makes it: the server records it and hands over the loan's token, the
/// broker's own reader reads the key once with that, and the broker reports back.
async fn use_loan(e: &Env, loan: LoanId) -> Result<String, LendError> {
    let ask = BrokerAsk {
        loan: &loan.to_string(),
        host: "forge.example",
        method: "GET",
        path: "/user",
        query: None,
    };
    let g = e.lender.broker_begin(e.bot, ask).await?;
    let token = LoanToken::from_zeroizing(g.loan_token.into_inner());
    let value = e.reader.read(&token, &g.key, g.use_id).await.unwrap();
    let done = Finish {
        use_id: g.use_id,
        outcome: Outcome::Answered,
        status: Some(200),
        sent: 0,
        received: 0,
    };
    e.lender.broker_finish(done).await.unwrap();
    Ok(value.expose().to_owned())
}

#[tokio::test]
async fn a_spent_loan_is_gone_at_the_vault() {
    let Some(e) = env().await else { return };
    let name = format!("rv-spent-{}", now());
    add_key(&e, &name, "rv-value-spent-0001").await;
    let (loan, accessor) = lend(&e, &name, 2).await;
    // The minted token is a service token with exactly the approved uses.
    let info = e.client.lookup_accessor(&accessor).await.unwrap().unwrap();
    assert_eq!(info.num_uses, 2);
    assert_eq!(info.kind, "service");
    for _ in 1..=2 {
        assert_eq!(use_loan(&e, loan).await.unwrap(), "rv-value-spent-0001");
    }
    e.lender.sweep().await.unwrap();
    let status = e.lender.status(e.bot).await.unwrap();
    let l = status.loans.iter().find(|l| l.id == loan).unwrap();
    assert_eq!(l.end_reason, Some(LoanEnd::Spent));
    // The vault no longer knows the token, so it cannot be used again by anyone.
    assert!(e.client.lookup_accessor(&accessor).await.unwrap().is_none());
    assert!(matches!(
        use_loan(&e, loan).await,
        Err(LendError::LoanNotUsable)
    ));
}

#[tokio::test]
async fn a_taken_back_loan_is_revoked_at_the_vault() {
    let Some(e) = env().await else { return };
    let name = format!("rv-back-{}", now());
    add_key(&e, &name, "rv-value-back-0002").await;
    let (loan, accessor) = lend(&e, &name, 5).await;
    use_loan(&e, loan).await.unwrap();
    assert!(e.client.lookup_accessor(&accessor).await.unwrap().is_some());
    let (_, rev) = e.lender.take_back(loan, e.person).await.unwrap();
    assert_eq!(rev, Revocation::Revoked);
    assert!(e.client.lookup_accessor(&accessor).await.unwrap().is_none());
    assert!(e.lender.halted().await.unwrap().is_none());
}

#[tokio::test]
async fn a_loan_reads_only_its_own_key() {
    let Some(e) = env().await else { return };
    let a = format!("rv-own-a-{}", now());
    let b = format!("rv-own-b-{}", now());
    add_key(&e, &a, "rv-value-own-a-0003").await;
    let key_b = add_key(&e, &b, "rv-value-own-b-0004").await;
    let (loan, accessor) = lend(&e, &a, 3).await;
    // Use the loan's own token against the other key: the vault refuses it.
    let token = e
        .lender
        .backend()
        .load_token(loan, accessor.as_str())
        .unwrap();
    let use_id = kh_core::id::UseId::from_parts(now(), rnd()).unwrap();
    let refused = e.reader.read(&token, &key_b, use_id).await;
    assert!(refused.is_err());
    e.lender.return_loan(e.bot, loan).await.unwrap();
}
