//! The audit match against a real vault's own audit file: approved loans match, and what a thief with Keyholder's
//! vault token or an administrator does behind its back halts lending.
//!
//! Needs the vault `tests/vault-probe/run.sh` starts: `KH_TEST_VAULT_ADDR`, `KH_TEST_VAULT_TOKEN_FILE`,
//! `KH_TEST_VAULT_ROOT_TOKEN`, `KH_TEST_VAULT_AUDIT_FILE`, and `KH_TEST_VAULT_CA` for https. Without them it skips,
//! unless `KH_REQUIRE_VAULT` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kh_core::ceiling::Ceiling;
use kh_core::id::{IdentityId, KeyId, LoanId, PersonId, RequestId, UseId};
use kh_core::model::{ExposureTier, KeyKind, Terms};
use kh_core::text::{AiText, TextField};
use kh_lend::audit::BLIND_AFTER_MS;
use kh_lend::{AuditReport, Halt};
use kh_server::audit::AuditMatch;
use kh_server::lending::Lending;
use kh_store::rows::{self, NewKey, NewLoan, NewRequest, RequestAsk};
use kh_vault::{LoanTerms, SecretValue, VaultClient, VaultConfig};

fn var(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name}"))
}

struct World {
    m: AuditMatch,
    lending: Arc<dyn Lending>,
    store: kh_store::Store,
    /// Keyholder's own vault token: what lending uses, and what a thief would.
    client: VaultClient,
}

impl World {
    async fn new() -> Option<Self> {
        if std::env::var("KH_TEST_VAULT_AUDIT_FILE").is_err() {
            assert!(
                std::env::var("KH_REQUIRE_VAULT").is_err(),
                "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_AUDIT_FILE is not"
            );
            eprintln!("skipped: KH_TEST_VAULT_AUDIT_FILE is not set");
            return None;
        }
        let dir = std::env::temp_dir().join(format!("kh-audit-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = VaultConfig {
            addr: var("KH_TEST_VAULT_ADDR").parse().unwrap(),
            ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
            token_file: var("KH_TEST_VAULT_TOKEN_FILE").into(),
            data_dir: dir.clone(),
            timeout: Duration::from_secs(10),
        };
        let mut cfg =
            kh_server::config::Config::new("http://localhost:8080", "127.0.0.1:0", dir).unwrap();
        cfg.vault = Some(vault.clone());
        let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
        let http = kh_server::alerts::http_client().unwrap();
        let lending = kh_server::lending::build(&cfg, &store)
            .unwrap()
            .unwrap()
            .lending;
        let mut m = AuditMatch::new(
            var("KH_TEST_VAULT_AUDIT_FILE").into(),
            lending.clone(),
            store.clone(),
            http,
            None,
        );
        let first = m.step().await.unwrap().unwrap();
        assert_eq!(first, AuditReport::default());
        Some(Self {
            m,
            lending,
            store,
            client: VaultClient::new(&vault).unwrap(),
        })
    }

    /// Steps until the match reports findings or `entries` reads and mints are settled.
    async fn until(&mut self, entries: i64) -> Vec<String> {
        let begun = Instant::now();
        loop {
            let found = self.m.step().await.unwrap().unwrap_or_default().findings;
            let settled: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM audit_entries WHERE state IN ('matched', 'orphan')",
            )
            .fetch_one(self.store.pool())
            .await
            .unwrap();
            if !found.is_empty() || settled >= entries {
                return found;
            }
            assert!(
                begun.elapsed() < Duration::from_secs(20),
                "the vault's log showed {settled} of {entries} entries"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// A fresh id of any kind.
fn id<T>(from_parts: fn(u64, [u8; 10]) -> Option<T>) -> T {
    let u = ulid::Ulid::generate();
    from_parts(u.timestamp_ms(), u.to_bytes()[6..].try_into().unwrap()).unwrap()
}

#[tokio::test]
async fn approved_reads_match_and_a_thiefs_do_not() {
    let Some(mut w) = World::new().await else {
        return;
    };
    let now = kh_store::now_ms();
    let key = id(KeyId::from_parts);
    let bot = id(IdentityId::from_parts);
    let person = id(PersonId::from_parts);
    let request = id(RequestId::from_parts);
    let loan = id(LoanId::from_parts);

    // An approved loan, with rows as the lending core writes them.
    let reason = || AiText::new(TextField::Reason, "read the audit match key").unwrap();
    let terms = Terms::new(600, 3).unwrap();
    let mut tx = w.store.begin_write().await.unwrap();
    rows::insert_identity(tx.conn(), bot, "CI bot", &Ceiling::closed(), now)
        .await
        .unwrap();
    let k = NewKey {
        id: key,
        name: "audited",
        folder: None,
        kind: KeyKind::ApiKey,
        tier: ExposureTier::Exposed,
        description: "",
        admin: false,
        canary: false,
    };
    rows::insert_key(tx.conn(), &k, now).await.unwrap();
    let r = NewRequest {
        id: request,
        identity: bot,
        ask: RequestAsk::Existing {
            key_ref: AiText::new(TextField::KeyRef, "audited").unwrap(),
            key: Some(key),
        },
        terms,
        reason: reason(),
        refused: None,
    };
    rows::insert_request(tx.conn(), &r, now).await.unwrap();
    rows::approve_request(tx.conn(), request, person, terms, None, now)
        .await
        .unwrap();
    let l = NewLoan {
        id: loan,
        request,
        identity: bot,
        key,
        tier: ExposureTier::Exposed,
        terms,
        destination: None,
    };
    rows::insert_loan(tx.conn(), &l, now).await.unwrap();
    tx.commit().await.unwrap();

    let value = SecretValue::new("audit-match-value".into());
    w.client.write_key(&key, &value).await.unwrap();
    let lt = LoanTerms {
        key,
        loan,
        uses: 3,
        ttl: Duration::from_secs(600),
    };
    let wrapped = w.client.mint_loan(&lt).await.unwrap();
    let issued = w.client.unwrap_loan(&lt, wrapped).await.unwrap();
    let mut tx = w.store.begin_write().await.unwrap();
    rows::activate_loan(tx.conn(), loan, issued.accessor.as_str())
        .await
        .unwrap();
    let use_id = id(UseId::from_parts);
    rows::record_use(
        tx.conn(),
        use_id,
        loan,
        1,
        &reason(),
        None,
        kh_store::now_ms(),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    w.client
        .read_with_loan(&issued.token, &key, use_id)
        .await
        .unwrap();
    assert_eq!(w.until(2).await, Vec::<String>::new());
    assert_ne!(w.lending.halted().await.unwrap(), Some(Halt::AuditMismatch));

    // Whoever took the loan's token reads with it, and even sends the id of the approved use.
    w.client
        .read_with_loan(&issued.token, &key, use_id)
        .await
        .unwrap();
    let found = w.until(i64::MAX).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("audited") && found[0].contains("CI bot"),
        "{found:?}"
    );
    assert_eq!(w.lending.halted().await.unwrap(), Some(Halt::AuditMismatch));
    let gone = w.client.lookup_accessor(&issued.accessor).await.unwrap();
    assert!(gone.is_none(), "the stolen loan token still works");

    // A thief with Keyholder's vault token makes a loan token of their own.
    let theirs = w.client.mint_loan(&lt).await.unwrap();
    let found = w.until(i64::MAX).await;
    assert!(found[0].contains("did not ask for"), "{found:?}");
    let gone = w.client.lookup_accessor(&theirs.accessor).await.unwrap();
    assert!(gone.is_none(), "the thief's loan token still works");

    // An administrator reads the key directly.
    let mut b = reqwest::Client::builder().no_proxy();
    if let Ok(ca) = std::env::var("KH_TEST_VAULT_CA") {
        let pem = std::fs::read(ca).unwrap();
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&pem).unwrap());
    }
    let r = b
        .build()
        .unwrap()
        .get(format!(
            "{}/v1/kv/data/kh/{key}",
            var("KH_TEST_VAULT_ADDR").trim_end_matches('/')
        ))
        .header("X-Vault-Token", var("KH_TEST_VAULT_ROOT_TOKEN"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    let found = w.until(i64::MAX).await;
    assert!(found[0].contains("did not lend"), "{found:?}");

    // Nothing here waited long enough to be called blind.
    assert!(kh_store::now_ms() - now < BLIND_AFTER_MS);
    w.store.verify(&[]).await.unwrap();
}
