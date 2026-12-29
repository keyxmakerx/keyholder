//! Tests against a real OpenBao or HashiCorp Vault, set up by `deploy/openbao/setup.sh`.
//!
//! They run only when `KH_TEST_VAULT_ADDR` is set, and fail instead of skipping when
//! `KH_REQUIRE_VAULT=1` (as in CI). The vault must be a throwaway dev server:
//!
//! - `KH_TEST_VAULT_ADDR`        e.g. `http://127.0.0.1:8200`
//! - `KH_TEST_VAULT_TOKEN_FILE`  the lending token, written by `setup.sh --token-out`
//! - `KH_TEST_VAULT_OBSERVER_TOKEN_FILE`  the observer token, from `setup.sh --observer-token-out`
//! - `KH_TEST_VAULT_SNAPSHOT_TOKEN_FILE`  the backup token, from `setup.sh --snapshot-token-out`
//! - `KH_TEST_VAULT_CA`          the CA file, for an https address
//! - `KH_TEST_RAFT=1`            the server uses Raft storage, so snapshots work
//! - `KH_TEST_VAULT_ROOT_TOKEN`  a root token, used only to tamper with the layout
//!
//! Some tests change the layout and put it back, so run them one at a time:
//! `cargo test -p kh-vault --test real_vault -- --test-threads=1`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::Duration;

use kh_vault::layout::{LOAN_POLICY, Layout, loan_policy};
use kh_vault::{
    KeyId, LoanId, LoanTerms, Mark, Revoked, SecretValue, UseId, VaultClient, VaultConfig,
    VaultError,
};
use serde_json::{Value, json};

struct Env {
    addr: String,
    root: String,
    kh: VaultClient,
    observer: VaultClient,
    snapshot: VaultClient,
    _data: tempfile::TempDir,
}

fn env() -> Option<Env> {
    let Ok(addr) = std::env::var("KH_TEST_VAULT_ADDR") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
        );
        eprintln!("skipped: KH_TEST_VAULT_ADDR is not set");
        return None;
    };
    let data = tempfile::tempdir().unwrap();
    let config = VaultConfig {
        addr: addr.parse().unwrap(),
        ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
        token_file: std::env::var("KH_TEST_VAULT_TOKEN_FILE")
            .expect("KH_TEST_VAULT_TOKEN_FILE")
            .into(),
        data_dir: data.path().to_owned(),
        timeout: Duration::from_secs(10),
    };
    let kh = VaultClient::new(&config).unwrap();
    let observer_file = std::env::var("KH_TEST_VAULT_OBSERVER_TOKEN_FILE")
        .expect("KH_TEST_VAULT_OBSERVER_TOKEN_FILE");
    let observer = VaultClient::new(&VaultConfig {
        token_file: observer_file.into(),
        ..config.clone()
    })
    .unwrap();
    let snapshot_file = std::env::var("KH_TEST_VAULT_SNAPSHOT_TOKEN_FILE")
        .expect("KH_TEST_VAULT_SNAPSHOT_TOKEN_FILE");
    let snapshot = VaultClient::new(&VaultConfig {
        token_file: snapshot_file.into(),
        ..config
    })
    .unwrap();
    let root = std::env::var("KH_TEST_VAULT_ROOT_TOKEN").expect("KH_TEST_VAULT_ROOT_TOKEN");
    Some(Env {
        addr,
        root,
        kh,
        observer,
        snapshot,
        _data: data,
    })
}

fn new_key() -> KeyId {
    KeyId::from_parts(now_ms(), random10()).unwrap()
}

fn random10() -> [u8; 10] {
    let mut b = [0u8; 10];
    getrandom::fill(&mut b).unwrap();
    b
}

fn now_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

/// A fresh loan id. The label is only for reading the test.
fn loan(_label: &str) -> LoanId {
    LoanId::from_parts(now_ms(), random10()).unwrap()
}

fn use_ref(_n: u32) -> UseId {
    UseId::from_parts(now_ms(), random10()).unwrap()
}

fn test_roots() -> rustls::RootCertStore {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    if let Ok(ca) = std::env::var("KH_TEST_VAULT_CA") {
        for cert in CertificateDer::pem_file_iter(ca).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
    }
    roots
}

/// A raw request, for what Keyholder's client deliberately cannot do.
async fn raw(e: &Env, token: &str, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let tls = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(test_roots())
    .with_no_client_auth();
    let c = reqwest::Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls)
        .build()
        .unwrap();
    let mut r = c
        .request(method.parse().unwrap(), format!("{}/v1/{path}", e.addr))
        .header("X-Vault-Token", token);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status().as_u16();
    (status, resp.json().await.unwrap_or(Value::Null))
}

async fn uses_left(e: &Env, accessor: &kh_vault::Accessor) -> Option<i64> {
    e.kh.lookup_accessor(accessor)
        .await
        .unwrap()
        .map(|i| i.num_uses)
}

async fn layout(e: &Env) -> Layout {
    Layout {
        token_auth_accessor: e.observer.token_auth_accessor().await.unwrap(),
        audit_devices: Layout::default_audit_devices(),
        allow_weak_vault: weak_vault(),
    }
}

/// Set by run.sh for HashiCorp Vault 1.x.
fn weak_vault() -> bool {
    std::env::var("KH_TEST_WEAK_VAULT").is_ok_and(|v| v == "1")
}

#[tokio::test]
async fn a_weak_vault_is_refused_unless_allowed() {
    let Some(e) = env() else { return };
    let strict = e.kh.check_server(false).await;
    assert_eq!(strict.is_err(), weak_vault(), "{strict:?}");
    e.kh.check_server(true).await.unwrap();
    if weak_vault() {
        let mut l = layout(&e).await;
        l.allow_weak_vault = false;
        let r = e.observer.check_layout(&l).await;
        assert!(r.drift.iter().any(|d| d.what == "server version"), "{r:#?}");
    }
}

#[tokio::test]
async fn vault_is_ready_and_layout_matches() {
    let Some(e) = env() else { return };
    assert_eq!(
        e.kh.seal_state().await,
        kh_vault::health::SealState::Unsealed
    );
    assert!(e.kh.ready().await);
    e.kh.check_lending_token().await.unwrap();
    // The observer token is not a lending token, and the lending token cannot run the drift check.
    assert!(e.observer.check_lending_token().await.is_err());
    assert!(e.kh.token_auth_accessor().await.is_err());
    let report = e.observer.check_layout(&layout(&e).await).await;
    assert!(report.is_clean(), "{report:#?}");
}

#[tokio::test]
async fn a_loan_reads_its_key_once_per_use_and_nothing_else() {
    let Some(e) = env() else { return };
    let (key, other) = (new_key(), new_key());
    e.kh.write_key(&key, &SecretValue::new("marker-value-A".into()))
        .await
        .unwrap();
    e.kh.write_key(&other, &SecretValue::new("marker-value-B".into()))
        .await
        .unwrap();

    // Keyholder's own token cannot read a value.
    let kh_token =
        std::fs::read_to_string(std::env::var("KH_TEST_VAULT_TOKEN_FILE").unwrap()).unwrap();
    let (status, _) = raw(
        &e,
        kh_token.trim(),
        "GET",
        &format!("kv/data/kh/{key}"),
        None,
    )
    .await;
    assert_eq!(status, 403);
    // Nor can the observer token, and it cannot mint a loan.
    let observer_token =
        std::fs::read_to_string(std::env::var("KH_TEST_VAULT_OBSERVER_TOKEN_FILE").unwrap())
            .unwrap();
    let (status, _) = raw(
        &e,
        observer_token.trim(),
        "GET",
        &format!("kv/data/kh/{key}"),
        None,
    )
    .await;
    assert_eq!(status, 403);
    let probe = LoanTerms {
        key,
        loan: loan("L-obs"),
        uses: 1,
        ttl: Duration::from_secs(60),
    };
    assert_eq!(
        e.observer.mint_loan(&probe).await.unwrap_err().status(),
        Some(403)
    );

    let terms = LoanTerms {
        key,
        loan: loan("L-read"),
        uses: 3,
        ttl: Duration::from_secs(300),
    };
    let wrapped = e.kh.mint_loan(&terms).await.unwrap();
    let accessor = wrapped.accessor.clone();
    let issued = e.kh.unwrap_loan(&terms, wrapped).await.unwrap();
    assert_eq!(issued.accessor, accessor);
    // Minting, unwrapping and the accessor checks spent nothing.
    assert_eq!(uses_left(&e, &accessor).await, Some(3));

    let v =
        e.kh.read_with_loan(&issued.token, &key, use_ref(1))
            .await
            .unwrap();
    assert_eq!(v.expose(), "marker-value-A");
    assert_eq!(
        uses_left(&e, &accessor).await,
        Some(2),
        "one read must be exactly one use"
    );

    // Another key is refused, and the refusal costs a use.
    let err =
        e.kh.read_with_loan(&issued.token, &other, use_ref(2))
            .await
            .unwrap_err();
    assert_eq!(err.status(), Some(403));
    assert!(!err.to_string().contains("marker"));
    assert_eq!(uses_left(&e, &accessor).await, Some(1));

    // The last use works; then the vault itself refuses the token and forgets its accessor.
    e.kh.read_with_loan(&issued.token, &key, use_ref(3))
        .await
        .unwrap();
    let err =
        e.kh.read_with_loan(&issued.token, &key, use_ref(4))
            .await
            .unwrap_err();
    assert_eq!(err.status(), Some(403));
    // It forgets it a moment later, and says -1 until then.
    for _ in 0..100 {
        if uses_left(&e, &accessor).await != Some(-1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(uses_left(&e, &accessor).await, None);
    assert_eq!(
        e.kh.revoke_accessor(&accessor).await.unwrap(),
        Revoked::AlreadyGone
    );
}

#[tokio::test]
async fn take_back_ends_access_at_once() {
    let Some(e) = env() else { return };
    let key = new_key();
    e.kh.write_key(&key, &SecretValue::new("v".into()))
        .await
        .unwrap();
    let terms = LoanTerms {
        key,
        loan: loan("L-back"),
        uses: 5,
        ttl: Duration::from_secs(300),
    };
    let issued =
        e.kh.unwrap_loan(&terms, e.kh.mint_loan(&terms).await.unwrap())
            .await
            .unwrap();
    assert_eq!(
        e.kh.revoke_accessor(&issued.accessor).await.unwrap(),
        Revoked::Now
    );
    let err =
        e.kh.read_with_loan(&issued.token, &key, use_ref(1))
            .await
            .unwrap_err();
    assert_eq!(err.status(), Some(403));
    assert_eq!(
        e.kh.revoke_accessor(&issued.accessor).await.unwrap(),
        Revoked::AlreadyGone
    );
}

#[tokio::test]
async fn a_read_of_a_deleted_key_still_spends_one_use() {
    let Some(e) = env() else { return };
    let key = new_key();
    e.kh.write_key(&key, &SecretValue::new("v".into()))
        .await
        .unwrap();
    let terms = LoanTerms {
        key,
        loan: loan("L-gone"),
        uses: 2,
        ttl: Duration::from_secs(300),
    };
    let issued =
        e.kh.unwrap_loan(&terms, e.kh.mint_loan(&terms).await.unwrap())
            .await
            .unwrap();
    e.kh.delete_key(&key).await.unwrap();
    assert!(
        e.kh.read_with_loan(&issued.token, &key, use_ref(1))
            .await
            .is_err()
    );
    assert_eq!(uses_left(&e, &issued.accessor).await, Some(1));
    e.kh.revoke_accessor(&issued.accessor).await.unwrap();
}

#[tokio::test]
async fn an_unwrapped_token_is_unwrapped_once() {
    let Some(e) = env() else { return };
    let key = new_key();
    let terms = LoanTerms {
        key,
        loan: loan("L-wrap"),
        uses: 1,
        ttl: Duration::from_secs(120),
    };
    let wrapped = e.kh.mint_loan(&terms).await.unwrap();
    let (status, _) = raw(
        &e,
        wrapped.wrapping.expose(),
        "POST",
        "sys/wrapping/unwrap",
        None,
    )
    .await;
    assert_eq!(status, 200);
    let acc = wrapped.accessor.clone();
    assert!(
        e.kh.unwrap_loan(&terms, wrapped).await.is_err(),
        "a wrapping token must work once"
    );
    e.kh.revoke_accessor(&acc).await.unwrap();
}

#[tokio::test]
async fn a_token_with_extra_identity_policies_is_revoked() {
    let Some(e) = env() else { return };
    let key = new_key();
    e.kh.write_key(&key, &SecretValue::new("v".into()))
        .await
        .unwrap();
    let terms = LoanTerms {
        key,
        loan: loan("L-ident"),
        uses: 1,
        ttl: Duration::from_secs(120),
    };
    let first =
        e.kh.unwrap_loan(&terms, e.kh.mint_loan(&terms).await.unwrap())
            .await
            .unwrap();
    let entity =
        e.kh.lookup_accessor(&first.accessor)
            .await
            .unwrap()
            .unwrap()
            .entity_id;
    e.kh.revoke_accessor(&first.accessor).await.unwrap();

    // Someone with admin rights attaches a policy to the key's entity.
    let (s, _) = raw(
        &e,
        &e.root,
        "POST",
        &format!("identity/entity/id/{entity}"),
        Some(json!({"policies": ["kh-observe"]})),
    )
    .await;
    assert!(s == 200 || s == 204, "{s}");

    let wrapped = e.kh.mint_loan(&terms).await.unwrap();
    let acc = wrapped.accessor.clone();
    match e.kh.unwrap_loan(&terms, wrapped).await {
        Err(VaultError::IssuedTokenMismatch { field, revoked }) => {
            assert!(
                field == "policies" || field == "identity policies",
                "{field}"
            );
            assert!(revoked);
        }
        other => panic!("expected a mismatch, got {other:?}"),
    }
    assert_eq!(
        uses_left(&e, &acc).await,
        None,
        "the mismatched token must be revoked"
    );
    let report = e.observer.check_layout(&layout(&e).await).await;
    assert!(
        report
            .drift
            .iter()
            .any(|d| d.what == format!("entity {entity}")),
        "{report:#?}"
    );
    let (s, _) = raw(
        &e,
        &e.root,
        "POST",
        &format!("identity/entity/id/{entity}"),
        Some(json!({"policies": []})),
    )
    .await;
    assert!(s == 200 || s == 204, "{s}");
}

#[tokio::test]
async fn drift_is_reported() {
    let Some(e) = env() else { return };
    let expected = layout(&e).await;

    // A widened loan policy.
    let wide = format!(
        "{}\npath \"kv/data/*\" {{ capabilities = [\"read\"] }}\n",
        loan_policy(&expected.token_auth_accessor)
    );
    raw(
        &e,
        &e.root,
        "PUT",
        &format!("sys/policies/acl/{LOAN_POLICY}"),
        Some(json!({ "policy": wide })),
    )
    .await;
    // A loosened role.
    raw(
        &e,
        &e.root,
        "POST",
        "auth/token/roles/kh-loan",
        Some(json!({ "allowed_entity_aliases": ["*"] })),
    )
    .await;

    let report = e.observer.check_layout(&expected).await;
    let what: Vec<&str> = report.drift.iter().map(|d| d.what.as_str()).collect();

    // Put it back before asserting, so a failure leaves the vault usable.
    let original = loan_policy(&expected.token_auth_accessor);
    raw(
        &e,
        &e.root,
        "PUT",
        &format!("sys/policies/acl/{LOAN_POLICY}"),
        Some(json!({ "policy": original })),
    )
    .await;
    raw(
        &e,
        &e.root,
        "POST",
        "auth/token/roles/kh-loan",
        Some(json!({ "allowed_entity_aliases": ["k_*"] })),
    )
    .await;

    assert!(what.contains(&"policy kh-loan-read"), "{report:#?}");
    assert!(what.contains(&"role kh-loan"), "{report:#?}");
    assert!(e.observer.check_layout(&expected).await.is_clean());

    // Missing audit devices are drift too.
    let mut more = expected.clone();
    more.audit_devices.push(kh_vault::layout::AuditDevice {
        path: "socket/".into(),
        kind: "socket".into(),
        options: [].into(),
    });
    let r = e.observer.check_layout(&more).await;
    assert_eq!(r.drift.len(), 1, "{r:#?}");

    // So is an audit log that goes to another file.
    let mut moved = expected.clone();
    moved.audit_devices = Layout::audit_devices_with("/somewhere/else.log");
    let r = e.observer.check_layout(&moved).await;
    assert_eq!(r.drift.len(), 1, "{r:#?}");
    assert_eq!(r.drift[0].what, "audit device file/");
}

#[tokio::test]
async fn every_token_can_renew_itself() {
    let Some(e) = env() else { return };
    for c in [&e.kh, &e.observer, &e.snapshot] {
        assert!(c.lookup_self().await.unwrap().renewable);
        c.renew_self().await.unwrap();
    }
}

#[tokio::test]
async fn old_versions_cannot_be_read() {
    let Some(e) = env() else { return };
    let key = new_key();
    e.kh.write_key(&key, &SecretValue::new("old-marker".into()))
        .await
        .unwrap();
    e.kh.write_key(&key, &SecretValue::new("new-marker".into()))
        .await
        .unwrap();
    let terms = LoanTerms {
        key,
        loan: loan("L-ver"),
        uses: 3,
        ttl: Duration::from_secs(120),
    };
    let issued =
        e.kh.unwrap_loan(&terms, e.kh.mint_loan(&terms).await.unwrap())
            .await
            .unwrap();
    for v in ["1", "2"] {
        let (s, body) = raw(
            &e,
            issued.token.expose(),
            "GET",
            &format!("kv/data/kh/{key}?version={v}"),
            None,
        )
        .await;
        assert_ne!(s, 200, "version={v} must be denied");
        assert!(!body.to_string().contains("marker"));
    }
    assert_eq!(
        e.kh.read_with_loan(&issued.token, &key, use_ref(1))
            .await
            .unwrap()
            .expose(),
        "new-marker"
    );
    e.kh.revoke_accessor(&issued.accessor).await.unwrap();
}

#[tokio::test]
async fn snapshots_are_taken_kept_and_pruned() {
    use kh_vault::snapshot::SnapshotStore;
    let Some(e) = env() else { return };
    let dir = tempfile::tempdir().unwrap();
    let store = SnapshotStore::open(dir.path().join("snapshots"), 2).unwrap();
    // The other tokens cannot take one.
    assert!(e.kh.save_snapshot(&store).await.is_err());
    assert!(e.observer.save_snapshot(&store).await.is_err());

    if !std::env::var("KH_TEST_RAFT").is_ok_and(|v| v == "1") {
        // Dev servers keep storage in memory: no snapshot, and nothing left on disk.
        assert!(e.snapshot.snapshot_run(&store).await.result.is_err());
        assert!(store.list().unwrap().is_empty());
        assert_eq!(
            std::fs::read_dir(dir.path().join("snapshots"))
                .unwrap()
                .count(),
            0
        );
        return;
    }
    let mut taken = Vec::new();
    for _ in 0..3 {
        let run = e.snapshot.snapshot_run(&store).await;
        let file = run.result.unwrap();
        assert!(file.bytes > 100);
        let head = std::fs::read(dir.path().join("snapshots").join(&file.name)).unwrap();
        assert_eq!(&head[..2], &[0x1f, 0x8b]);
        taken.push(file.name);
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    let left: Vec<String> = store.list().unwrap().into_iter().map(|f| f.name).collect();
    assert_eq!(left, vec![taken[2].clone(), taken[1].clone()]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("snapshots").join(&taken[2]))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[tokio::test]
async fn the_drift_runner_reports_changes() {
    let Some(e) = env() else { return };
    let observer = std::sync::Arc::new(
        VaultClient::new(&VaultConfig {
            token_file: std::env::var("KH_TEST_VAULT_OBSERVER_TOKEN_FILE")
                .unwrap()
                .into(),
            addr: e.addr.parse().unwrap(),
            ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
            data_dir: e._data.path().to_owned(),
            timeout: Duration::from_secs(10),
        })
        .unwrap(),
    );
    let mut runs =
        kh_vault::drift::schedule_drift(observer, layout(&e).await, Duration::from_millis(300));
    let first = runs.recv().await.unwrap();
    assert!(first.report.is_clean() && !first.changed, "{first:#?}");

    raw(
        &e,
        &e.root,
        "POST",
        "auth/token/roles/kh-loan",
        Some(json!({ "orphan": false })),
    )
    .await;
    let second = runs.recv().await.unwrap();
    raw(
        &e,
        &e.root,
        "POST",
        "auth/token/roles/kh-loan",
        Some(json!({ "orphan": true })),
    )
    .await;
    assert!(second.changed && !second.report.is_clean(), "{second:#?}");
    let third = runs.recv().await.unwrap();
    assert!(third.changed && third.report.is_clean(), "{third:#?}");
    let fourth = runs.recv().await.unwrap();
    assert!(!fourth.changed, "{fourth:#?}");
}

#[tokio::test]
async fn metrics_show_seal_state_and_token_ttl() {
    let Some(e) = env() else { return };
    for c in [&e.kh, &e.observer, &e.snapshot] {
        let m = c.metrics().await;
        assert_eq!(m.seal, kh_vault::health::SealState::Unsealed);
        assert_eq!(m.seal.sealed_gauge(), 0);
        let ttl = m.token_ttl_seconds.unwrap();
        assert!(ttl > 0 && ttl <= 168 * 3600, "{ttl}");
        assert!(m.token_renewable);
    }
}

#[tokio::test]
async fn drift_catches_a_key_entity_whose_alias_is_not_a_key_id() {
    let Some(e) = env() else { return };
    // Mint straight through the role with a bad alias, which Keyholder itself never sends.
    let kh_token =
        std::fs::read_to_string(std::env::var("KH_TEST_VAULT_TOKEN_FILE").unwrap()).unwrap();
    let (s, body) = raw(
        &e,
        kh_token.trim(),
        "POST",
        "auth/token/create/kh-loan",
        Some(json!({"entity_alias": "k_*", "num_uses": 1, "ttl": "60s"})),
    )
    .await;
    assert_eq!(s, 200, "{body}");
    let entity = body["auth"]["entity_id"].as_str().unwrap().to_owned();

    let report = e.observer.check_layout(&layout(&e).await).await;
    raw(
        &e,
        &e.root,
        "DELETE",
        &format!("identity/entity/id/{entity}"),
        None,
    )
    .await;
    assert!(
        report
            .drift
            .iter()
            .any(|d| d.what == format!("entity {entity}")
                && d.detail.contains("not a canonical key id")),
        "{report:#?}"
    );
    assert!(e.observer.check_layout(&layout(&e).await).await.is_clean());
}

#[tokio::test]
async fn a_mark_is_left_and_read_back_without_a_new_right() {
    let Some(e) = env() else { return };
    let before = e.kh.newest_mark().await.unwrap();
    let epoch = before.map_or(0, |m| m.epoch) + 1;
    let mark = |seq: i64, code: Option<&str>| Mark {
        epoch,
        seq,
        hash: format!("{seq:064x}"),
        code: code.map(str::to_owned),
    };
    for m in [
        mark(9, None),
        mark(10, Some("rc_01jfq2z8x3m4n5p6q7r8s9t0vw")),
    ] {
        e.kh.leave_mark(&m).await.unwrap();
        assert_eq!(e.kh.newest_mark().await.unwrap(), Some(m));
    }
    // Only the newest is kept.
    let (status, list) = raw(&e, &e.root, "LIST", "kv/metadata/kh/mark", None).await;
    assert_eq!(status, 200);
    assert_eq!(list["data"]["keys"].as_array().unwrap().len(), 1, "{list}");
    // The layout is the one it was, and neither token can read or write what it should not.
    assert!(e.observer.check_layout(&layout(&e).await).await.is_clean());
    assert!(e.observer.leave_mark(&mark(11, None)).await.is_err());
    assert!(e.observer.newest_mark().await.is_err());
}
