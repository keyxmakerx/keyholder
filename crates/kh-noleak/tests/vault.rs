//! No-leak scenarios for `kh-vault`.
//!
//! Offline: secret types, errors from every call against an unreachable vault, configuration
//! errors and token files at rest, with a negative control that writes a marker into a token
//! directory on purpose.
//!
//! Against a real vault (when `KH_TEST_VAULT_ADDR` is set, as in the `real-vault` CI job, see
//! `tests/vault-probe/run.sh`): the full write, mint, unwrap, read, refuse, take-back path, the
//! drift report, and the vault's own audit log. `KH_TEST_AUDIT_CMD` is a shell command that prints
//! the audit log; the scenario scans its output after the run.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kh_noleak::{Harness, Shape};
use kh_vault::layout::Layout;
use kh_vault::tokenfile::{FileKey, TokenFiles};
use kh_vault::{
    Accessor, KeyId, LoanId, LoanTerms, LoanToken, SecretValue, UseId, VaultClient, VaultConfig,
    VaultToken, WrappingToken,
};

fn now_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap()
}

fn random10() -> [u8; 10] {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos()
        .to_le_bytes();
    let c = std::process::id().to_le_bytes();
    [n[0], n[1], n[2], n[3], c[0], c[1], c[2], c[3], 0x5a, 0xa5]
}

fn key() -> KeyId {
    KeyId::from_parts(now_ms(), random10()).unwrap()
}

fn loan_id() -> LoanId {
    LoanId::from_parts(now_ms(), random10()).unwrap()
}

fn use_id() -> UseId {
    UseId::from_parts(now_ms(), random10()).unwrap()
}

fn config(addr: &str, token_file: PathBuf, data: PathBuf) -> VaultConfig {
    VaultConfig {
        addr: addr.parse().unwrap(),
        ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
        token_file,
        data_dir: data,
        timeout: Duration::from_secs(5),
    }
}

#[test]
fn secret_types_never_show_their_contents() {
    let mut h = Harness::new();
    let v = h.plant("secret value", Shape::Secret);
    let t = h.plant("vault token", Shape::VaultToken);
    h.observe_debug("SecretValue Debug", &SecretValue::new(v.value().into()));
    h.observe_debug("LoanToken Debug", &LoanToken::new(t.value().into()));
    h.observe_debug("VaultToken Debug", &VaultToken::new(t.value().into()));
    h.observe_debug("WrappingToken Debug", &WrappingToken::new(t.value().into()));
    h.observe_debug(
        "FileKey Debug",
        &FileKey::derive(&VaultToken::new(t.value().into())),
    );
    h.assert_clean();
}

#[tokio::test]
async fn errors_from_an_unreachable_vault_do_not_echo_secrets() {
    let mut h = Harness::new();
    let value = h.plant("secret value", Shape::Secret);
    let kh_token = h.plant("lending token", Shape::VaultToken);
    let loan_token = h.plant("loan token", Shape::VaultToken);

    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let token_file = root.path().join("vault-token");
    std::fs::write(&token_file, format!("{}\n", kh_token.value())).unwrap();

    // Port 9 (discard) on loopback: nothing answers.
    let client = VaultClient::new(&config(
        "http://127.0.0.1:9",
        token_file.clone(),
        data.clone(),
    ))
    .unwrap();
    h.observe_debug("VaultClient Debug", &client);

    let k = key();
    let err = client
        .write_key(&k, &SecretValue::new(value.value().into()))
        .await
        .unwrap_err();
    h.observe_value("write_key error", &err);
    let terms = LoanTerms {
        key: k,
        loan: loan_id(),
        uses: 1,
        ttl: Duration::from_secs(60),
    };
    h.observe_value(
        "mint_loan error",
        &client.mint_loan(&terms).await.unwrap_err(),
    );
    let err = client
        .read_with_loan(&LoanToken::new(loan_token.value().into()), &k, use_id())
        .await
        .unwrap_err();
    h.observe_value("read_with_loan error", &err);
    h.observe_value(
        "lookup_self error",
        &client.lookup_self().await.unwrap_err(),
    );
    h.observe_value(
        "check_server error",
        &client.check_server(false).await.unwrap_err(),
    );
    let report = client
        .check_layout(&Layout {
            token_auth_accessor: "auth_token_x".into(),
            audit_devices: Layout::default_audit_devices(),
            allow_weak_vault: false,
        })
        .await;
    h.observe_debug("drift report", &report);

    // Unsafe settings are refused without echoing the token file's contents.
    let inside = data.join("vault-token");
    std::fs::write(&inside, kh_token.value()).unwrap();
    let err = VaultClient::new(&config("http://127.0.0.1:9", inside, data.clone())).unwrap_err();
    h.observe_value("token file inside /data error", &err);
    let spaced = root.path().join("two-tokens");
    std::fs::write(
        &spaced,
        format!("{} {}", kh_token.value(), loan_token.value()),
    )
    .unwrap();
    let err = VaultClient::new(&config("http://127.0.0.1:9", spaced, data.clone())).unwrap_err();
    h.observe_value("malformed token file error", &err);
    let err = VaultClient::new(&config(
        &format!("http://u:{}@127.0.0.1:9", kh_token.value()),
        token_file,
        data,
    ))
    .unwrap_err();
    h.observe_value("credentials in address error", &err);
    h.assert_clean();
}

#[test]
fn token_files_hold_no_marker_at_rest() {
    let mut h = Harness::new();
    let kh_token = h.plant("lending token", Shape::VaultToken);
    let loan_token = h.plant("loan token", Shape::VaultToken);
    let data = tempfile::tempdir().unwrap();
    let files = TokenFiles::open(
        data.path().join("tokens"),
        FileKey::derive(&VaultToken::new(kh_token.value().into())),
    )
    .unwrap();
    let acc = Accessor::parse("neNZ34lhJGtzbEHfmtnUqAKL").unwrap();
    let (l1, l2) = (
        loan_id(),
        LoanId::from_parts(now_ms() + 1, random10()).unwrap(),
    );
    files
        .write(l1, &acc, &LoanToken::new(loan_token.value().into()))
        .unwrap();
    files
        .write(l2, &acc, &LoanToken::new(loan_token.value().into()))
        .unwrap();
    // Reading a file under the wrong accessor fails without saying what was inside.
    let wrong = Accessor::parse("other").unwrap();
    h.observe_value(
        "token file read error",
        &files.read(l1, &wrong).unwrap_err(),
    );
    h.observe_debug("TokenFiles Debug", &files);
    h.observe_dir("/data", data.path()).unwrap();
    h.assert_clean();
}

#[test]
fn negative_control_a_plain_token_file_is_caught() {
    let mut h = Harness::new();
    let loan_token = h.plant("loan token", Shape::VaultToken);
    let data = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(data.path().join("tokens")).unwrap();
    std::fs::write(data.path().join("tokens/leaked.tok"), loan_token.value()).unwrap();
    h.observe_dir("/data", data.path()).unwrap();
    assert!(
        h.check().is_err(),
        "the harness must see a token written in the clear"
    );
}

/// The full path against a real vault, then the vault's own audit log.
#[tokio::test]
async fn a_real_vault_round_trip_leaks_nothing() {
    let Ok(addr) = std::env::var("KH_TEST_VAULT_ADDR") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
        );
        eprintln!("skipped: KH_TEST_VAULT_ADDR is not set");
        return;
    };
    let mut h = Harness::new();
    let value = h.plant("secret value", Shape::Secret);
    let other_value = h.plant("other secret value", Shape::Secret);
    let replaced = h.plant("replaced value", Shape::Secret);

    let data = tempfile::tempdir().unwrap();
    let lending = std::env::var("KH_TEST_VAULT_TOKEN_FILE").unwrap();
    let observer = std::env::var("KH_TEST_VAULT_OBSERVER_TOKEN_FILE").unwrap();
    let kh = VaultClient::new(&config(&addr, lending.clone().into(), data.path().into())).unwrap();
    let obs = VaultClient::new(&config(&addr, observer.into(), data.path().into())).unwrap();
    let lending_token =
        VaultToken::new(std::fs::read_to_string(&lending).unwrap().trim().to_owned());
    let files =
        TokenFiles::open(data.path().join("tokens"), FileKey::derive(&lending_token)).unwrap();

    let (k, other) = (key(), KeyId::from_parts(now_ms() + 1, random10()).unwrap());
    kh.write_key(&k, &SecretValue::new(value.value().into()))
        .await
        .unwrap();
    kh.write_key(&other, &SecretValue::new(other_value.value().into()))
        .await
        .unwrap();

    let terms = LoanTerms {
        key: k,
        loan: loan_id(),
        uses: 3,
        ttl: Duration::from_secs(120),
    };
    let wrapped = kh.mint_loan(&terms).await.unwrap();
    h.observe_debug("WrappedLoan Debug", &wrapped);
    let issued = kh.unwrap_loan(&terms, wrapped).await.unwrap();
    h.observe_debug("IssuedLoan Debug", &issued);
    files
        .write(terms.loan, &issued.accessor, &issued.token)
        .unwrap();
    let token = files.read(terms.loan, &issued.accessor).unwrap();

    let got = kh.read_with_loan(&token, &k, use_id()).await.unwrap();
    assert_eq!(
        got.expose(),
        value.value(),
        "the read must return the planted value"
    );
    h.observe_debug("read value Debug", &got);
    h.observe_value(
        "read of another key error",
        &kh.read_with_loan(&token, &other, use_id())
            .await
            .unwrap_err(),
    );
    let info = kh.lookup_accessor(&issued.accessor).await.unwrap();
    h.observe_debug("TokenInfo Debug", &info);
    kh.revoke_accessor(&issued.accessor).await.unwrap();
    h.observe_value(
        "read after take-back error",
        &kh.read_with_loan(&token, &k, use_id()).await.unwrap_err(),
    );
    files.delete(terms.loan).unwrap();

    // The value is replaced (Keys, "Replace value"), and the next loan reads only the new one.
    kh.write_key(&k, &SecretValue::new(replaced.value().into()))
        .await
        .unwrap();
    let terms = LoanTerms {
        key: k,
        loan: loan_id(),
        uses: 1,
        ttl: Duration::from_secs(120),
    };
    let wrapped = kh.mint_loan(&terms).await.unwrap();
    let issued = kh.unwrap_loan(&terms, wrapped).await.unwrap();
    let got = kh
        .read_with_loan(&issued.token, &k, use_id())
        .await
        .unwrap();
    assert_eq!(
        got.expose(),
        replaced.value(),
        "the read must return the new value"
    );
    kh.revoke_accessor(&issued.accessor).await.unwrap();

    let layout = Layout {
        token_auth_accessor: obs.token_auth_accessor().await.unwrap(),
        audit_devices: Layout::default_audit_devices(),
        allow_weak_vault: std::env::var("KH_TEST_WEAK_VAULT").is_ok_and(|v| v == "1"),
    };
    h.observe_debug("drift report", &obs.check_layout(&layout).await);
    h.observe_dir("/data", data.path()).unwrap();

    if let Ok(cmd) = std::env::var("KH_TEST_AUDIT_CMD") {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&cmd)
            .output()
            .unwrap();
        assert!(out.status.success(), "the audit command failed");
        assert!(!out.stdout.is_empty(), "the audit log is empty");
        h.observe("vault audit log", &out.stdout);
    } else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_AUDIT_CMD is not"
        );
    }
    h.assert_clean();
}
