//! First-run vault setup from the wizard, against a real, new vault: initialise it with 3 keys of which 2 unseal,
//! lay it out, write the three tokens, revoke root, and hand over to the full server. The keys are shown once and
//! never reach the database, the data directory or the secrets folder.
//!
//! Needs an uninitialised vault, which `tests/vault-probe/run.sh` starts: `KH_TEST_FRESH_VAULT_ADDR`,
//! `KH_TEST_FRESH_VAULT_CA` for https, `KH_TEST_FRESH_VAULT_KIND=vault` for HashiCorp Vault and `KH_TEST_WEAK_VAULT`
//! for Vault 1.x. Without it it skips, unless `KH_REQUIRE_VAULT` is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use kh_server::config::VaultSetupConfig;
use kh_server::setup::vault::VaultSetup;
use kh_vault::layout::Layout;
use kh_vault::unseal::UnsealShare;
use kh_vault::{VaultClient, VaultConfig};
use zeroize::Zeroizing;

fn keys(body: &str) -> Vec<String> {
    let start = r#"<li class="kh-secret kh-mono">"#;
    body.match_indices(start)
        .map(|(i, _)| {
            let rest = &body[i + start.len()..];
            rest[..rest.find('<').unwrap()].to_owned()
        })
        .collect()
}

fn dump(dir: &std::path::Path, out: &mut Vec<u8>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            dump(&p, out);
        } else if let Ok(b) = std::fs::read(&p) {
            out.extend_from_slice(&b);
        }
    }
}

#[tokio::test]
async fn set_up_a_new_vault_from_the_wizard() {
    let Ok(addr) = std::env::var("KH_TEST_FRESH_VAULT_ADDR") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_FRESH_VAULT_ADDR is not"
        );
        eprintln!("skipped: KH_TEST_FRESH_VAULT_ADDR is not set");
        return;
    };
    let weak = std::env::var("KH_TEST_WEAK_VAULT").is_ok_and(|v| !v.is_empty());
    let _ = kh_server::alerts::http_client().unwrap();
    let root = std::env::temp_dir().join(format!("kh-init-{}", ulid::Ulid::generate()));
    let (data, secrets) = (root.join("data"), root.join("secrets"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&secrets).unwrap();
    let vault = VaultConfig {
        addr: addr.parse().unwrap(),
        ca_file: std::env::var("KH_TEST_FRESH_VAULT_CA")
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from),
        token_file: secrets.join("vault-token"),
        data_dir: data.clone(),
        timeout: Duration::from_secs(10),
    };
    let setup_cfg = VaultSetupConfig {
        vault: vault.clone(),
        secrets_dir: secrets.clone(),
    };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let mut cfg = kh_server::config::Config::new(&origin, "127.0.0.1:0", data.clone()).unwrap();
    cfg.vault_setup = Some(setup_cfg.clone());
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let reload = Arc::new(tokio::sync::Notify::new());
    let setup = Arc::new(VaultSetup::new(setup_cfg, reload.clone()).unwrap());
    let app = kh_server::web::App::for_vault_setup(cfg, store.clone(), setup).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            kh_server::web::router(app)
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let mut b = kh_testkit::Browser::new(url::Url::parse(&origin).unwrap()).unwrap();
    // Without a setup session the vault step sends you to the code.
    assert_eq!(b.get("/setup/vault").await.unwrap().location(), "/setup");
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    b.get("/setup").await.unwrap();
    let r = b
        .post_form("/setup/code", &[("code", &code)])
        .await
        .unwrap();
    assert_eq!(r.location(), "/setup/owner");
    assert_eq!(
        b.get("/setup/owner").await.unwrap().location(),
        "/setup/vault"
    );
    let page = b.get("/setup/vault").await.unwrap();
    assert!(page.body.contains(r#"id="vault-init""#), "{}", page.body);
    // An owner cannot be made before the vault.
    let early = b
        .post_json("/setup/owner/start", &serde_json::json!({ "name": "Sam" }))
        .await
        .unwrap();
    assert_eq!(early.status, reqwest::StatusCode::CONFLICT);

    // One key of three is too few to ask for.
    let r = b
        .post_form("/setup/vault/init", &[("shares", "3"), ("threshold", "1")])
        .await
        .unwrap();
    assert!(r.body.contains("at least 2"), "{}", r.body);
    assert!(keys(&r.body).is_empty());

    let r = b
        .post_form("/setup/vault/init", &[("shares", "3"), ("threshold", "2")])
        .await
        .unwrap();
    assert_eq!(r.status, reqwest::StatusCode::OK);
    let shares = keys(&r.body);
    assert_eq!(shares.len(), 3, "{}", r.body);
    assert!(
        r.body.contains(r#"id="vault-status" data-state="done""#),
        "{}",
        r.body
    );
    assert!(r.body.contains("Any 2 of these 3 keys"));

    // The tokens are on disk, for the owner only.
    for name in ["vault-token", "observer-token", "snapshot-token"] {
        let m = std::fs::metadata(secrets.join(name)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600, "{name}");
        assert!(m.len() > 10, "{name}");
    }
    // Until one key is typed back, the keys stay in memory and on the page, so a closed tab loses nothing.
    let again = b.get("/setup/vault").await.unwrap();
    assert!(
        again.body.contains(r#"data-state="done""#),
        "{}",
        again.body
    );
    assert_eq!(keys(&again.body), shares);
    let confirm = b.get("/setup/vault/confirm").await.unwrap();
    assert!(keys(&confirm.body).is_empty());
    let ask: usize = {
        let pat = r#"data-ask=""#;
        let i = confirm.body.find(pat).expect("no key asked for") + pat.len();
        confirm.body[i..i + 1].parse().unwrap()
    };
    assert!((1..=3).contains(&ask));
    // A wrong key, even another real one, is refused and nothing restarts.
    let other = &shares[ask % 3];
    let wrong = b
        .post_form("/setup/vault/done", &[("share", other)])
        .await
        .unwrap();
    assert!(
        wrong.body.contains(&format!("That is not key {ask}")),
        "{}",
        wrong.body
    );
    assert!(!wrong.body.contains(r#"id="vault-wait""#));
    let done = b
        .post_form(
            "/setup/vault/done",
            &[("share", &format!(" {} ", shares[ask - 1]))],
        )
        .await
        .unwrap();
    assert!(done.body.contains(r#"id="vault-wait""#), "{}", done.body);
    tokio::time::timeout(Duration::from_secs(5), reload.notified())
        .await
        .expect("the server was not told to restart");
    // Typed back, the keys are gone: the page no longer has them.
    let after = b.get("/setup/vault").await.unwrap();
    assert!(keys(&after.body).is_empty());
    assert!(!after.body.contains(&shares[0]));

    // The events record each step and none of the keys.
    let kinds: Vec<String> =
        sqlx::query_scalar("SELECT kind FROM events WHERE kind LIKE 'vault.%' ORDER BY seq")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(
        kinds,
        [
            "vault.initialized",
            "vault.root_bounded",
            "vault.laid_out",
            "vault.tokens_written",
            "vault.root_revoked",
            "vault.keys_confirmed"
        ],
    );
    drop(store);
    let mut everything = Vec::new();
    dump(&data, &mut everything);
    dump(&secrets, &mut everything);
    let everything = String::from_utf8_lossy(&everything);
    for s in &shares {
        assert!(!everything.contains(s.as_str()), "a key reached the disk");
    }

    // The tokens work, with exactly the rights decision 0001 gives.
    let lending = VaultClient::new(&vault).unwrap();
    lending.check_lending_token().await.unwrap();
    let observer = VaultClient::new(&VaultConfig {
        token_file: secrets.join("observer-token"),
        ..vault.clone()
    })
    .unwrap();
    let expected = Layout {
        token_auth_accessor: observer.token_auth_accessor().await.unwrap(),
        audit_devices: Layout::default_audit_devices(),
        allow_weak_vault: weak,
    };
    let report = observer.check_layout(&expected).await;
    // HashiCorp Vault takes audit devices only through the API, which Keyholder leaves to the operator.
    for d in &report.drift {
        assert!(
            d.what.starts_with("audit device") && addr_is_vault(),
            "unexpected drift: {d:?}"
        );
    }

    // Sealed again, any two of the three keys open it.
    lending.seal().await.unwrap();
    let tokenless = VaultClient::without_token(&vault).unwrap();
    assert!(tokenless.seal_progress().await.unwrap().sealed);
    for s in &shares[1..] {
        let share = UnsealShare::parse(Zeroizing::new(s.clone())).unwrap();
        tokenless.submit_unseal_share(&share).await.unwrap();
    }
    let p = tokenless.seal_progress().await.unwrap();
    assert!(!p.sealed);
    assert_eq!((p.threshold, p.shares), (2, 3));
    let _ = std::fs::remove_dir_all(&root);
}

/// Whether the fresh vault is HashiCorp Vault, which run.sh says with `KH_TEST_FRESH_VAULT_KIND`.
fn addr_is_vault() -> bool {
    std::env::var("KH_TEST_FRESH_VAULT_KIND").is_ok_and(|k| k == "vault")
}
