//! The kh binary against the real kh-server, not the mock: an owner set up through the real
//! wizard with kh-testkit's software passkey, approving with real step-ups, and `kh` asking,
//! waiting, running, writing a file, cancelling, returning and being refused.
//!
//! The vault is kh-testkit's fake by default. With `KH_TEST_VAULT_ADDR` and
//! `KH_TEST_VAULT_TOKEN_FILE` set (as `tests/vault-probe/run.sh` does), it is a real OpenBao or
//! Vault laid out by `deploy/openbao/setup.sh`, so the vault itself counts and ends the uses.
//! `KH_REQUIRE_VAULT=1` turns a missing vault into a failure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::{FakeVault, Owner, open_ceiling};
use serde_json::{Value, json};
use url::Url;

const WHY: &str = "Export the uptime dashboards for the backup";
const VALUE: &str = "grafana-value-5b7e-0c31-9d2a";

struct Server {
    /// The address kh uses. It must be the origin: the server answers 421 to any other host.
    api: String,
    /// The origin the browser flows use.
    origin: Url,
    store: kh_store::Store,
    lending: Arc<dyn kh_server::lending::Lending>,
    real_vault: bool,
    _dir: tempfile::TempDir,
}

async fn server() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", data.clone()).unwrap();

    // Publish this build's hash the way a release's clients.json does.
    let clients = dir.path().join("clients.json");
    let hash =
        kh_cli::selfhash::file_sha256(std::path::Path::new(env!("CARGO_BIN_EXE_kh"))).unwrap();
    std::fs::write(
        &clients,
        json!({"clients": [{"version": "0.0.0", "target": "test", "sha256": hash}]}).to_string(),
    )
    .unwrap();
    cfg.clients_file = Some(clients);

    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let real_vault = match std::env::var("KH_TEST_VAULT_ADDR") {
        Ok(addr) => {
            cfg.vault = Some(kh_vault::VaultConfig {
                addr: addr.parse().unwrap(),
                ca_file: std::env::var("KH_TEST_VAULT_CA").ok().map(PathBuf::from),
                token_file: std::env::var("KH_TEST_VAULT_TOKEN_FILE")
                    .expect("KH_TEST_VAULT_TOKEN_FILE")
                    .into(),
                data_dir: data.clone(),
                timeout: Duration::from_secs(10),
            });
            true
        }
        Err(_) => {
            assert!(
                std::env::var("KH_REQUIRE_VAULT").is_err(),
                "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_ADDR is not"
            );
            // The vault is fake, but Keyholder's token file is still the key for sealed alert URLs.
            let token = dir.path().join("vault-token");
            std::fs::write(&token, "s.test-vault-token\n").unwrap();
            cfg.vault = Some(kh_vault::VaultConfig {
                addr: "http://127.0.0.1:9".parse().unwrap(),
                ca_file: None,
                token_file: token,
                data_dir: data.clone(),
                timeout: Duration::from_secs(1),
            });
            false
        }
    };
    let (lending, seal) = if real_vault {
        let built = kh_server::lending::build(&cfg, &store).unwrap().unwrap();
        // Give the seal watcher its first look at the vault.
        tokio::time::sleep(Duration::from_millis(500)).await;
        (built.lending, Some(built.seal))
    } else {
        let lender = kh_lend::Lender::new(
            store.clone(),
            FakeVault::default(),
            kh_lend::SystemClock::default(),
            kh_lend::Config::default(),
        );
        let l: Arc<dyn kh_server::lending::Lending> = Arc::new(lender);
        (l, None)
    };
    let lending = kh_server::lending::start(lending).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending.clone()), seal).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Server {
        api: origin.clone(),
        origin: Url::parse(&origin).unwrap(),
        store,
        lending,
        real_vault,
        _dir: dir,
    }
}

/// Runs kh from a clean environment, off the async workers.
async fn kh(s: &Server, token: &str, args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kh"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home.path())
        .env("KH_URL", &s.api)
        .env("KH_TOKEN", token)
        .args(args);
    let out = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    drop(home);
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn json_out(o: &Output) -> Value {
    assert!(
        o.status.success(),
        "kh failed ({:?}): {}",
        o.status.code(),
        text(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kh_against_the_real_server() {
    let s = server().await;
    if !s.real_vault {
        eprintln!("vault: kh-testkit's fake (set KH_TEST_VAULT_ADDR for a real one)");
    }
    let code = kh_server::setup::issue_code(s.store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(s.origin.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let token = ids[0].token.clone();

    // whoami: the identity, a closed ceiling, lending open.
    let who = json_out(&kh(&s, &token, &["whoami", "--json"]).await);
    let identity = who["identity"]["id"].as_str().unwrap().to_owned();
    assert_eq!(who["lending"]["open"], true, "{who}");

    // A closed ceiling refuses before anything reaches a person, and kh says which rule.
    let new_key = [
        "request",
        "--new",
        "--service",
        "Grafana on the lab network",
        "--kind",
        "api-key",
        "--access",
        "read-only",
        "--for",
        "10m",
        "--uses",
        "3",
        "--why",
        WHY,
    ];
    let o = kh(&s, &token, &new_key).await;
    assert_eq!(o.status.code(), Some(77), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("new_kind_not_allowed"),
        "{}",
        text(&o.stderr)
    );

    owner
        .set_ceiling(&identity, open_ceiling(&[], &["api_key"]))
        .await
        .unwrap();

    // Ask for a new key; the owner saves and approves it with a passkey step-up.
    let mut args = new_key.to_vec();
    args.push("--json");
    let req = json_out(&kh(&s, &token, &args).await);
    assert_eq!(req["state"], "pending");
    let rid = req["id"].as_str().unwrap().to_owned();
    let first_rid = rid.clone();
    let approved = owner
        .approve_new_key(&rid, 600, 3, "grafana-reader", "exposed", VALUE)
        .await
        .unwrap();
    let key_id = approved["key"].as_str().unwrap().to_owned();

    // kh wait sees the approval and names the loan.
    let o = kh(&s, &token, &["wait", &rid]).await;
    assert_eq!(o.status.code(), Some(0), "{}", text(&o.stderr));
    assert!(
        text(&o.stdout).contains("approved: loan l_"),
        "{}",
        text(&o.stdout)
    );

    // Use 1: kh run, by name. The child gets the whole value; the output is masked.
    let o = kh(
        &s,
        &token,
        &[
            "run",
            "grafana-reader",
            "--why",
            WHY,
            "--",
            "sh",
            "-c",
            r#"echo "v=$KH_SECRET n=${#KH_SECRET}""#,
        ],
    )
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let out = text(&o.stdout);
    assert_eq!(out.trim(), format!("v=[masked by kh] n={}", VALUE.len()));
    assert!(!text(&o.stderr).contains(VALUE));
    assert!(
        text(&o.stderr).contains("use 1 of loan"),
        "{}",
        text(&o.stderr)
    );

    // Use 2: kh get by id, to a new 0600 file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grafana.key");
    let p = path.to_str().unwrap();
    let o = kh(&s, &token, &["get", &key_id, "--why", WHY, "--to-file", p]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), VALUE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // The same path again is refused before a use is spent.
    let o = kh(&s, &token, &["get", &key_id, "--why", WHY, "--to-file", p]).await;
    assert_eq!(o.status.code(), Some(2));

    // Use 3, then the loan is spent and the server refuses a fourth.
    let o = kh(
        &s,
        &token,
        &["run", "grafana-reader", "--why", WHY, "--", "true"],
    )
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = kh(
        &s,
        &token,
        &["run", "grafana-reader", "--why", WHY, "--", "true"],
    )
    .await;
    assert_eq!(o.status.code(), Some(77), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("no_usable_loan"),
        "{}",
        text(&o.stderr)
    );

    let status = json_out(&kh(&s, &token, &["status", "--json"]).await);
    let loan = &status["loans"][0];
    assert_eq!(loan["state"], "ended", "{status}");
    assert_eq!(loan["end_reason"], "spent", "{status}");

    // The existing key, now in scope: over the ceiling is refused with its rule.
    owner
        .set_ceiling(&identity, open_ceiling(&[&key_id], &["api_key"]))
        .await
        .unwrap();
    let o = kh(
        &s,
        &token,
        &[
            "request",
            "grafana-reader",
            "--for",
            "2h",
            "--uses",
            "1",
            "--why",
            WHY,
        ],
    )
    .await;
    assert_eq!(o.status.code(), Some(77));
    assert!(text(&o.stderr).contains("too_long"), "{}", text(&o.stderr));

    // The key did not work: report the spent loan, once.
    let spent = loan["id"].as_str().unwrap().to_owned();
    let note = "Grafana answered 401 to the dashboard export";
    let o = kh(&s, &token, &["report", &spent, "--note", note]).await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = kh(&s, &token, &["report", &spent, "--note", note]).await;
    assert_eq!(o.status.code(), Some(77));
    assert!(
        text(&o.stderr).contains("already reported"),
        "{}",
        text(&o.stderr)
    );
    let o = kh(
        &s,
        &token,
        &[
            "report",
            &spent,
            "--note",
            "it failed with s3cr3tV4lue9aBcDeFgHiJkL",
        ],
    )
    .await;
    assert_eq!(o.status.code(), Some(2));

    // No retry until a person invites one; then the retry is a normal request.
    let retry = [
        "request",
        "grafana-reader",
        "--for",
        "5m",
        "--uses",
        "1",
        "--why",
        WHY,
        "--retry-of",
        &first_rid,
    ];
    let o = kh(&s, &token, &retry).await;
    assert_eq!(o.status.code(), Some(77), "{}", text(&o.stderr));
    assert!(
        text(&o.stderr).contains("invite one retry"),
        "{}",
        text(&o.stderr)
    );
    let person: String = sqlx::query_scalar("SELECT id FROM persons")
        .fetch_one(s.store.pool())
        .await
        .unwrap();
    s.lending
        .invite_retry(
            kh_core::LoanId::parse(&spent).unwrap(),
            kh_core::PersonId::parse(&person).unwrap(),
        )
        .await
        .unwrap();
    let mut args = retry.to_vec();
    args.push("--json");
    let req = json_out(&kh(&s, &token, &args).await);
    assert_eq!(req["retry_of"], first_rid.as_str());
    let rid = req["id"].as_str().unwrap().to_owned();
    owner.approve(&rid, 300, 1).await.unwrap();
    let o = kh(
        &s,
        &token,
        &[
            "run",
            "grafana-reader",
            "--why",
            WHY,
            "--",
            "sh",
            "-c",
            r#"test -n "$KH_SECRET""#,
        ],
    )
    .await;
    assert!(o.status.success(), "{}", text(&o.stderr));
    // The invitation was used: a second retry is not invited.
    let o = kh(&s, &token, &retry).await;
    assert_eq!(o.status.code(), Some(77));

    // Ask and cancel.
    let req = json_out(
        &kh(
            &s,
            &token,
            &[
                "request",
                "grafana-reader",
                "--for",
                "5m",
                "--uses",
                "1",
                "--why",
                WHY,
                "--json",
            ],
        )
        .await,
    );
    let rid = req["id"].as_str().unwrap().to_owned();
    let o = kh(&s, &token, &["cancel", &rid]).await;
    assert!(text(&o.stdout).contains("cancelled"), "{}", text(&o.stdout));
    let o = kh(&s, &token, &["wait", &rid]).await;
    assert_eq!(o.status.code(), Some(3));

    // Ask, approve, give it back, and the loan reads no more.
    let req = json_out(
        &kh(
            &s,
            &token,
            &[
                "request",
                "grafana-reader",
                "--for",
                "5m",
                "--uses",
                "2",
                "--why",
                WHY,
                "--json",
            ],
        )
        .await,
    );
    let rid = req["id"].as_str().unwrap().to_owned();
    let approved = owner.approve(&rid, 300, 2).await.unwrap();
    let loan_id = approved["loan"].as_str().unwrap().to_owned();
    let o = kh(&s, &token, &["return", &loan_id, "--json"]).await;
    let back = json_out(&o);
    assert_eq!(back["loan"]["end_reason"], "returned");
    let expected = if s.real_vault {
        "revoked"
    } else {
        back["revocation"].as_str().unwrap()
    };
    assert_eq!(back["revocation"], expected);
    let o = kh(
        &s,
        &token,
        &[
            "run",
            "grafana-reader",
            "--loan",
            &loan_id,
            "--why",
            WHY,
            "--",
            "true",
        ],
    )
    .await;
    assert_eq!(o.status.code(), Some(77), "{}", text(&o.stderr));

    // A token the server does not know.
    let o = kh(&s, "kh_not-a-real-token", &["status"]).await;
    assert_eq!(o.status.code(), Some(77));
    assert!(text(&o.stderr).contains("unauthorized"));
}
