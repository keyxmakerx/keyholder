//! The broker's socket: answers the broker's user, and cuts off everyone else before reading.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;

use kh_core::desk::{self, Answer, Ask, Begin, Secret};
use kh_server::config::{BrokerConfig, Config};
use kh_server::web::{App, router};
use kh_testkit::{FakeVault, Owner};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

async fn start(dir: &Path, name: &str, uid: u32) -> anyhow::Result<BrokerConfig> {
    let cfg = Config::new("http://localhost:1", "127.0.0.1:0", dir.to_path_buf())?;
    let store = kh_server::db::open(&cfg.database_path()).await?;
    let app = App::new(cfg, store)?;
    let b = BrokerConfig {
        origin: "http://localhost:2".parse()?,
        socket: dir.join(name),
        uid,
    };
    kh_server::desk::start(app, &b)?;
    Ok(b)
}

/// Asks to begin a request with a token nobody has. `None` when the connection just ends.
async fn ask(socket: &Path) -> Option<Answer> {
    ask_as(socket, "kh_nobody", [192, 0, 2, 1].into(), &[]).await
}

/// Asks to begin a request on a loan nobody has.
async fn ask_as(
    socket: &Path,
    token: &str,
    peer: IpAddr,
    forwarded: &[(&str, &str)],
) -> Option<Answer> {
    let mut s = UnixStream::connect(socket).await.unwrap();
    let ask = Ask::Begin(Begin {
        token: Secret::new(token.into()),
        loan: "l_01jfz3q8w2k7m4n6p8r0s2t4v7".into(),
        host: "forge.example".into(),
        method: "GET".into(),
        path: "/".into(),
        query: None,
        peer,
        forwarded: forwarded
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
    });
    // The other end may be closed already.
    let _ = s.write_all(&desk::encode(&ask).unwrap()).await;
    let mut n = [0u8; 4];
    s.read_exact(&mut n).await.ok()?;
    let mut body = vec![0u8; desk::message_len(n).unwrap()];
    s.read_exact(&mut body).await.unwrap();
    Some(desk::decode(&body).unwrap())
}

#[tokio::test]
async fn only_the_brokers_user_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();

    let ours = start(dir.path(), "ours.sock", me).await.unwrap();
    let Some(Answer::Refused(r)) = ask(&ours.socket).await else {
        panic!("the broker's user must get an answer");
    };
    // This server has no vault, so it lends nothing.
    assert_eq!((r.status, r.code.as_str()), (503, "lending_halted"));

    let theirs = start(dir.path(), "theirs.sock", me + 1).await.unwrap();
    assert!(ask(&theirs.socket).await.is_none());
}

#[tokio::test]
async fn a_socket_left_behind_is_replaced_and_nothing_else_is() {
    let dir = tempfile::tempdir().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    drop(std::os::unix::net::UnixListener::bind(dir.path().join("desk.sock")).unwrap());
    let b = start(dir.path(), "desk.sock", me).await.unwrap();
    assert!(ask(&b.socket).await.is_some());

    std::fs::write(dir.path().join("notes.txt"), "keep").unwrap();
    assert!(start(dir.path(), "notes.txt", me).await.is_err());
    let kept = std::fs::read_to_string(dir.path().join("notes.txt")).unwrap();
    assert_eq!(kept, "keep");
}

/// A whole server that lends, its desk, and the tokens of two new AI identities.
struct Whole {
    base: url::Url,
    socket: std::path::PathBuf,
    tokens: Vec<String>,
    store: kh_server::events::Store,
    _dir: tempfile::TempDir,
}

async fn whole(trusted: &[&str]) -> Whole {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    let base: url::Url = origin.parse().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let mut cfg = Config::new(&origin, "127.0.0.1:0", data.clone()).unwrap();
    // The vault is fake, but its token file is still what alert addresses are sealed with.
    let vault_token = dir.path().join("vault-token");
    std::fs::write(&vault_token, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file: vault_token,
        data_dir: data,
        timeout: std::time::Duration::from_secs(1),
    });
    cfg.trusted_proxies = trusted
        .iter()
        .map(|t| kh_core::net::Net::parse(t).unwrap())
        .collect();
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let lender = kh_lend::Lender::new(
        store.clone(),
        FakeVault::default(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
    let b = BrokerConfig {
        origin: "http://localhost:2".parse().unwrap(),
        socket: dir.path().join("desk.sock"),
        uid: std::fs::metadata("/proc/self").unwrap().uid(),
    };
    kh_server::desk::start(app.clone(), &b).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (_, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot", "Build bot"])
        .await
        .unwrap();
    Whole {
        base,
        socket: b.socket,
        tokens: ids.into_iter().map(|i| i.token).collect(),
        store,
        _dir: dir,
    }
}

impl Whole {
    /// What the main API says to this token: the status, and the error's code when there is one.
    async fn main_api(&self, token: &str, headers: &[(&str, &str)]) -> (u16, String) {
        let mut r = reqwest::Client::new()
            .get(self.base.join("/api/v1/whoami").unwrap())
            .bearer_auth(token);
        for (n, v) in headers {
            r = r.header(*n, *v);
        }
        let r = r.send().await.unwrap();
        let status = r.status().as_u16();
        let body: serde_json::Value = r.json().await.unwrap();
        let code = body["error"]["code"].as_str().unwrap_or_default();
        (status, code.to_owned())
    }

    /// What the desk says to it. The loan does not exist, so a token that is let in gets a 409.
    async fn broker(&self, token: &str, headers: &[(&str, &str)]) -> (u16, String) {
        // The main API's callers come from here too, so both see the same socket address.
        match ask_as(&self.socket, token, [127, 0, 0, 1].into(), headers).await {
            Some(Answer::Refused(r)) => (r.status, r.code),
            other => panic!("{other:?}"),
        }
    }
}

const FROM: &str = "x-forwarded-for";

#[tokio::test]
async fn a_bound_token_gets_the_same_answer_through_the_broker_as_on_the_main_api() {
    let s = whole(&["127.0.0.0/8", "::1"]).await;
    let home = [(FROM, "192.0.2.7")];

    // The first use binds a token to its machine, whichever way it comes in.
    assert_eq!(s.broker(&s.tokens[0], &home).await.0, 409);
    assert_eq!(s.main_api(&s.tokens[1], &home).await.0, 200);

    for token in &s.tokens {
        for (headers, let_in) in [
            (&home[..], true),
            // The proxy adds the address it saw on the right. What is left of it is the client's.
            (&[(FROM, "198.51.100.1, 192.0.2.7")], true),
            (&[(FROM, "198.51.100.1"), (FROM, "192.0.2.7")], true),
            (&[(FROM, "192.0.2.7, 198.51.100.2")], false),
            (&[(FROM, "192.0.2.7"), (FROM, "198.51.100.3")], false),
            (&[("x-real-ip", "192.0.2.7")], false),
            (&[(FROM, "somewhere")], false),
            (&[], false),
        ] {
            let main = s.main_api(token, headers).await;
            let broker = s.broker(token, headers).await;
            if let_in {
                assert_eq!((main.0, broker.0), (200, 409), "{headers:?}");
            } else {
                assert_eq!(main, (401, "unauthorized".into()), "{headers:?}");
                assert_eq!(broker, main, "{headers:?}");
            }
        }
    }
    // A header that cannot be read is never skipped: the proxy would then pass for the agent.
    let torn = s.broker(&s.tokens[0], &[(FROM, "192.0.2.7\n")]).await;
    assert_eq!(torn.0, 400);
}

#[tokio::test]
async fn an_unknown_proxy_binds_no_token_through_the_broker_either() {
    let s = whole(&[]).await;
    let through = [(FROM, "192.0.2.7")];
    for token in &s.tokens {
        assert_eq!(s.main_api(token, &through).await.0, 401);
        assert_eq!(s.broker(token, &through).await.0, 401);
    }
    // Straight from its machine it is bound to that machine, so the header changes nothing.
    assert_eq!(s.broker(&s.tokens[0], &[]).await.0, 409);
    assert_eq!(s.main_api(&s.tokens[0], &through).await.0, 200);
    assert_eq!(s.broker(&s.tokens[0], &through).await.0, 409);
}

/// Programs on one machine, or behind one router, share an address.
#[tokio::test]
async fn refused_tokens_do_not_hold_up_good_ones_from_the_same_address() {
    let s = whole(&[]).await;
    let bad = |status: u16, code: &str| (status, code.to_owned());
    for _ in 0..20 {
        assert_eq!(s.main_api("kh_nobody", &[]).await, bad(401, "unauthorized"));
    }
    assert_eq!(s.main_api("kh_nobody", &[]).await, bad(429, "rate_limited"));
    assert_eq!(s.broker("kh_nobody", &[]).await, bad(429, "rate_limited"));
    for t in &s.tokens {
        assert_eq!(s.main_api(t, &[]).await.0, 200);
        assert_eq!(s.broker(t, &[]).await.0, 409);
    }
}

#[tokio::test]
async fn a_flood_of_made_up_tokens_is_stopped_before_the_lookup() {
    let s = whole(&[]).await;
    let (used, fresh) = (&s.tokens[0], &s.tokens[1]);
    assert_eq!(s.main_api(used, &[]).await.0, 200);
    for n in 0..20 {
        let (status, _) = s.main_api(&format!("kh_made_up_{n}"), &[]).await;
        assert_eq!(status, 401);
    }
    let limited = || (429, "rate_limited".to_owned());
    assert_eq!(s.main_api("kh_made_up_20", &[]).await, limited());
    assert_eq!(s.broker("kh_made_up_21", &[]).await, limited());
    // The token that worked before still does.
    assert_eq!(s.main_api(used, &[]).await.0, 200);
    assert_eq!(s.broker(used, &[]).await.0, 409);
    // A lookup would have let this one in, because it is good. So nothing is looked up any more.
    assert_eq!(s.main_api(fresh, &[]).await, limited());
}

#[tokio::test]
async fn each_token_has_its_own_limit() {
    let s = whole(&[]).await;
    let (busy, quiet) = (&s.tokens[0], &s.tokens[1]);
    let mut calls = 0;
    let started = std::time::Instant::now();
    while s.broker(busy, &[]).await.0 == 409 {
        calls += 1;
        assert!(calls <= 600, "no limit at the broker's door");
    }
    // Only a machine too slow to make 600 calls in a minute could see another number.
    if started.elapsed() < std::time::Duration::from_secs(55) {
        assert_eq!(calls, 600);
    }
    assert_eq!(s.broker(busy, &[]).await, (429, "rate_limited".to_owned()));
    // Asking for a loan that isn't its own, over and over, is recorded once.
    let noted: Vec<String> =
        sqlx::query_scalar("SELECT data FROM events WHERE kind = 'broker.wrong_loans'")
            .fetch_all(s.store.pool())
            .await
            .unwrap();
    assert_eq!(noted.len(), 1);
    // The main API counts apart, and so does the other AI.
    assert_eq!(s.main_api(busy, &[]).await.0, 200);
    assert_eq!(s.broker(quiet, &[]).await.0, 409);
}
