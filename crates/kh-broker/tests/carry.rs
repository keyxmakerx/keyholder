//! The broker end to end: a stand-in server on a Unix socket, a stand-in vault, and a TLS service.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::StreamExt as _;
use kh_broker::desk::Desk;
use kh_broker::forward::{Forwarder, Looked, Lookup};
use kh_broker::http::{Broker, router};
use kh_core::broker::{Access, Action, Attach, Destination, Host, PathPattern, Rule};
use kh_core::desk::{self, Answer, Ask, Begin, Finish, Grant, Outcome, Refused, Secret};
use kh_core::id::{KeyId, UseId};
use kh_core::model::KeyKind;
use kh_vault::LoanReader;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener};

const VALUE: &str = "s3cr3t-marker/v+1";
const AGENT: &str = "kh_agent-token";
const LOAN_TOKEN: &str = "s.loan-token-marker";

#[derive(Default)]
struct Seen {
    begins: Mutex<Vec<Begin>>,
    finishes: Mutex<Vec<Finish>>,
    vault_reads: AtomicU32,
    /// Requests the service got: method, path with query, headers, body.
    service: Mutex<Vec<(String, String, HeaderMap, Bytes)>>,
    dead: AtomicBool,
    refuse: AtomicBool,
}

struct World {
    seen: Arc<Seen>,
    broker: SocketAddr,
    service: String,
    _dir: tempfile::TempDir,
}

/// The test's service is on loopback, which the real rule refuses.
struct Here;
impl Lookup for Here {
    fn lookup(&self, _: &str) -> Looked {
        Box::pin(async { Ok(vec![IpAddr::from([127, 0, 0, 1])]) })
    }
}

struct Tls {
    tcp: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for Tls {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;
    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            let (s, a) = self.tcp.accept().await.unwrap();
            if let Ok(t) = self.acceptor.accept(s).await {
                return (t, a);
            }
        }
    }
    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// What the service answers, by path.
async fn service(seen: Arc<Seen>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 10_000_000)
        .await
        .unwrap_or_default();
    let auth = parts
        .headers
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned())
        .unwrap_or_default();
    seen.service.lock().unwrap().push((
        parts.method.to_string(),
        parts.uri.to_string(),
        parts.headers.clone(),
        body,
    ));
    match parts.uri.path() {
        // Echoes the credential every way it can, split across chunks.
        "/echo" => {
            let text = format!(
                "{auth} {} {}",
                STANDARD.encode(format!("any:{VALUE}")),
                serde_json::json!({ "v": VALUE })
            );
            let chunks: Vec<Result<Bytes, std::io::Error>> = text
                .as_bytes()
                .chunks(5)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            let mut r = Body::from_stream(futures_util::stream::iter(chunks)).into_response();
            for (k, v) in [
                ("etag", VALUE),
                ("set-cookie", "a=b"),
                ("www-authenticate", "Basic realm=\"forge\""),
                ("content-type", "text/html"),
                ("content-security-policy", "default-src *"),
                ("x-ratelimit-remaining", "7"),
            ] {
                r.headers_mut().insert(k, HeaderValue::from_str(v).unwrap());
            }
            r
        }
        "/moved" => (StatusCode::FOUND, [("location", "/user?x=1")]).into_response(),
        "/gone" => (
            StatusCode::FOUND,
            [("location", "https://evil.example/take")],
        )
            .into_response(),
        "/gzip" => ([("content-encoding", "gzip")], "zzzz").into_response(),
        "/forever" => Body::from_stream(futures_util::stream::unfold((), |()| async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from_static(&[b'.'; 64])), ()))
        }))
        .into_response(),
        _ => "ok".into_response(),
    }
}

async fn desk_server(l: UnixListener, seen: Arc<Seen>, destination: Destination) {
    let use_id = UseId::from_parts(1, [7; 10]).unwrap();
    loop {
        let (mut s, _) = l.accept().await.unwrap();
        let mut n = [0u8; 4];
        s.read_exact(&mut n).await.unwrap();
        let mut b = vec![0u8; desk::message_len(n).unwrap()];
        s.read_exact(&mut b).await.unwrap();
        let answer = match desk::decode::<Ask>(&b).unwrap() {
            Ask::Begin(begin) => {
                seen.begins.lock().unwrap().push(begin);
                if seen.refuse.load(Ordering::SeqCst) {
                    Answer::Refused(Refused {
                        status: 403,
                        code: "not_allowed".into(),
                        message: "no".into(),
                    })
                } else {
                    // Grants without checking, so the tests see the broker's own checks.
                    Answer::Go(Box::new(Grant {
                        use_id,
                        key: KeyId::from_parts(1, [3; 10]).unwrap(),
                        kind: KeyKind::Token,
                        loan_token: Secret::new(LOAN_TOKEN.into()),
                        destination: destination.clone(),
                    }))
                }
            }
            Ask::Finish(f) => {
                seen.finishes.lock().unwrap().push(f);
                Answer::Done
            }
            Ask::Deliver(_) => panic!("no machine asks here"),
            Ask::Alive { .. } => Answer::Alive {
                alive: !seen.dead.load(Ordering::SeqCst),
            },
        };
        s.write_all(&desk::encode(&answer).unwrap()).await.unwrap();
    }
}

struct Setup {
    attach: Attach,
    trusted: bool,
    never: Vec<String>,
    server_uid: Option<u32>,
    max_request: u64,
    max_answer: u64,
    max_time: Duration,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            attach: Attach::Bearer,
            trusted: true,
            never: vec![],
            server_uid: None,
            max_request: 1000,
            max_answer: 1_000_000,
            max_time: Duration::from_secs(60),
        }
    }
}

async fn world(setup: Setup) -> World {
    let seen = Arc::new(Seen::default());
    let dir = tempfile::tempdir().unwrap();

    // The service, with a certificate of its own.
    let cert = rcgen::generate_simple_self_signed(vec!["forge.example".into()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls_pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
        )
        .unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let service_host = format!("forge.example:{}", tcp.local_addr().unwrap().port());
    let s = seen.clone();
    let app = Router::new().fallback(any(move |req| service(s.clone(), req)));
    tokio::spawn(async move {
        axum::serve(
            Tls {
                tcp,
                acceptor: Arc::new(tls).into(),
            },
            app,
        )
        .await
    });

    // The vault: answers one key to the loan's token.
    let vault = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let vault_addr = vault.local_addr().unwrap();
    let s = seen.clone();
    let app = Router::new().fallback(get(move |headers: HeaderMap| async move {
        s.vault_reads.fetch_add(1, Ordering::SeqCst);
        assert_eq!(headers["x-vault-token"], LOAN_TOKEN);
        serde_json::json!({ "data": { "data": { "value": VALUE }, "metadata": {} } }).to_string()
    }));
    tokio::spawn(async move { axum::serve(vault, app).await });

    let destination = Destination::new(
        vec![Host::parse(&service_host).unwrap()],
        setup.attach,
        Access {
            allow: vec![Rule {
                actions: BTreeSet::from([Action::Get, Action::Post, Action::GitPush]),
                path: PathPattern::parse("/**").unwrap(),
                query: None,
            }],
            deny: vec![Rule {
                actions: BTreeSet::from([Action::Get]),
                path: PathPattern::parse("/secret").unwrap(),
                query: None,
            }],
        },
        setup.trusted.then(|| cert.cert.pem()),
    )
    .unwrap();
    let socket = dir.path().join("desk.sock");
    let l = UnixListener::bind(&socket).unwrap();
    tokio::spawn(desk_server(l, seen.clone(), destination));

    let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&socket).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker = listener.local_addr().unwrap();
    let mut b = Broker::new(
        Desk::new(socket, setup.server_uid.unwrap_or(me)),
        LoanReader::new(
            &format!("http://{vault_addr}").parse().unwrap(),
            None,
            Duration::from_secs(5),
        )
        .unwrap(),
        Forwarder::with_lookup(rustls::RootCertStore::empty(), Arc::new(Here), |_| false),
        broker.to_string(),
        setup.never,
    );
    b.check_every = Duration::from_millis(50);
    b.max_request = setup.max_request;
    b.max_answer = setup.max_answer;
    b.max_time = setup.max_time;
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(Arc::new(b)).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    });
    World {
        seen,
        broker,
        service: service_host,
        _dir: dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tls_backend_preconfigured(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        )
        .build()
        .unwrap()
}

impl World {
    fn url(&self, path: &str) -> String {
        format!("http://{}/broker/l_1/{}{path}", self.broker, self.service)
    }
    async fn get(&self, path: &str) -> reqwest::Response {
        client()
            .get(self.url(path))
            .bearer_auth(AGENT)
            .send()
            .await
            .unwrap()
    }
    async fn finish(&self) -> Finish {
        for _ in 0..200 {
            if let Some(f) = self.seen.finishes.lock().unwrap().pop() {
                return f;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("no finish was reported");
    }
    fn reads(&self) -> u32 {
        self.seen.vault_reads.load(Ordering::SeqCst)
    }
    fn service_got(&self) -> usize {
        self.seen.service.lock().unwrap().len()
    }
}

/// Who called decides whether a bound token works, so the server gets every such header or none.
#[tokio::test]
async fn forwarding_headers_reach_the_server_whole() {
    let w = world(Setup::default()).await;
    let ask = |v: &'static [u8]| {
        client()
            .get(w.url("/user"))
            .bearer_auth(AGENT)
            .header("x-forwarded-for", "192.0.2.7")
            .header("x-forwarded-for", HeaderValue::from_bytes(v).unwrap())
            .send()
    };
    assert_eq!(ask(b"192.0.2.8").await.unwrap().status(), 200);
    let begin = w.seen.begins.lock().unwrap().pop().unwrap();
    assert!(begin.peer.is_loopback());
    let want = ["192.0.2.7", "192.0.2.8"].map(|v| ("x-forwarded-for".to_owned(), v.to_owned()));
    assert_eq!(begin.forwarded, want);

    assert_eq!(ask(b"\xff, 192.0.2.8").await.unwrap().status(), 400);
    assert!(w.seen.begins.lock().unwrap().is_empty());
}

/// A header whose name ends in -version passes. It must never stand in for the credential's.
#[tokio::test]
async fn a_version_header_cannot_replace_the_credential() {
    for name in ["x-api-key", "x-api-key-version"] {
        let w = world(Setup {
            attach: Attach::Header {
                name: name.into(),
                prefix: String::new(),
            },
            ..Setup::default()
        })
        .await;
        let r = client()
            .get(w.url("/user"))
            .bearer_auth(AGENT)
            .header("x-api-key", "agents-own")
            .header("x-api-key-version", "agents-own")
            .header("X-API-Key-Version", "agents-second")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let (_, _, headers, _) = w.seen.service.lock().unwrap().pop().unwrap();
        let got: Vec<_> = headers.get_all(name).iter().collect();
        assert_eq!(got, [VALUE], "{name}");
    }
}

#[tokio::test]
async fn adds_the_credential_and_nothing_of_the_agents() {
    let w = world(Setup::default()).await;
    let r = client()
        .post(w.url("/user/repos?page=2"))
        .bearer_auth(AGENT)
        .header("cookie", "session=1")
        .header("private-token", "agents-own")
        .header("x-http-method-override", "DELETE")
        .header("range", "bytes=0-1")
        .header("content-type", "application/json")
        .body(r#"{"a":1}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");
    let (method, uri, headers, body) = w.seen.service.lock().unwrap().pop().unwrap();
    assert_eq!(
        (method.as_str(), uri.as_str()),
        ("POST", "/user/repos?page=2")
    );
    assert_eq!(headers["authorization"], format!("Bearer {VALUE}"));
    assert_eq!(headers["host"], w.service);
    assert_eq!(headers["accept-encoding"], "identity");
    assert_eq!(headers[desk::MARKER_HEADER], "1");
    assert_eq!(headers["content-type"], "application/json");
    for gone in ["cookie", "private-token", "x-http-method-override", "range"] {
        assert!(!headers.contains_key(gone), "{gone}");
    }
    assert!(!format!("{headers:?}").contains(AGENT));
    assert_eq!(&body[..], br#"{"a":1}"#);
    assert_eq!(w.reads(), 1);
    let f = w.finish().await;
    assert_eq!(
        (f.outcome, f.status, f.sent, f.received),
        (Outcome::Answered, Some(200), 7, 2)
    );
    let b = w.seen.begins.lock().unwrap().pop().unwrap();
    assert_eq!((b.loan.as_str(), b.path.as_str()), ("l_1", "/user/repos"));
    assert_eq!(b.token.expose(), AGENT);
}

#[tokio::test]
async fn an_echoed_credential_is_removed_and_cannot_run_in_a_browser() {
    let w = world(Setup::default()).await;
    let r = w.get("/echo").await;
    let h = r.headers().clone();
    let text = r.text().await.unwrap();
    assert!(text.starts_with("Bearer *****"), "{text}");
    for form in [VALUE, "s3cr3t", "marker", LOAN_TOKEN] {
        assert!(
            !text.contains(form) && !format!("{h:?}").contains(form),
            "{form}"
        );
    }
    assert!(!text.contains(&STANDARD.encode(format!("any:{VALUE}"))));
    assert!(!h.contains_key("set-cookie") && !h.contains_key("www-authenticate"));
    assert_eq!(h["x-ratelimit-remaining"], "7");
    assert!(
        h["content-security-policy"]
            .to_str()
            .unwrap()
            .starts_with("sandbox")
    );
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["content-disposition"], "attachment");
}

#[tokio::test]
async fn redirects_are_never_followed() {
    let w = world(Setup::default()).await;
    let r = w.get("/moved").await;
    assert_eq!(r.status(), 302);
    assert_eq!(r.headers()["location"], "/user?x=1");
    let r = w.get("/gone").await;
    assert_eq!(r.headers()["location"], "https://evil.example/take");
    assert_eq!(w.service_got(), 2);
}

#[tokio::test]
async fn git_gets_a_challenge_and_then_uses_basic_auth() {
    let w = world(Setup {
        attach: Attach::Basic {
            username: Some("bot".into()),
        },
        ..Setup::default()
    })
    .await;
    let url = w.url("/me/app.git/info/refs?service=git-receive-pack");
    let r = client().get(&url).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    assert!(w.seen.begins.lock().unwrap().is_empty());
    let r = client()
        .get(&url)
        .basic_auth("kh", Some(AGENT))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let (_, _, headers, _) = w.seen.service.lock().unwrap().pop().unwrap();
    assert_eq!(
        headers["authorization"],
        format!("Basic {}", STANDARD.encode(format!("bot:{VALUE}")))
    );
}

#[tokio::test]
async fn a_refusal_reads_nothing_and_sends_nothing() {
    let w = world(Setup::default()).await;
    w.seen.refuse.store(true, Ordering::SeqCst);
    let r = w.get("/user").await;
    assert_eq!(r.status(), 403);
    assert_eq!(r.headers()["x-keyholder-broker"], "refused");
    assert!(r.text().await.unwrap().contains("not_allowed"));
    assert_eq!((w.reads(), w.service_got()), (0, 0));
}

#[tokio::test]
async fn the_broker_checks_the_destination_itself() {
    let w = world(Setup::default()).await;
    // The stand-in server grants all of these; the broker must not send them.
    let base = format!("http://{}/broker/l_1", w.broker);
    for url in [
        w.url("/secret"),
        w.url("/a%2Fb"),
        format!("{base}/evil.example/user"),
        format!("{base}/127.0.0.1/user"),
    ] {
        let r = client().get(&url).bearer_auth(AGENT).send().await.unwrap();
        assert_eq!(r.status(), 502, "{url}");
        assert_eq!(w.finish().await.outcome, Outcome::NotSent, "{url}");
    }
    let r = client()
        .put(w.url("/x"))
        .bearer_auth(AGENT)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 502);
    assert_eq!((w.reads(), w.service_got()), (0, 0));

    let w = world(Setup {
        never: vec!["forge.example".into()],
        ..Setup::default()
    })
    .await;
    assert_eq!(w.get("/user").await.status(), 502);
    assert_eq!((w.reads(), w.service_got()), (0, 0));
}

#[tokio::test]
async fn an_untrusted_certificate_gets_no_credential() {
    let w = world(Setup {
        trusted: false,
        ..Setup::default()
    })
    .await;
    let r = w.get("/user").await;
    assert_eq!(r.status(), 502);
    assert!(r.text().await.unwrap().contains("service_unreachable"));
    assert_eq!(w.service_got(), 0);
    assert_eq!(w.finish().await.outcome, Outcome::ServiceFailed);
}

#[tokio::test]
async fn an_answer_that_cannot_be_checked_is_refused() {
    let w = world(Setup::default()).await;
    let r = w.get("/gzip").await;
    assert_eq!(r.status(), 502);
    assert!(r.text().await.unwrap().contains("answer_encoded"));
}

#[tokio::test]
async fn taking_the_loan_back_cuts_a_running_answer() {
    let w = world(Setup::default()).await;
    let mut body = w.get("/forever").await.bytes_stream();
    assert!(body.next().await.unwrap().is_ok());
    w.seen.dead.store(true, Ordering::SeqCst);
    let cut = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(c) = body.next().await {
            if c.is_err() {
                return true;
            }
        }
        false
    });
    assert!(cut.await.expect("the answer must stop"));
    assert_eq!(w.finish().await.outcome, Outcome::CutOff);
}

#[tokio::test]
async fn an_agent_that_leaves_is_recorded() {
    let w = world(Setup::default()).await;
    let mut body = w.get("/forever").await.bytes_stream();
    body.next().await.unwrap().unwrap();
    drop(body);
    let f = w.finish().await;
    assert_eq!((f.outcome, f.status), (Outcome::CutOff, Some(200)));
    assert!(f.received > 0);
}

#[tokio::test]
async fn browsers_and_other_host_names_are_refused() {
    let w = world(Setup::default()).await;
    for (k, v, status) in [
        ("sec-fetch-mode", "navigate", 403),
        ("origin", "https://keyholder.internal", 403),
        ("host", "keyholder.internal", 421),
        // Its own request, come back through another name.
        (desk::MARKER_HEADER, "1", 508),
    ] {
        let r = client()
            .get(w.url("/user"))
            .bearer_auth(AGENT)
            .header(k, v)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), status, "{k}");
    }
    assert!(w.seen.begins.lock().unwrap().is_empty());
}

#[tokio::test]
async fn nothing_is_said_to_a_socket_that_is_not_the_servers() {
    let w = world(Setup {
        server_uid: Some(4_000_000),
        ..Setup::default()
    })
    .await;
    assert_eq!(w.get("/user").await.status(), 503);
    assert!(w.seen.begins.lock().unwrap().is_empty());
    assert_eq!((w.reads(), w.service_got()), (0, 0));
}

#[tokio::test]
async fn a_request_body_over_the_limit_is_stopped() {
    let w = world(Setup::default()).await;
    // Said up front: nothing is counted, read or sent.
    let r = client()
        .post(w.url("/x"))
        .bearer_auth(AGENT)
        .body(vec![b'a'; 1001])
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    assert!(w.seen.begins.lock().unwrap().is_empty());
    assert_eq!((w.reads(), w.service_got()), (0, 0));

    // Not said: cut off at the limit.
    let chunks =
        futures_util::stream::iter((0..20).map(|_| Ok::<_, std::io::Error>(vec![b'a'; 100])));
    let r = client()
        .post(w.url("/x"))
        .bearer_auth(AGENT)
        .body(reqwest::Body::wrap_stream(chunks))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    let f = w.finish().await;
    assert_eq!(f.outcome, Outcome::CutOff);
    assert!(f.sent <= 1000);
}

#[tokio::test]
async fn an_answer_over_the_limit_is_cut_off() {
    let w = world(Setup {
        max_answer: 200,
        ..Setup::default()
    })
    .await;
    let mut body = w.get("/forever").await.bytes_stream();
    let mut got = 0;
    let failed = loop {
        match body.next().await {
            Some(Ok(c)) => got += c.len(),
            Some(Err(_)) => break true,
            None => break false,
        }
    };
    assert!(failed && got <= 200, "{got}");
    assert_eq!(w.finish().await.outcome, Outcome::CutOff);
}

#[tokio::test]
async fn an_answer_that_says_it_is_too_large_is_refused() {
    let w = world(Setup {
        max_answer: 1,
        ..Setup::default()
    })
    .await;
    let r = w.get("/user").await;
    assert_eq!(r.status(), 502);
    assert!(r.text().await.unwrap().contains("answer_too_large"));
}

#[tokio::test]
async fn a_request_may_not_run_for_ever() {
    let w = world(Setup {
        max_time: Duration::from_millis(400),
        ..Setup::default()
    })
    .await;
    let mut body = w.get("/forever").await.bytes_stream();
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(c) = body.next().await {
            if c.is_err() {
                return;
            }
        }
        panic!("the answer ended as if it were whole");
    });
    ended.await.expect("the answer must stop");
    assert_eq!(w.finish().await.outcome, Outcome::CutOff);
}

#[tokio::test]
async fn one_loan_cannot_take_every_place() {
    let w = world(Setup::default()).await;
    let mut open = Vec::new();
    for _ in 0..32 {
        open.push(w.get("/forever").await);
    }
    assert_eq!(w.get("/user").await.status(), 503);
    // Another loan still gets through.
    let other = w.url("/user").replace("/l_1/", "/l_2/");
    let r = client().get(other).bearer_auth(AGENT).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // A finished request gives its place back.
    drop(open);
    for _ in 0..100 {
        if w.get("/user").await.status() == 200 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the places were not given back");
}
