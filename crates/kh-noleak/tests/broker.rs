//! No-leak scenarios for `kh-broker`, with the real server behind it on their real socket: a
//! service that sends the credential back every way it can, rules that refuse, a vault and a
//! service that fail, and stored values no header can hold. Nothing the agent gets, and no log
//! line, row or file, may hold a stored value. The service gets the credential and never the
//! agent's token.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "world/mod.rs"]
mod world;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_noleak::{Capture, Harness, Shape};
use serde_json::json;
use world::World;

/// The secret in a request's credential, as the service reads it.
fn secret(h: &HeaderMap) -> String {
    if let Some(v) = h.get("x-api-key") {
        return v.to_str().unwrap().to_owned();
    }
    let v = h["authorization"].to_str().unwrap();
    match v.split_once(' ').unwrap() {
        ("Basic", b) => {
            let both = String::from_utf8(STANDARD.decode(b).unwrap()).unwrap();
            both.split_once(':').unwrap().1.to_owned()
        }
        (_, t) => t.to_owned(),
    }
}

/// Sends the credential back in the headers and the body, in every shape a service might.
async fn service(got: Arc<Mutex<Vec<String>>>, req: Request) -> Response {
    let (h, path) = (req.headers(), req.uri().path().to_owned());
    got.lock().unwrap().push(format!("{:?} {h:?}", req.uri()));
    let v = secret(h);
    let all: Vec<String> = h
        .iter()
        .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())))
        .collect();
    let ascii: String = json!(v)
        .to_string()
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                format!("\\u{:04x}", u32::from(c))
            }
        })
        .collect();
    let body = format!(
        "{}\nraw {v}\njson {}\nascii {ascii}\nbase64 {} {}\nurl {}",
        all.join("\n"),
        json!({ "token": v }),
        STANDARD.encode(&v),
        STANDARD.encode(format!("someone:{v}")),
        url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>(),
    );
    let status = match path.as_str() {
        "/fails" => StatusCode::INTERNAL_SERVER_ERROR,
        "/moved" => StatusCode::FOUND,
        _ => StatusCode::OK,
    };
    let mut r = (status, Body::from(body)).into_response();
    if let Ok(shown) = HeaderValue::from_str(&v) {
        for k in [
            "etag",
            "location",
            "x-request-id",
            "x-debug-token",
            "set-cookie",
        ] {
            r.headers_mut().insert(k, shown.clone());
        }
    }
    r
}

/// The agent's side of the world, seen by the harness.
struct Seen {
    w: World,
    /// What the service got.
    got: Arc<Mutex<Vec<String>>>,
}

impl std::ops::Deref for Seen {
    type Target = World;
    fn deref(&self) -> &World {
        &self.w
    }
}

impl std::ops::DerefMut for Seen {
    fn deref_mut(&mut self) -> &mut World {
        &mut self.w
    }
}

impl Seen {
    async fn lend(&mut self, name: &str, kind: &str, sent_as: &str, value: &str) -> String {
        let allow = "GET HEAD /**\nGET /echo ?page\ngit-fetch /me/app";
        self.w.lend(name, kind, sent_as, allow, value).await
    }

    /// One request through the broker, as the agent makes it. Shows the harness all of the
    /// answer.
    async fn go(&self, h: &mut Harness, loan: &str, path: &str) -> (u16, String) {
        let url = format!(
            "http://{}/broker/{loan}/{}{path}",
            self.broker, self.service
        );
        let r = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(url)
            .bearer_auth(&self.token)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        for (k, v) in r.headers() {
            h.observe(&format!("answer header {k} of {path}"), v.as_bytes());
        }
        let body = r.bytes().await.unwrap();
        h.observe(&format!("answer to {path}"), &body);
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Every row of every table, and every file.
    async fn observe_all(&self, h: &mut Harness) {
        for e in self.store.events_after(0, 10_000).await.unwrap() {
            h.observe_debug("event", &e);
            h.observe_str("event data", &e.record.data);
        }
        h.observe_dir("/data", self.data.path()).unwrap();
    }
}

#[tokio::test]
async fn an_agent_uses_keys_and_never_gets_one() {
    let mut h = Harness::new();
    let bearer = h.plant("bearer token", Shape::Secret);
    let header = h.plant("value sent in its own header", Shape::Secret);
    let password = h.plant("password of basic auth", Shape::Secret);
    let login = h.plant("password of a login", Shape::Secret);
    let odd = h.plant("value with quotes, a line break and more", Shape::Secret);

    let logs = Capture::new();
    let writer = logs.clone();
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .try_init();
    let got = Arc::new(Mutex::new(Vec::new()));
    let g = got.clone();
    let service = Router::new().fallback(any(move |req| service(g.clone(), req)));
    let mut w = Seen {
        w: world::world(service).await,
        got,
    };

    // Each way a key can be sent, against a service that sends everything back.
    let mut first = None;
    for (name, kind, sent_as, value) in [
        ("forge/bearer", "token", "bearer", &bearer),
        ("forge/header", "api_key", "header", &header),
        ("forge/basic", "password", "basic", &password),
        ("forge/login", "login", "login", &login),
    ] {
        let loan = w.lend(name, kind, sent_as, value.value()).await;
        for path in [
            "/echo?page=2",
            "/moved",
            "/fails",
            "/me/app/info/refs?service=git-upload-pack",
        ] {
            let before = w.got.lock().unwrap().len();
            let (status, body) = w.go(&mut h, &loan, path).await;
            let want = match path {
                "/moved" => 302,
                "/fails" => 500,
                _ => 200,
            };
            assert_eq!(status, want, "{name} {path}: {body}");
            // The service did get the value, so the test would see a leak.
            assert!(body.contains("raw ***"), "{name}: {body}");
            assert_eq!(w.got.lock().unwrap().len(), before + 1);
        }
        // Refused by a rule: neither the vault nor the service hears of it.
        let (reads, got) = (w.vault.reads(), w.got.lock().unwrap().len());
        for path in ["/admin/users", "/a/../admin/users", "/echo?other=1"] {
            let (status, _) = w.go(&mut h, &loan, path).await;
            assert_eq!(status, 403, "{path}");
        }
        assert_eq!((w.vault.reads(), w.got.lock().unwrap().len()), (reads, got));
        match &first {
            None => first = Some(loan),
            Some(_) => w.give_back(&loan).await,
        }
    }
    for seen in w.got.lock().unwrap().iter() {
        assert!(
            !seen.contains(&w.token),
            "the service got the agent's token"
        );
    }

    // Values that are awkward to carry. With a line break inside, no header can hold it, and the
    // error is the broker's own words. Basic auth can carry any of them.
    let v = odd.value();
    let broken = format!("{v}\n\"quoted\" {v}");
    let loan = w.lend("odd/line-break", "token", "bearer", &broken).await;
    let got = w.got.lock().unwrap().len();
    let (status, body) = w.go(&mut h, &loan, "/echo").await;
    w.give_back(&loan).await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("characters a header cannot"), "{body}");
    assert_eq!(w.got.lock().unwrap().len(), got);
    let quoted = format!("{v}\"'<&\\/ caf\u{e9} {v}");
    let loan = w.lend("odd/accents", "token", "bearer", &quoted).await;
    assert_eq!(w.go(&mut h, &loan, "/echo").await.0, 502);
    w.give_back(&loan).await;
    for (name, value) in [("odd/basic-1", &broken), ("odd/basic-2", &quoted)] {
        let loan = w.lend(name, "password", "basic", value).await;
        let (status, body) = w.go(&mut h, &loan, "/echo").await;
        assert_eq!(status, 200, "{name}: {body}");
        assert!(body.contains("raw ***"), "{name}: {body}");
        w.give_back(&loan).await;
    }

    let first = first.unwrap();
    // The vault fails, then the loan is taken back.
    w.vault_broken.store(true, Ordering::SeqCst);
    let (status, body) = w.go(&mut h, &first, "/echo").await;
    assert_eq!(status, 502, "{body}");
    assert!(body.contains("vault_failed"), "{body}");
    w.vault_broken.store(false, Ordering::SeqCst);
    let r = w
        .owner
        .browser
        .post_form(&format!("/loans/{}/take-back", first), &[])
        .await
        .unwrap();
    assert_eq!(r.status, reqwest::StatusCode::SEE_OTHER, "{}", r.body);
    let (status, body) = w.go(&mut h, &first, "/echo").await;
    assert_eq!(status, 409, "{body}");

    // The server wrote down each request and how it ended, and knows nothing of the values.
    let (asked, ended): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM broker_requests), (SELECT count(*) FROM broker_results)",
    )
    .fetch_one(w.store.pool())
    .await
    .unwrap();
    assert_eq!(asked, 4 * 4 + 4 + 1);
    assert_eq!(ended, asked);
    for page in ["/", "/keys", "/requests"] {
        let r = w.owner.browser.get(page).await.unwrap();
        h.observe_str(page, &r.body);
    }
    for path in ["/api/v1/status", "/api/v1/whoami"] {
        h.observe_str(path, &w.agent.get(path).await.unwrap().body);
    }
    w.observe_all(&mut h).await;
    h.observe_capture("logs", &logs);
    assert!(h.observed() > 100);
    h.assert_clean();

    // The harness itself: what the service got does hold the values.
    let got = w.got.lock().unwrap().join("\n");
    h.observe_str("the service's own copy", &got);
    assert!(h.check().is_err());
}
