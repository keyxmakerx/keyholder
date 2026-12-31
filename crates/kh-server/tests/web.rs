//! End-to-end tests of the web shell through the real router, with a software authenticator.
//!
//! The browser test in `tests/e2e` covers the same flow in Chromium with a virtual authenticator. These run in
//! `cargo test`, and prove the security properties at the HTTP level: headers, host and origin checks, CSRF,
//! the single-use setup code, and step-up signatures bound to the exact terms.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

use std::collections::BTreeMap;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt as _;
use kh_server::config::Config;
use kh_server::util::{b64url, b64url_decode, random_bytes, sha256};
use kh_server::web::{App, AppState, router};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use tower::ServiceExt as _;

const ORIGIN: &str = "http://localhost:8080";
const HOST: &str = "localhost:8080";

async fn app() -> (AppState, Router) {
    let dir = std::env::temp_dir().join(format!("kh-test-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = Config::new(ORIGIN, "127.0.0.1:0", dir.clone()).unwrap();
    // Keyholder's vault token lives outside the data directory; it is also the key for sealed alert URLs.
    // Nothing here lends, so no vault needs to answer at the address.
    let token = std::env::temp_dir().join(format!("kh-test-token-{}", ulid::Ulid::generate()));
    std::fs::write(&token, "s.test-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file: token,
        data_dir: dir,
        timeout: std::time::Duration::from_secs(1),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let app = App::new(cfg, store).unwrap();
    (app.clone(), router(app))
}

struct Browser {
    router: Router,
    cookie: Option<String>,
    csrf: Option<String>,
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
    fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
}

impl Browser {
    fn new(router: Router) -> Self {
        Self {
            router,
            cookie: None,
            csrf: None,
        }
    }

    async fn send(&mut self, req: Request<Body>) -> Resp {
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        for c in headers.get_all(header::SET_COOKIE) {
            let c = c.to_str().unwrap();
            let pair = c.split(';').next().unwrap();
            if c.contains("Max-Age=0") {
                self.cookie = None
            } else {
                self.cookie = Some(pair.to_owned())
            }
        }
        // Lossy, because an icon isn't text.
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).into_owned();
        let pat = r#"name="csrf-token" content=""#;
        if let Some(i) = body.find(pat) {
            let rest = &body[i + pat.len()..];
            self.csrf = Some(rest[..rest.find('"').unwrap()].to_owned());
        }
        Resp {
            status,
            headers,
            body,
        }
    }

    fn base(&self, method: Method, path: &str) -> axum::http::request::Builder {
        let mut b = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(header::HOST, HOST);
        if method != Method::GET {
            b = b.header(header::ORIGIN, ORIGIN);
            if let Some(t) = &self.csrf {
                b = b.header("x-csrf-token", t);
            }
        }
        if let Some(c) = &self.cookie {
            b = b.header(header::COOKIE, c);
        }
        b
    }

    async fn get(&mut self, path: &str) -> Resp {
        let req = self.base(Method::GET, path).body(Body::empty()).unwrap();
        self.send(req).await
    }

    /// Opens a page the way a browser does.
    async fn open(&mut self, path: &str) -> Resp {
        let req = self
            .base(Method::GET, path)
            .header(header::ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
            .body(Body::empty())
            .unwrap();
        self.send(req).await
    }

    async fn post_json(&mut self, path: &str, v: Value) -> Resp {
        let req = self
            .base(Method::POST, path)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap();
        self.send(req).await
    }

    async fn post_form(&mut self, path: &str, fields: &[(&str, &str)]) -> Resp {
        let mut f = url::form_urlencoded::Serializer::new(String::new());
        f.append_pair("_csrf", self.csrf.as_deref().unwrap_or(""));
        for (k, v) in fields {
            f.append_pair(k, v);
        }
        let req = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(header::HOST, HOST)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, self.cookie.clone().unwrap_or_default())
            .body(Body::from(f.finish()))
            .unwrap();
        self.send(req).await
    }
}

/// A software passkey: P-256, "none" attestation, user verified.
struct SoftKey {
    key: SigningKey,
    cred_id: Vec<u8>,
    handle: Vec<u8>,
    counter: u32,
    /// Whether assertions claim user verification (a PIN or fingerprint).
    uv: bool,
}

impl SoftKey {
    fn new() -> Self {
        let key = loop {
            if let Ok(k) = SigningKey::from_slice(&random_bytes::<32>()) {
                break k;
            }
        };
        Self {
            key,
            cred_id: random_bytes::<16>().to_vec(),
            handle: Vec::new(),
            counter: 0,
            uv: true,
        }
    }

    fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    fn register(&mut self, options: &Value) -> Value {
        let pk = &options["publicKey"];
        self.handle = b64url_decode(pk["user"]["id"].as_str().unwrap()).unwrap();
        let cd = Self::client_data("webauthn.create", pk["challenge"].as_str().unwrap());
        let point = self.key.verifying_key().to_sec1_point(false);
        let xy = point.as_bytes();
        let mut cose = BTreeMap::new();
        cose.insert(Cbor::Integer(1), Cbor::Integer(2));
        cose.insert(Cbor::Integer(3), Cbor::Integer(-7));
        cose.insert(Cbor::Integer(-1), Cbor::Integer(1));
        cose.insert(Cbor::Integer(-2), Cbor::Bytes(xy[1..33].to_vec()));
        cose.insert(Cbor::Integer(-3), Cbor::Bytes(xy[33..65].to_vec()));
        let mut auth = sha256(b"localhost").to_vec();
        auth.push(0x45); // user present, user verified, attested credential data
        auth.extend(self.counter.to_be_bytes());
        auth.extend([0u8; 16]);
        auth.extend((self.cred_id.len() as u16).to_be_bytes());
        auth.extend(&self.cred_id);
        auth.extend(serde_cbor_2::to_vec(&Cbor::Map(cose)).unwrap());
        let mut att = BTreeMap::new();
        att.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        att.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        att.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth));
        json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64url(&serde_cbor_2::to_vec(&Cbor::Map(att)).unwrap()),
                "clientDataJSON": b64url(&cd),
            },
        })
    }

    /// Signs an assertion. `challenge` overrides the one in the options, to simulate a tampered signature.
    fn assert(&mut self, options: &Value, challenge: Option<&str>) -> Value {
        let ch = challenge.unwrap_or_else(|| options["publicKey"]["challenge"].as_str().unwrap());
        let cd = Self::client_data("webauthn.get", ch);
        self.counter += 1;
        let mut auth = sha256(b"localhost").to_vec();
        auth.push(if self.uv { 0x05 } else { 0x01 }); // user present, and user verified if set
        auth.extend(self.counter.to_be_bytes());
        let mut msg = auth.clone();
        msg.extend(sha256(&cd));
        let sig: Signature = self.key.sign(&msg);
        json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64url(&auth),
                "clientDataJSON": b64url(&cd),
                "signature": b64url(sig.to_der().as_bytes()),
                "userHandle": b64url(&self.handle),
            },
        })
    }
}

#[tokio::test]
async fn pages_carry_strict_headers() {
    let (_, r) = app().await;
    let mut b = Browser::new(r);
    let resp = b.get("/setup").await;
    assert_eq!(resp.status, StatusCode::OK);
    let h = &resp.headers;
    assert_eq!(h["content-security-policy"], kh_server::web::security::CSP);
    assert!(kh_server::web::security::CSP.contains("script-src 'self';"));
    assert!(!kh_server::web::security::CSP.contains("unsafe-inline"));
    assert_eq!(h["referrer-policy"], "same-origin");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["cache-control"], "no-store");
    let cookie = h[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.starts_with("__Host-kh_session="));
    for attr in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(attr), "cookie lacks {attr}");
    }
    // No inline script or style anywhere in the page.
    assert!(!resp.body.contains("<script>") && !resp.body.contains("style="));
    assert!(!resp.body.contains("<style"));
    // Every stylesheet, script, font and icon the pages use is served from this origin.
    for path in [
        "/static/css/keyholder.css",
        "/static/js/theme.js",
        "/static/js/webauthn.js",
        "/static/js/pages.js",
        "/static/icons/icon.svg",
        "/static/icons/apple-touch-icon.png",
    ] {
        assert_eq!(b.get(path).await.status, StatusCode::OK, "{path}");
        // With the version, so that a browser doesn't keep the file of the version before an update.
        assert!(
            resp.body.contains(&format!("{path}?v=")),
            "{path} is not linked"
        );
    }
    // The fonts the stylesheet names are compiled in (assets.rs), so a missing one fails the build.
    assert_eq!(
        b.get("/static/../Cargo.toml").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn dead_ends_show_a_browser_the_way_on() {
    let (_, r) = app().await;
    let mut b = Browser::new(r);
    let lost = b.open("/no/such/page").await;
    assert_eq!(lost.status, StatusCode::NOT_FOUND);
    assert_eq!(
        lost.headers[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert_eq!(
        lost.headers["content-security-policy"],
        kh_server::web::security::CSP
    );
    assert!(lost.body.contains(r#"href="/""#), "{}", lost.body);
    assert!(lost.body.contains("/static/icons/icon.svg?v="));
    assert_eq!(b.open("/login/").await.location(), "/login");
    assert_eq!(b.open("/logout").await.location(), "/");
    assert_eq!(b.open("//evil.example/").await.location(), "");

    // Scripts and tools keep the plain answers.
    let plain = b.get("/no/such/page").await;
    assert_eq!(plain.body, "Not found.");
    assert_eq!(b.get("/login/").await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        b.get("/logout").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let api = b.open("/api/v1/nothing").await;
    assert!(api.json()["error"]["code"] == "not_found");
}

#[tokio::test]
async fn what_the_broker_forwards_is_refused() {
    let (_, r) = app().await;
    for uri in [
        "/setup",
        "/healthz",
        "/api/v1/whoami",
        "/static/css/keyholder.css",
    ] {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, HOST)
            .header(kh_core::desk::MARKER_HEADER, "1")
            .body(Body::empty())
            .unwrap();
        let resp = r.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::LOOP_DETECTED, "{uri}");
    }
}

#[tokio::test]
async fn wrong_host_is_refused() {
    let (_, r) = app().await;
    let req = Request::builder()
        .uri("/setup")
        .header(header::HOST, "evil.example:8080")
        .body(Body::empty())
        .unwrap();
    let resp = r.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn cross_origin_and_csrf_are_refused() {
    let (_, r) = app().await;
    let mut b = Browser::new(r.clone());
    b.get("/setup").await;
    let cookie = b.cookie.clone().unwrap();
    let csrf = b.csrf.clone().unwrap();
    let post = |origin: Option<&str>, token: Option<&str>| {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/auth/login/start")
            .header(header::HOST, HOST)
            .header(header::COOKIE, &cookie)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(t) = token {
            req = req.header("x-csrf-token", t);
        }
        req.body(Body::from("{}")).unwrap()
    };
    let s = |r: axum::response::Response| r.status();
    assert_eq!(
        s(r.clone().oneshot(post(None, Some(&csrf))).await.unwrap()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s(r.clone()
            .oneshot(post(Some("https://evil.example"), Some(&csrf)))
            .await
            .unwrap()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s(r.clone().oneshot(post(Some(ORIGIN), None)).await.unwrap()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s(r.clone()
            .oneshot(post(Some(ORIGIN), Some("wrong")))
            .await
            .unwrap()),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        s(r.clone()
            .oneshot(post(Some(ORIGIN), Some(&csrf)))
            .await
            .unwrap()),
        StatusCode::OK
    );
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let (_, r) = app().await;
    let mut b = Browser::new(r);
    b.get("/setup").await;
    let resp = b
        .post_form("/setup/code", &[("code", &"x".repeat(20_000))])
        .await;
    assert_eq!(resp.status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// Setup, login, and step-up, with every way a step-up must be refused.
#[tokio::test]
async fn setup_login_and_bound_step_up() {
    let (app, r) = app().await;
    let mut b = Browser::new(r);
    let pool = app.store.pool().clone();

    // No owner yet: everything leads to the setup code page.
    assert_eq!(b.get("/").await.location(), "/setup");
    b.get("/setup").await;
    let resp = b
        .post_form("/setup/code", &[("code", "0000-0000-0000-0000")])
        .await;
    assert!(resp.body.contains("no live setup code"), "{}", resp.body);

    let code = kh_server::setup::issue_code(&pool).await.unwrap();
    let resp = b.post_form("/setup/code", &[("code", &code)]).await;
    assert_eq!(resp.location(), "/setup/owner");

    // Step 1: the owner and their first passkey.
    b.get("/setup/owner").await;
    let start = b
        .post_json("/setup/owner/start", json!({ "name": "Sam" }))
        .await
        .json();
    let sel = &start["options"]["publicKey"]["authenticatorSelection"];
    assert_eq!(sel["residentKey"], "required");
    assert_eq!(sel["userVerification"], "required");
    let mut phone = SoftKey::new();
    let cred = phone.register(&start["options"]);
    let fin = b
        .post_json(
            "/setup/owner/finish",
            json!({ "ceremony": start["ceremony"], "credential": cred }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert_eq!(fin.json()["next"], "/setup/alerts");

    // The setup code is spent, and setup codes are off now there is an owner.
    assert!(kh_server::setup::issue_code(&pool).await.is_err());
    assert_eq!(
        kh_server::setup::redeem_code(&pool, &code).await.unwrap(),
        Err(kh_server::setup::CodeError::AlreadySetUp)
    );

    // Log out, then log in with the passkey.
    b.get("/setup/alerts").await;
    assert_eq!(b.post_form("/logout", &[]).await.location(), "/login");
    b.get("/login").await;
    let start = b.post_json("/auth/login/start", json!({})).await.json();
    let a = phone.assert(&start["options"], None);
    let fin = b
        .post_json(
            "/auth/login/finish",
            json!({ "ceremony": start["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    // The same ceremony cannot log in twice.
    let a = phone.assert(&start["options"], None);
    let again = b
        .post_json(
            "/auth/login/finish",
            json!({ "ceremony": start["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN);

    // Add a second passkey: step-up first, then registration with the grant.
    b.get("/setup/alerts").await;
    let su = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.add", "input": { "nickname": "Laptop" } }),
        )
        .await
        .json();
    assert_eq!(su["terms"][0], json!(["action", "passkey.add"]));
    assert_eq!(su["terms"][3], json!(["nickname", "Laptop"]));
    let a = phone.assert(&su["options"], None);
    let fin = b
        .post_json(
            "/auth/step-up/finish",
            json!({ "action": "passkey.add", "ceremony": su["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let grant = fin.json()["grant"].clone();
    let reg = b
        .post_json(
            "/settings/passkeys/register/start",
            json!({ "grant": grant }),
        )
        .await
        .json();
    let mut laptop = SoftKey::new();
    let cred = laptop.register(&reg["options"]);
    let fin = b
        .post_json(
            "/settings/passkeys/register/finish",
            json!({ "ceremony": reg["ceremony"], "credential": cred }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    // A grant works once.
    let again = b
        .post_json(
            "/settings/passkeys/register/start",
            json!({ "grant": grant }),
        )
        .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN);

    let laptop_id: String = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname = 'Laptop'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let remove =
        |c: &Value, a: Value| json!({ "action": "passkey.remove", "ceremony": c, "credential": a });

    // 1. A signature over a challenge that is not derived from these terms is refused.
    let su = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": laptop_id }),
        )
        .await
        .json();
    let forged = b64url(&random_bytes::<32>());
    let a = phone.assert(&su["options"], Some(&forged));
    let resp = b
        .post_json("/auth/step-up/finish", remove(&su["ceremony"], a))
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    // ...and the ceremony is gone, even though it failed.
    let a = phone.assert(&su["options"], None);
    let resp = b
        .post_json("/auth/step-up/finish", remove(&su["ceremony"], a))
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    // 2. An approval for one action can't finish another.
    let su = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": laptop_id }),
        )
        .await
        .json();
    let a = phone.assert(&su["options"], None);
    let resp = b
        .post_json(
            "/auth/step-up/finish",
            json!({ "action": "recovery.rotate", "ceremony": su["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN);

    // 3. If the terms change between the tap and the check, nothing happens.
    let su = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": laptop_id }),
        )
        .await
        .json();
    sqlx::query("UPDATE passkeys SET nickname = 'Renamed' WHERE id = ?")
        .bind(&laptop_id)
        .execute(&pool)
        .await
        .unwrap();
    let a = phone.assert(&su["options"], None);
    let resp = b
        .post_json("/auth/step-up/finish", remove(&su["ceremony"], a))
        .await;
    assert_eq!(resp.status, StatusCode::CONFLICT, "{}", resp.body);
    let still: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(still, 2);

    // 4. The real thing: removed, with a proof that re-verifies, and does not verify for other terms.
    // Two removals are started while there are two passkeys; only the first may finish: it ends every other
    // unfinished step, and the second would leave the person with none.
    let phone_id: String =
        sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname <> 'Renamed'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let su = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": laptop_id }),
        )
        .await
        .json();
    let su_other = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": phone_id }),
        )
        .await
        .json();
    assert!(su_other["ceremony"].is_string(), "{su_other}");
    let a = phone.assert(&su["options"], None);
    let resp = b
        .post_json("/auth/step-up/finish", remove(&su["ceremony"], a))
        .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.body);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
    let a = phone.assert(&su_other["options"], None);
    let resp = b
        .post_json("/auth/step-up/finish", remove(&su_other["ceremony"], a))
        .await;
    assert_eq!(resp.status, StatusCode::FORBIDDEN, "{}", resp.body);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
    // The only passkey can't be removed.
    let resp = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "passkey.remove", "subject": phone_id }),
        )
        .await;
    assert_eq!(resp.status, StatusCode::CONFLICT);

    type Proof = (String, String, Vec<u8>, Vec<u8>, String, bool);
    let proofs: Vec<Proof> = sqlx::query_as(
        "SELECT credential_json, terms_text, terms_hash, nonce, assertion_json, uv_required FROM step_up_proofs ORDER BY created_at",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(proofs.len(), 2);
    for (cred, terms, th, nonce, assertion, uv_required) in &proofs {
        assert!(
            *uv_required,
            "the default policy requires user verification"
        );
        let cred = serde_json::from_str(cred).unwrap();
        let nonce: [u8; 32] = nonce.as_slice().try_into().unwrap();
        kh_server::auth::stepup::verify_proof(
            &app.passkeys,
            terms,
            th,
            &nonce,
            assertion,
            &cred,
            true,
        )
        .unwrap();
        // The same terms signed without user verification do not pass as a verified proof.
        let th32: [u8; 32] = th.as_slice().try_into().unwrap();
        let ch = b64url(&kh_server::auth::stepup::challenge(&th32, &nonce));
        phone.uv = false;
        let no_uv = phone.assert(&json!({}), Some(&ch)).to_string();
        phone.uv = true;
        assert_eq!(
            kh_server::auth::stepup::verify_proof(
                &app.passkeys,
                terms,
                th,
                &nonce,
                &no_uv,
                &cred,
                true
            ),
            Err(kh_server::auth::stepup::ProofError::UserVerification)
        );
        kh_server::auth::stepup::verify_proof(
            &app.passkeys,
            terms,
            th,
            &nonce,
            &no_uv,
            &cred,
            false,
        )
        .unwrap();
        let other = terms
            .replace("Renamed", "Something else")
            .replace("Laptop", "Something else");
        assert_eq!(
            kh_server::auth::stepup::verify_proof(
                &app.passkeys,
                &other,
                &kh_server::auth::stepup::terms_hash(&other),
                &nonce,
                assertion,
                &cred,
                true
            ),
            Err(kh_server::auth::stepup::ProofError::Challenge)
        );
    }
    // Step-up proofs are append-only.
    assert!(
        sqlx::query("DELETE FROM step_up_proofs")
            .execute(&pool)
            .await
            .is_err()
    );

    // The events hold hashes of the assertions, never the assertions or any code.
    let events: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, data FROM events ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    let kinds: Vec<&str> = events.iter().map(|(k, _)| k.as_str()).collect();
    for k in [
        "setup.code_used",
        "setup.owner_created",
        "auth.login",
        "auth.step_up",
        "auth.passkey_removed",
    ] {
        assert!(kinds.contains(&k), "missing {k} in {kinds:?}");
    }
    for (_, data) in &events {
        assert!(
            !data.contains(&code)
                && !data.contains("signature")
                && !data.contains("clientDataJSON"),
            "{data}"
        );
    }
    app.store.verify(&[]).await.unwrap();
}

#[tokio::test]
async fn wizard_steps_four_to_six() {
    let (app, r) = app().await;
    let mut b = Browser::new(r);
    let pool = app.store.pool().clone();
    b.get("/setup").await;
    let code = kh_server::setup::issue_code(&pool).await.unwrap();
    b.post_form("/setup/code", &[("code", &code)]).await;
    b.get("/setup/owner").await;
    let start = b
        .post_json("/setup/owner/start", json!({ "name": "Sam" }))
        .await
        .json();
    let mut k = SoftKey::new();
    let cred = k.register(&start["options"]);
    b.post_json(
        "/setup/owner/finish",
        json!({ "ceremony": start["ceremony"], "credential": cred }),
    )
    .await;

    // Step 4: steps 5 and 6 stay closed until a test alert arrives.
    assert_eq!(b.get("/setup/recovery").await.location(), "/setup/alerts");
    let page = b.get("/setup/alerts").await;
    assert!(
        page.body.contains("disabled"),
        "{} {}",
        page.status,
        page.body
    );
    let bad = b
        .post_form(
            "/setup/alerts/add",
            &[
                ("kind", "webhook"),
                ("name", "Hook"),
                ("url", "http://example.com/x"),
            ],
        )
        .await;
    assert!(bad.body.contains("Use https"), "{}", bad.body);

    // A local receiver that accepts one POST.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let receiver = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = s.read(&mut buf).await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    let url = format!("http://127.0.0.1:{port}/hook/secret-token");
    let added = b
        .post_form(
            "/setup/alerts/add",
            &[("kind", "webhook"), ("name", "Hook"), ("url", &url)],
        )
        .await;
    assert_eq!(added.location(), "/setup/alerts");
    let page = b.get("/setup/alerts").await;
    assert!(
        !page.body.contains("secret-token"),
        "the channel URL must never be shown in full"
    );
    // ...nor stored in plain text anywhere in the data directory.
    for f in std::fs::read_dir(&app.cfg.data_dir).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        assert!(!bytes.windows(12).any(|w| w == b"secret-token"));
    }
    let id: String = sqlx::query_scalar("SELECT id FROM alert_channels")
        .fetch_one(&pool)
        .await
        .unwrap();
    let tested = b.post_form("/setup/alerts/test", &[("id", &id)]).await;
    assert!(tested.body.contains("Sent a test"), "{}", tested.body);
    let got = receiver.await.unwrap();
    assert!(got.contains("Keyholder test alert"));

    // Step 5: the recovery code is shown once and stored only as an Argon2id hash.
    let sheet = b.get("/setup/recovery").await;
    let start = sheet.body.find(r#"id="recovery-code">"#).unwrap() + 19;
    let shown = sheet.body[start..start + 29].to_owned();
    let stored: String = sqlx::query_scalar("SELECT phc FROM recovery_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(stored.starts_with("$argon2id$") && !stored.contains(&shown));
    assert_eq!(
        b.post_form("/setup/recovery", &[]).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        b.post_form("/setup/recovery", &[("saved", "yes")])
            .await
            .location(),
        "/setup/identity"
    );

    // Step 6: an identity's token is shown once and stored as a hash.
    b.get("/setup/identity").await;
    let done = b.post_form("/setup/identity", &[("name", "CI bot")]).await;
    let i = done.body.find(r#"id="enrollment-token">"#).unwrap() + 22;
    let token = &done.body[i..i + 46];
    assert!(token.starts_with("kh_"));
    let hash: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM identity_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(hash, sha256(token.as_bytes()).to_vec());

    assert_eq!(b.post_form("/setup/finish", &[]).await.location(), "/");
    let home = b.get("/").await;
    assert!(home.body.contains("Out now"));
    assert_eq!(b.get("/setup/alerts").await.location(), "/");
    // Wizard addresses that only take a form, reopened from the browser's history, lead home too.
    for path in ["/setup/", "/setup/finish", "/setup/alerts/test"] {
        assert_eq!(b.open(path).await.location(), "/setup", "{path}");
    }
    assert_eq!(b.open("/setup").await.location(), "/");

    assert!(
        !kh_server::recovery::use_code(&pool, "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
            .await
            .unwrap()
    );
    assert!(
        kh_server::recovery::use_code(&pool, &shown.to_lowercase())
            .await
            .unwrap()
    );
    assert!(
        !kh_server::recovery::use_code(&pool, &shown).await.unwrap(),
        "a recovery code works once"
    );

    // reset-owner: everyone and every passkey gone, identities paused, setup starts again.
    let s = kh_server::reset::reset_owner(&app.store, None)
        .await
        .unwrap();
    assert_eq!(
        (s.people_removed, s.passkeys_removed, s.identities_paused),
        (1, 1, 1)
    );
    let paused: Option<String> = sqlx::query_scalar(
        "SELECT paused_reason FROM identities WHERE id <> 'i_00000000000000000000000000'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(paused.as_deref(), Some(kh_server::reset::PAUSE_REASON));
    for sql in [
        "SELECT count(*) FROM passkeys",
        "SELECT count(*) FROM sessions",
        "SELECT count(*) FROM ceremonies",
    ] {
        let n: i64 = sqlx::query_scalar(sql).fetch_one(&pool).await.unwrap();
        assert_eq!(n, 0, "{sql}");
    }
    assert!(!kh_server::auth::people::owner_exists(&pool).await.unwrap());
    // The old session no longer works, and a fresh setup code opens the wizard again.
    assert_eq!(b.get("/").await.location(), "/setup");
    b.get("/setup").await;
    let again = kh_server::setup::issue_code(&pool).await.unwrap();
    assert_eq!(
        b.post_form("/setup/code", &[("code", &again)])
            .await
            .location(),
        "/setup/owner"
    );
    let kinds: Vec<String> = sqlx::query_scalar("SELECT kind FROM events")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(kinds.iter().any(|k| k == "recovery.owner_reset"));
    app.store.verify(&[]).await.unwrap();
}

/// Logs in with a passkey in a new browser.
async fn log_in(r: &Router, k: &mut SoftKey) -> Browser {
    let mut b = Browser::new(r.clone());
    b.get("/login").await;
    let start = b.post_json("/auth/login/start", json!({})).await.json();
    let a = k.assert(&start["options"], None);
    let fin = b
        .post_json(
            "/auth/login/finish",
            json!({ "ceremony": start["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    b.get("/settings").await;
    b
}

/// Approves one action with a passkey, start to finish.
async fn step_up(
    b: &mut Browser,
    k: &mut SoftKey,
    action: &str,
    subject: Option<&str>,
    input: Value,
) -> Resp {
    let start = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": action, "subject": subject, "input": input }),
        )
        .await
        .json();
    let a = k.assert(&start["options"], None);
    b.post_json(
        "/auth/step-up/finish",
        json!({ "action": action, "ceremony": start["ceremony"], "credential": a }),
    )
    .await
}

/// Approves another passkey and starts registering it, but does not finish.
async fn start_adding(b: &mut Browser, k: &mut SoftKey, nickname: &str) -> Value {
    let fin = step_up(b, k, "passkey.add", None, json!({ "nickname": nickname })).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    b.post_json(
        "/settings/passkeys/register/start",
        json!({ "grant": fin.json()["grant"] }),
    )
    .await
    .json()
}

async fn finish_adding(b: &mut Browser, reg: &Value) -> (SoftKey, Resp) {
    let mut k = SoftKey::new();
    let cred = k.register(&reg["options"]);
    let fin = b
        .post_json(
            "/settings/passkeys/register/finish",
            json!({ "ceremony": reg["ceremony"], "credential": cred }),
        )
        .await;
    (k, fin)
}

/// An owner with two passkeys, `First passkey` and `Laptop`, logged in with the first.
struct TwoKeys {
    browser: Browser,
    phone: SoftKey,
    laptop: SoftKey,
    laptop_id: String,
}

async fn owner_with_two_passkeys(app: &AppState, r: &Router) -> TwoKeys {
    let pool = app.store.pool();
    let mut b = Browser::new(r.clone());
    b.get("/setup").await;
    let code = kh_server::setup::issue_code(pool).await.unwrap();
    b.post_form("/setup/code", &[("code", &code)]).await;
    b.get("/setup/owner").await;
    let start = b
        .post_json("/setup/owner/start", json!({ "name": "Sam" }))
        .await
        .json();
    let mut phone = SoftKey::new();
    let cred = phone.register(&start["options"]);
    b.post_json(
        "/setup/owner/finish",
        json!({ "ceremony": start["ceremony"], "credential": cred }),
    )
    .await;
    b.get("/settings").await;
    let reg = start_adding(&mut b, &mut phone, "Laptop").await;
    let (laptop, fin) = finish_adding(&mut b, &reg).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    let laptop_id = sqlx::query_scalar("SELECT id FROM passkeys WHERE nickname = 'Laptop'")
        .fetch_one(pool)
        .await
        .unwrap();
    TwoKeys {
        browser: b,
        phone,
        laptop,
        laptop_id,
    }
}

async fn nicknames(app: &AppState) -> Vec<String> {
    sqlx::query_scalar("SELECT nickname FROM passkeys ORDER BY created_at")
        .fetch_all(app.store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn removing_a_passkey_ends_every_other_session_and_unfinished_step() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let mut other = log_in(&r, &mut o.laptop).await;
    let reg = start_adding(&mut other, &mut o.laptop, "Another").await;
    let half_done = other
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "recovery.rotate" }),
        )
        .await
        .json();

    let fin = step_up(
        &mut o.browser,
        &mut o.phone,
        "passkey.remove",
        Some(&o.laptop_id),
        json!({}),
    )
    .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert_eq!(fin.json()["next"], "/settings");

    // Nothing started with the removed passkey can be finished.
    let (_, fin) = finish_adding(&mut other, &reg).await;
    assert_eq!(fin.status, StatusCode::FORBIDDEN, "{}", fin.body);
    let a = o.laptop.assert(&half_done["options"], None);
    let fin = other
        .post_json(
            "/auth/step-up/finish",
            json!({ "action": "recovery.rotate", "ceremony": half_done["ceremony"], "credential": a }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::FORBIDDEN, "{}", fin.body);
    assert_eq!(other.get("/settings").await.location(), "/login");
    assert_eq!(nicknames(&app).await, ["First passkey"]);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM ceremonies")
        .fetch_one(app.store.pool())
        .await
        .unwrap();
    assert_eq!(left, 0);

    // The browser that removed it stays logged in.
    let page = o.browser.get("/settings").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("Only on this browser."), "{}", page.body);
}

#[tokio::test]
async fn a_passkey_that_removes_itself_is_logged_out_too() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let mut laptop = log_in(&r, &mut o.laptop).await;
    let fin = step_up(
        &mut laptop,
        &mut o.laptop,
        "passkey.remove",
        Some(&o.laptop_id),
        json!({}),
    )
    .await;
    assert_eq!(fin.json()["next"], "/login");
    assert_eq!(laptop.get("/settings").await.location(), "/login");
}

#[tokio::test]
async fn logging_out_everywhere_ends_every_session() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let mut other = log_in(&r, &mut o.laptop).await;
    let reg = start_adding(&mut other, &mut o.laptop, "Another").await;
    let page = o.browser.get("/settings").await;
    assert!(page.body.contains("On 2 browsers"), "{}", page.body);

    let out = o.browser.post_form("/logout/everywhere", &[]).await;
    assert_eq!(out.location(), "/login");
    assert!(o.browser.cookie.is_none());
    let (_, fin) = finish_adding(&mut other, &reg).await;
    assert_eq!(fin.status, StatusCode::FORBIDDEN, "{}", fin.body);
    assert_eq!(other.get("/settings").await.location(), "/login");
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE kind = 'person'")
        .fetch_one(app.store.pool())
        .await
        .unwrap();
    assert_eq!(sessions, 0);

    // Without a login there is nothing to end.
    let mut stranger = Browser::new(r.clone());
    stranger.get("/login").await;
    let refused = stranger.post_form("/logout/everywhere", &[]).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    // The passkeys still work.
    log_in(&r, &mut o.phone).await;
}

#[tokio::test]
async fn recovery_ends_old_sessions_and_names_the_old_passkeys() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let mut other = log_in(&r, &mut o.laptop).await;
    let reg = start_adding(&mut other, &mut o.laptop, "Another").await;
    assert!(
        !o.browser
            .get("/settings")
            .await
            .body
            .contains("before-recovery")
    );

    let person = kh_server::auth::people::all(app.store.pool())
        .await
        .unwrap()[0]
        .id;
    let token = kh_server::recovery::issue_link(app.store.pool(), &person)
        .await
        .unwrap();
    let mut b = Browser::new(r.clone());
    b.get(&format!("/recover/{token}")).await;
    let start = b
        .post_json("/recover/start", json!({ "token": token }))
        .await
        .json();
    let cred = SoftKey::new().register(&start["options"]);
    let fin = b
        .post_json(
            "/recover/finish",
            json!({ "ceremony": start["ceremony"], "credential": cred }),
        )
        .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);

    let (_, fin) = finish_adding(&mut other, &reg).await;
    assert_eq!(fin.status, StatusCode::FORBIDDEN, "{}", fin.body);
    assert_eq!(other.get("/settings").await.location(), "/login");
    assert_eq!(o.browser.get("/settings").await.location(), "/login");

    let page = b.get("/settings").await;
    assert!(page.body.contains("Only on this browser."), "{}", page.body);
    assert!(
        page.body.contains("still log in: First passkey, Laptop."),
        "{}",
        page.body
    );
}

type Received = tokio::sync::mpsc::UnboundedReceiver<String>;

/// A webhook that keeps what it gets.
async fn receiver() -> (String, Received) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook/secret-path", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let hook = Router::new().fallback(move |body: String| {
        let _ = tx.send(body);
        async { "ok" }
    });
    tokio::spawn(async move { axum::serve(listener, hook).await });
    (url, rx)
}

/// Waits for an alert that says `what`. Alerts are sent in the background, so an earlier one can still arrive first.
async fn told(rx: &mut Received, what: &str) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !rx.recv().await.unwrap().contains(what) {}
    })
    .await
    .unwrap_or_else(|_| panic!("no alert said {what:?}"));
}

async fn add_channel(app: &AppState, name: &str, url: &str) -> String {
    kh_server::alerts::add(
        app.store.pool(),
        app.alert_key.as_ref().unwrap(),
        kh_server::alerts::ChannelKind::Webhook,
        name,
        &url.parse().unwrap(),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn every_new_passkey_sends_an_alert() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let (url, mut rx) = receiver().await;
    add_channel(&app, "Hook", &url).await;

    let reg = start_adding(&mut o.browser, &mut o.phone, "Tablet").await;
    let (_, fin) = finish_adding(&mut o.browser, &reg).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    told(&mut rx, "A new passkey, Tablet,").await;
}

#[tokio::test]
async fn visitors_write_nothing_and_logins_are_limited() {
    let (app, r) = app().await;
    let pool = app.store.pool();
    owner_with_two_passkeys(&app, &r).await;
    let count =
        async |sql: &'static str| -> i64 { sqlx::query_scalar(sql).fetch_one(pool).await.unwrap() };
    let sessions = count("SELECT count(*) FROM sessions").await;
    for _ in 0..200 {
        assert_eq!(
            Browser::new(r.clone()).get("/login").await.status,
            StatusCode::OK
        );
    }
    assert_eq!(count("SELECT count(*) FROM sessions").await, sessions);

    let before = count("SELECT count(*) FROM ceremonies").await;
    let mut refused = 0;
    for _ in 0..100 {
        let mut b = Browser::new(r.clone());
        b.get("/login").await;
        let start = b.post_json("/auth/login/start", json!({})).await;
        refused += i64::from(start.status == StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(refused, 70);
    assert_eq!(count("SELECT count(*) FROM ceremonies").await, before + 30);
}

#[tokio::test]
async fn an_anonymous_token_fits_only_its_own_cookie() {
    let (_, r) = app().await;
    let mut a = Browser::new(r.clone());
    let mut b = Browser::new(r.clone());
    a.get("/setup").await;
    b.get("/setup").await;
    assert_ne!(a.csrf, b.csrf);
    let own = std::mem::replace(&mut a.csrf, b.csrf);
    let refused = a.post_json("/auth/login/start", json!({})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    a.csrf = own;
    let ok = a.post_json("/auth/login/start", json!({})).await;
    assert_eq!(ok.status, StatusCode::OK);
}

/// A step-up whose finish carries a value.
async fn step_up_with(
    b: &mut Browser,
    k: &mut SoftKey,
    action: &str,
    input: Value,
    value: &str,
) -> (Value, Resp) {
    let start = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": action, "input": input }),
        )
        .await
        .json();
    let a = k.assert(&start["options"], None);
    let fin = b
        .post_json(
            "/auth/step-up/finish",
            json!({ "action": action, "ceremony": start["ceremony"], "credential": a, "value": value }),
        )
        .await;
    (start["terms"].clone(), fin)
}

#[tokio::test]
async fn alert_channels_are_managed_after_setup_with_a_passkey() {
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let (b, k) = (&mut o.browser, &mut o.phone);
    let (first_url, mut first) = receiver().await;
    let first_id = add_channel(&app, "First", &first_url).await;
    let (url, mut second) = receiver().await;
    let input = json!({ "kind": "webhook", "name": "Second", "server": "http://127.0.0.1" });

    // The approved server is the only one the URL may be on.
    let (_, fin) = step_up_with(b, k, "alerts.add", input.clone(), "https://evil.example/x").await;
    assert_eq!(fin.status, StatusCode::BAD_REQUEST, "{}", fin.body);
    let public = json!({ "kind": "webhook", "name": "Second", "server": "http://example.com" });
    let refused = b
        .post_json(
            "/auth/step-up/start",
            json!({ "action": "alerts.add", "input": public }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);

    let (terms, fin) = step_up_with(b, k, "alerts.add", input, &url).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert!(terms.to_string().contains("Second"), "{terms}");
    // Every channel hears about it, the new one included.
    told(&mut first, "alert channel added").await;
    told(&mut second, "alert channel added").await;
    // The URL is a credential: it is on no page and nowhere in the data directory.
    assert!(!b.get("/settings").await.body.contains("secret-path"));
    for f in std::fs::read_dir(&app.cfg.data_dir).unwrap() {
        let bytes = std::fs::read(f.unwrap().path()).unwrap();
        assert!(!bytes.windows(11).any(|w| w == b"secret-path"));
    }

    // A test needs no passkey.
    let sent = b
        .post_form("/settings/alerts/test", &[("id", &first_id)])
        .await;
    assert_eq!(sent.location(), "/settings#alerts");
    told(&mut first, "test alert").await;

    // Removing one tells both, and only the other stays.
    let fin = step_up(b, k, "alerts.remove", Some(&first_id), json!({})).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    told(&mut first, "alert channel removed").await;
    told(&mut second, "alert channel removed").await;
    let left: Vec<String> = sqlx::query_scalar("SELECT name FROM alert_channels")
        .fetch_all(app.store.pool())
        .await
        .unwrap();
    assert_eq!(left, ["Second"]);
}

#[tokio::test]
async fn a_channel_can_get_only_the_important_alerts() {
    use kh_server::alerts::{self, Weight};
    let (app, r) = app().await;
    let mut o = owner_with_two_passkeys(&app, &r).await;
    let (b, k) = (&mut o.browser, &mut o.phone);
    let (url, mut phone) = receiver().await;
    let id = add_channel(&app, "Phone", &url).await;
    let (url, mut all) = receiver().await;
    add_channel(&app, "Everything", &url).await;
    let send = async |weight, title: &str| {
        let key = app.alert_key.as_ref();
        alerts::notify_all(app.store.pool(), key, &app.http, weight, title, "m").await
    };
    // Until someone chooses, a channel gets everything.
    assert_eq!(send(Weight::Routine, "first").await, (2, 0));

    for input in [json!({}), json!({ "important_only": "yes" })] {
        let body = json!({ "action": "alerts.scope", "subject": id, "input": input });
        let refused = b.post_json("/auth/step-up/start", body).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    }
    let only = json!({ "important_only": true });
    let fin = step_up(b, k, "alerts.scope", Some(&id), only).await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    // Both hear of it, the quieter one included.
    told(&mut phone, "Phone now gets only important alerts").await;
    told(&mut all, "Phone now gets only important alerts").await;
    let settings = b.get("/settings").await.body;
    assert!(settings.contains("Gets important alerts only"));
    assert!(settings.contains("Gets every alert"));

    assert_eq!(send(Weight::Routine, "routine").await, (1, 0));
    assert_eq!(send(Weight::Important, "important").await, (2, 0));
    told(&mut all, "routine").await;
    // The next thing it hears is the important one.
    assert!(phone.recv().await.unwrap().contains("important"));

    let fin = step_up(
        b,
        k,
        "alerts.scope",
        Some(&id),
        json!({ "important_only": false }),
    )
    .await;
    assert_eq!(fin.status, StatusCode::OK, "{}", fin.body);
    assert_eq!(send(Weight::Routine, "again").await, (2, 0));
}

#[tokio::test]
async fn broken_alert_channels_are_named() {
    use kh_server::alerts;
    let (app, _) = app().await;
    let (pool, key) = (app.store.pool(), app.alert_key.as_ref());
    assert!(alerts::problems(pool, key).await.unwrap()[0].contains("no alert channel"));
    let (url, _rx) = receiver().await;
    add_channel(&app, "Works", &url).await;
    // Nothing listens on this port.
    add_channel(&app, "Gone", "http://127.0.0.1:9/x").await;
    assert!(alerts::problems(pool, key).await.unwrap().is_empty());
    assert_eq!(
        alerts::notify_all(pool, key, &app.http, alerts::Weight::Routine, "t", "m").await,
        (1, 1)
    );
    let now = alerts::problems(pool, key).await.unwrap();
    assert_eq!(now.len(), 1);
    assert!(now[0].starts_with("Gone didn't take"), "{now:?}");

    // A new vault token: neither can be read any more.
    let other = kh_server::sealed::AlertKey::derive(b"s.another-token");
    let now = alerts::problems(pool, Some(&other)).await.unwrap();
    assert_eq!(now.len(), 2);
    assert!(now.iter().all(|p| p.contains("can't be read")), "{now:?}");
}
