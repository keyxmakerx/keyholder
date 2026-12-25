//! No-leak scenarios for deliveries (decision 0007): a marker value goes from the vault through the real broker to a
//! stand-in for a machine's helper. Only the helper's one-time key opens it. No answer, row, file, log line or page may hold
//! it, and what reads it (the loan and its token) must be out of every agent's reach, by every route there is.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "world/mod.rs"]
mod world;

use std::sync::atomic::Ordering;

use axum::Router;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::id::{DeliveryId, IdentityId, KeyId};
use kh_core::root::delivery::DeliveryDoc;
use kh_noleak::{Capture, Harness, Shape};
use kh_seal::{OneTimeKey, Purpose};
use kh_testkit::Resp;
use kh_testkit::machine::{Machine, rules, with_delivery};
use reqwest::Method;
use serde_json::{Value, json};
use world::World;

const WHY: &str = "the site needs its database password";

/// All of an answer, for the harness.
fn whole(r: &Resp) -> String {
    let mut all = format!("{}\n", r.status);
    for (k, v) in &r.headers {
        all.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
    }
    all + &r.body
}

struct Scene {
    w: World,
    h: Harness,
    m: Machine,
}

impl Scene {
    /// Adds a key, and a machine whose rules deliver it.
    async fn new(mut w: World, h: Harness, kind: &str, value: &str) -> Self {
        let lent = w
            .lend("db-password", kind, sent_as(kind), "GET /**", value)
            .await;
        w.give_back(&lent).await;
        let key: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'db-password'")
            .fetch_one(w.store.pool())
            .await
            .unwrap();
        let base = w.server.parse().unwrap();
        let (_, r) = w
            .owner
            .step_up("host.enrol", None, json!({ "name": "web" }), None)
            .await
            .unwrap();
        let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
        let m = Machine::enrol(&base, &code).await.unwrap();
        let bot = IdentityId::parse(&w.identity).unwrap();
        let rules = with_delivery(rules(bot, false), KeyId::parse(&key).unwrap());
        let (_, r) = w
            .owner
            .step_up(
                "root.policy",
                None,
                json!({ "machines": { m.answer.host.to_string(): rules } }),
                None,
            )
            .await
            .unwrap();
        r.ok_json().unwrap();
        Self { w, h, m }
    }

    /// Asks for the delivery and approves it.
    async fn approved(&mut self) -> (OneTimeKey, DeliveryDoc) {
        let key = OneTimeKey::generate();
        let section = self.m.section().await.unwrap();
        let doc = self
            .m
            .delivery(&section, "agent", "site-db", key.public())
            .unwrap();
        let body = json!({ "delivery": doc.text(), "reason": WHY });
        let r = self
            .m
            .api
            .post("/api/v1/root/deliveries", &body)
            .await
            .unwrap();
        let r = r.ok_json().unwrap();
        assert_eq!(r["order"], "wait");
        assert!(r["broker"].is_string(), "{r}");
        let id = doc.id.to_string();
        let (_, r) = self
            .w
            .owner
            .step_up("delivery.approve", Some(&id), json!({}), None)
            .await
            .unwrap();
        r.ok_json().unwrap();
        (key, doc)
    }

    /// `POST /deliveries/{id}` on the broker. Shows the harness all of the answer.
    async fn fetch(&mut self, id: &str, token: &str) -> (u16, Value) {
        let r = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("http://{}/deliveries/{id}", self.w.broker))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let status = r.status().as_u16();
        for (k, v) in r.headers() {
            self.h
                .observe(&format!("the broker's header {k}"), v.as_bytes());
        }
        let body = r.bytes().await.unwrap();
        self.h.observe("the broker's answer", &body);
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn report(&self, id: DeliveryId, report: Value) {
        let path = format!("/api/v1/root/deliveries/{id}/report");
        let r = self.m.api.post(&path, &report).await.unwrap();
        r.ok_json().unwrap();
    }

    /// Calls every route in the API contract, and the broker's two, with the AI's token and each of `ids`. Nothing may
    /// be handed out or even named.
    async fn walk(&mut self, ids: &[String], never: &[&str]) {
        let doc: Value = serde_json::from_str(kh_server::api::OPENAPI_JSON).unwrap();
        let mut asked = 0;
        for (path, item) in doc["paths"].as_object().unwrap() {
            for method in ["get", "post", "put", "patch", "delete"] {
                if item.get(method).is_none() {
                    continue;
                }
                let m = Method::from_bytes(method.to_uppercase().as_bytes()).unwrap();
                for id in ids {
                    let real = path.replace("{id}", id).replace("{key}", id);
                    assert!(!real.contains('{'), "{real}");
                    let body = (method != "get").then(|| {
                        json!({ "id": id, "key": id, "loan": id, "delivery": id, "request": id, "reason": WHY,
                            "duration_secs": 60, "uses": 1 })
                    });
                    for body in [None, body] {
                        let r = self.w.agent.call(m.clone(), &real, body.as_ref()).await;
                        let all = whole(&r.unwrap());
                        // A key's own id is no secret; everything else about the read is.
                        for n in never {
                            let echoed = real.contains(n) && !all.starts_with("200");
                            assert!(echoed || !all.contains(n), "{method} {real}: {all}");
                        }
                        self.h.observe_str(&format!("{method} {path}"), &all);
                        asked += 1;
                    }
                }
            }
        }
        assert!(asked > 100, "{asked}");
        let token = self.w.token.clone();
        for id in ids {
            assert_eq!(self.fetch(id, &token).await.0, 401);
            let r = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(format!(
                    "http://{}/broker/{id}/{}/anything",
                    self.w.broker, self.w.service
                ))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert!(r.status().is_client_error(), "{id}: {}", r.status());
            self.h
                .observe("the broker's other route", &r.bytes().await.unwrap());
        }
    }

    async fn ids(&self) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT l.id FROM loans l JOIN requests r ON r.id = l.request_id WHERE r.delivery_id IS NOT NULL
             UNION SELECT id FROM requests WHERE delivery_id IS NOT NULL
             UNION SELECT u.id FROM uses u JOIN loans l ON l.id = u.loan_id JOIN requests r ON r.id = l.request_id
                    WHERE r.delivery_id IS NOT NULL
             UNION SELECT id FROM delivery_requests
             UNION SELECT 'i_00000000000000000000000000'",
        )
        .fetch_all(self.w.store.pool())
        .await
        .unwrap()
    }

    /// Every page the owner may open, every row and every file.
    async fn observe_all(&mut self) {
        for page in [
            "/",
            "/keys",
            "/requests",
            "/identities",
            "/log",
            "/machines",
        ] {
            let r = self.w.owner.browser.get(page).await.unwrap();
            // The holder of the loans is no AI, so no page lists it.
            assert!(!r.body.contains("i_0000000000"), "{page}");
            assert!(
                page == "/log" || !r.body.contains("Keyholder&#39;s deliveries"),
                "{page}"
            );
            self.h.observe_str(page, &r.body);
        }
        for e in self.w.store.events_after(0, 10_000).await.unwrap() {
            self.h.observe_debug("event", &e);
            self.h.observe_str("event data", &e.record.data);
        }
        self.h.observe_dir("/data", self.w.data.path()).unwrap();
    }
}

fn sent_as(kind: &str) -> &'static str {
    if kind == "login" { "login" } else { "bearer" }
}

fn open(key: OneTimeKey, doc: &DeliveryDoc, answer: &Value) -> String {
    let sealed = STANDARD.decode(answer["sealed"].as_str().unwrap()).unwrap();
    let document = doc.text();
    let purpose = Purpose {
        host: doc.host,
        delivery: doc.id,
        document: &document,
    };
    String::from_utf8(key.open(purpose, &sealed).unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn only_the_machine_gets_the_value_and_only_once() {
    let mut h = Harness::new();
    let value = h.plant("the delivered value", Shape::Secret);
    let logs = Capture::new();
    let writer = logs.clone();
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter("debug")
        .with_writer(move || writer.clone())
        .try_init();
    let w = world::world(Router::new()).await;
    let mut s = Scene::new(w, h, "password", value.value()).await;
    let machine = s.m.token.clone();

    // The loan of a delivery whose token is still good: the server handed it over, and nobody has read with it.
    let (_, doc) = s.approved().await;
    let d = s.w.lending.delivery_fetch(doc.host, doc.id).await.unwrap();
    let ids = s.ids().await;
    assert_eq!(ids.len(), 5, "{ids:?}");
    let mut never: Vec<&str> = ids.iter().map(String::as_str).collect();
    never.push(d.loan_token.expose());
    never.push("Keyholder's deliveries");
    s.walk(&ids, &never).await;
    // It was good all along, so the walk would have found a way to it.
    let read = s.w.vault.read(d.loan_token.expose(), d.key).unwrap();
    assert_eq!(read, value.value());
    // It is written down nowhere, and no file of it is left.
    s.h.observe_str("the token's shape", "");
    for e in s.w.store.events_after(0, 10_000).await.unwrap() {
        assert!(!e.record.data.contains(d.loan_token.expose()));
    }
    // Fetched is fetched, whoever got it.
    let (status, body) = s.fetch(&doc.id.to_string(), &machine).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (409, &json!("request_decided"))
    );
    let failed = json!({ "state": "removed", "why": "fetch_failed" });
    s.report(doc.id, failed.clone()).await;

    // The whole way through the broker.
    let (key, doc) = s.approved().await;
    let id = doc.id.to_string();
    assert_eq!(s.fetch("d_unknown", &machine).await.0, 404);
    assert_eq!(s.fetch(&id, "khh_not-a-machine").await.0, 401);
    let (status, body) = s.fetch(&id, &machine).await;
    assert_eq!(status, 200, "{body}");
    let sealed = body["sealed"].as_str().unwrap().to_owned();
    assert_eq!(open(key, &doc, &body), value.value());
    assert_eq!(s.fetch(&id, &machine).await.0, 409);
    s.report(doc.id, json!({ "state": "written", "restarted": true }))
        .await;
    // Neither the value nor its sealed form stays with Keyholder.
    let ids = s.ids().await;
    let never: Vec<&str> = ids.iter().map(String::as_str).chain([&*sealed]).collect();
    s.walk(&ids, &never).await;

    // The vault fails the read: the request has failed, and nothing is tried again.
    let (_, doc) = s.approved().await;
    let id = doc.id.to_string();
    s.w.vault_broken.store(true, Ordering::SeqCst);
    let (status, body) = s.fetch(&id, &machine).await;
    assert_eq!(
        (status, &body["error"]["code"]),
        (502, &json!("vault_failed"))
    );
    s.w.vault_broken.store(false, Ordering::SeqCst);
    assert_eq!(s.fetch(&id, &machine).await.0, 409);
    s.report(doc.id, failed).await;

    s.observe_all().await;
    s.h.observe_capture("logs", &logs);
    s.h.assert_clean();
    // The harness would have seen it.
    s.h.observe_str("the helper's own copy", value.value());
    assert!(s.h.check().is_err());
}

#[tokio::test]
async fn a_login_delivers_its_password_and_a_marker_never_loops() {
    let mut h = Harness::new();
    let password = h.plant("the password of a login", Shape::Secret);
    let w = world::world(Router::new()).await;
    let mut s = Scene::new(w, h, "login", password.value()).await;
    let machine = s.m.token.clone();
    let (key, doc) = s.approved().await;
    let url = format!("http://{}/deliveries/{}", s.w.broker, doc.id);
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    // What the broker's other route refuses, this one refuses too. Neither uses the delivery up.
    for (name, value, want) in [
        ("keyholder-broker", "1", 508),
        ("origin", "http://evil.example", 403),
        ("sec-fetch-site", "cross-site", 403),
        ("host", "evil.example", 421),
    ] {
        let r = http
            .post(&url)
            .bearer_auth(&machine)
            .header(name, value)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), want, "{name}");
    }
    let r = http.get(&url).bearer_auth(&machine).send().await.unwrap();
    assert_eq!(r.status(), 405);
    let (status, body) = s.fetch(&doc.id.to_string(), &machine).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(open(key, &doc, &body), password.value());
    s.h.assert_clean();
}
