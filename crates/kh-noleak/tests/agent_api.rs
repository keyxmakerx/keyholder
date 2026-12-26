//! The hard rule: Keyholder never hands a stored secret to an agent.
//!
//! Marker values are stored the ways an owner stores them (with a new key's approval, and on the
//! Keys screen), and loans of them are approved. Then every operation in the agent API contract
//! (`docs/api/openapi.json`) is called, with good and bad inputs, before and after the loans end, and
//! the whole of every answer (status line, headers and body) is shown to the harness. No marker may
//! appear in any of them.
//!
//! The test also fails if the contract has an operation it did not call, so a route added to the
//! contract without a scenario here breaks the build.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;

use kh_core::activity::{Batch, Ran};
use kh_core::id::{KeyId, SshVisitId};
use kh_noleak::{Harness, Shape};
use kh_server::config::Config;
use kh_server::web::{App, router};
use kh_testkit::machine::{Machine, rules_with_ssh, with_delivery};
use kh_testkit::{Agent, FakeVault, Owner, Resp, open_ceiling};
use reqwest::Method;
use serde_json::{Value, json};
use url::Url;

const REASON: &str = "export the uptime dashboards for the backup";

/// Every operation the contract lists, as `METHOD /path` with its `{id}` placeholders.
fn contract_operations() -> BTreeSet<String> {
    let doc: Value = serde_json::from_str(kh_server::api::OPENAPI_JSON).unwrap();
    let mut out = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().unwrap() {
        for (method, _) in item.as_object().unwrap() {
            if ["get", "post", "put", "patch", "delete"].contains(&method.as_str()) {
                out.insert(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    out
}

/// Calls the API and shows the harness all of the answer.
struct Driver {
    h: Harness,
    called: BTreeSet<String>,
    /// A machine's token, which no answer may hold either.
    token: Option<String>,
}

impl Driver {
    fn see(&mut self, sink: &str, r: &Resp) {
        let mut all = format!("{}\n", r.status);
        for (k, v) in &r.headers {
            all.push_str(&format!("{k}: {}\n", String::from_utf8_lossy(v.as_bytes())));
        }
        all.push_str(&r.body);
        assert!(
            !self.token.as_ref().is_some_and(|t| all.contains(t)),
            "{sink}: a machine's token"
        );
        self.h.observe_str(sink, &all);
    }

    /// One call. `op` is the contract operation it exercises; `path` is the real path.
    async fn call(
        &mut self,
        agent: &Agent,
        op: &str,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Resp {
        let r = agent.call(method, path, body).await.unwrap();
        self.see(&format!("{op} as {path}"), &r);
        self.called.insert(op.to_owned());
        r
    }
}

#[tokio::test]
async fn no_answer_to_an_agent_holds_a_stored_value() {
    let mut h = Harness::new();
    let api_value = h.plant("API key value", Shape::Secret);
    let password = h.plant("login password", Shape::Secret);
    let added = h.plant("value added on the Keys screen", Shape::Secret);

    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://localhost:{port}");
    let mut cfg = Config::new(&origin, "127.0.0.1:0", dir.path().to_path_buf()).unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let token_file = secrets.path().join("vault-token");
    std::fs::write(&token_file, "s.noleak-vault-token\n").unwrap();
    cfg.vault = Some(kh_vault::VaultConfig {
        addr: "http://127.0.0.1:9".parse().unwrap(),
        ca_file: None,
        token_file,
        data_dir: dir.path().to_path_buf(),
        timeout: std::time::Duration::from_secs(1),
    });
    let store = kh_server::db::open(&cfg.database_path()).await.unwrap();
    let vault = FakeVault::default();
    let lender = kh_lend::Lender::new(
        store.clone(),
        vault.clone(),
        kh_lend::SystemClock::default(),
        kh_lend::Config::default(),
    );
    let lending = kh_server::lending::start(Arc::new(lender)).await.unwrap();
    let app = App::with_lending(cfg, store.clone(), Some(lending), None).unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let base = Url::parse(&origin).unwrap();
    let code = kh_server::setup::issue_code(store.pool()).await.unwrap();
    let (mut owner, ids) = Owner::set_up(base.clone(), &code, "Sam", &["CI bot"])
        .await
        .unwrap();
    let agent = Agent::new(base.clone(), &ids[0].token).unwrap();
    let stranger = Agent::new(base.clone(), "kh_not-a-real-token-0000000000000000").unwrap();
    let id = agent.id().await.unwrap();
    owner
        .set_ceiling(&id, open_ceiling(&[], &["api_key", "login"]))
        .await
        .unwrap();

    let mut d = Driver {
        h,
        called: BTreeSet::new(),
        token: None,
    };

    // Two new keys, stored with their approvals: an API key and a login.
    let ask = |service: &str, kind: &str| {
        json!({
            "service": service, "kind": kind, "duration_secs": 600, "uses": 3, "reason": REASON,
        })
    };
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/new",
            Method::POST,
            "/api/v1/requests/new",
            Some(&ask("Grafana on the lab network", "api_key")),
        )
        .await;
    let api_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let ok = owner
        .approve_new_key(
            &api_rid,
            600,
            3,
            "grafana-reader",
            "grafana.example",
            api_value.value(),
        )
        .await
        .unwrap();
    let api_loan = ok["loan"].as_str().unwrap().to_owned();
    let api_key = ok["key"].as_str().unwrap().to_owned();
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/new",
            Method::POST,
            "/api/v1/requests/new",
            Some(&ask("Postgres on the backup host", "login")),
        )
        .await;
    let login_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let login = json!({ "username": "backup", "password": password.value() }).to_string();
    let ok = owner
        .approve_new_key(&login_rid, 600, 3, "backup-db", "grafana.example", &login)
        .await
        .unwrap();
    let login_loan = ok["loan"].as_str().unwrap().to_owned();
    let login_key = ok["key"].as_str().unwrap().to_owned();

    // A third key, added on the Keys screen, then lent.
    let r = owner
        .browser
        .post_form(
            "/keys",
            &[
                ("name", "forge/deploy"),
                ("kind", "api_key"),
                ("hosts", "forge.example"),
                ("sent_as", "bearer"),
                ("allow", "GET HEAD /**"),
                ("value_source", "entered"),
                ("value", added.value()),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.status, reqwest::StatusCode::SEE_OTHER, "{}", r.body);
    let added_key: String = sqlx::query_scalar("SELECT id FROM keys WHERE name = 'forge/deploy'")
        .fetch_one(store.pool())
        .await
        .unwrap();
    owner
        .set_ceiling(
            &id,
            open_ceiling(&[&api_key, &login_key, &added_key], &["api_key", "login"]),
        )
        .await
        .unwrap();
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/key",
            Method::POST,
            "/api/v1/requests/key",
            Some(&json!({ "key": "forge/deploy", "duration_secs": 600, "uses": 2, "reason": REASON })),
        )
        .await;
    let added_rid = r.json().unwrap()["id"].as_str().unwrap().to_owned();
    let ok = owner.approve(&added_rid, 600, 2).await.unwrap();
    let added_loan = ok["loan"].as_str().unwrap().to_owned();

    // A request that stays pending, to read and cancel.
    let r = d
        .call(
            &agent,
            "POST /api/v1/requests/key",
            Method::POST,
            "/api/v1/requests/key",
            Some(&json!({ "key": api_key, "duration_secs": 300, "uses": 1, "reason": REASON })),
        )
        .await;
    let pending = r.json().unwrap()["id"].as_str().unwrap().to_owned();

    // Every read-only route, while the loans are active.
    for (op, path) in [
        ("GET /api/v1/whoami", "/api/v1/whoami".to_owned()),
        ("GET /api/v1/status", "/api/v1/status".to_owned()),
        ("GET /api/v1/client", "/api/v1/client".to_owned()),
        (
            "GET /api/v1/openapi.json",
            "/api/v1/openapi.json".to_owned(),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{api_rid}"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{login_rid}?wait=0"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{added_rid}"),
        ),
        (
            "GET /api/v1/requests/{id}",
            format!("/api/v1/requests/{pending}"),
        ),
    ] {
        d.call(&agent, op, Method::GET, &path, None).await;
    }

    // The old read route, every way an agent might call it: by name, by id, with a loan, with a
    // command line, with a bad body, and as a stranger. None may carry a value.
    for body in [
        json!({ "key": "grafana-reader", "reason": REASON }),
        json!({ "key": api_key, "loan": api_loan, "reason": REASON }),
        json!({ "key": "backup-db", "reason": REASON, "argv": ["psql", "-c", "select 1"] }),
        json!({ "key": login_key, "loan": login_loan, "reason": REASON }),
        json!({ "key": "forge/deploy", "loan": added_loan, "reason": REASON }),
        json!({ "key": "no-such-key", "reason": REASON }),
        json!({ "nonsense": true }),
    ] {
        let r = d
            .call(
                &agent,
                "POST /api/v1/read",
                Method::POST,
                "/api/v1/read",
                Some(&body),
            )
            .await;
        assert_eq!(r.status, reqwest::StatusCode::GONE, "{}", r.body);
    }
    let r = stranger
        .call(
            Method::POST,
            "/api/v1/read",
            Some(&json!({ "key": "grafana-reader", "reason": REASON })),
        )
        .await
        .unwrap();
    d.see("POST /api/v1/read as a stranger", &r);
    assert_eq!(vault.reads(), 0, "the vault was read for an agent");

    // The AI's own SSH key: a good one, and a private key sent by mistake, which no answer repeats.
    let private = d.h.plant("an AI's private SSH key", Shape::Secret);
    let good = format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{}", "A".repeat(43));
    for (line, status) in [
        (good.as_str(), reqwest::StatusCode::OK),
        (private.value(), reqwest::StatusCode::BAD_REQUEST),
        (
            &format!("ssh-ed25519 {}", private.value()),
            reqwest::StatusCode::BAD_REQUEST,
        ),
    ] {
        let r = d
            .call(
                &agent,
                "POST /api/v1/ssh/key",
                Method::POST,
                "/api/v1/ssh/key",
                Some(&json!({ "public_key": line })),
            )
            .await;
        assert_eq!(r.status, status, "{}", r.body);
    }

    // Cancel the pending request, then try to cancel a decided one.
    for rid in [&pending, &api_rid] {
        d.call(
            &agent,
            "DELETE /api/v1/requests/{id}",
            Method::DELETE,
            &format!("/api/v1/requests/{rid}"),
            None,
        )
        .await;
    }

    // Report one loan, return the others, then return and report each again.
    d.call(
        &agent,
        "POST /api/v1/loans/{id}/report",
        Method::POST,
        &format!("/api/v1/loans/{login_loan}/report"),
        Some(
            &json!({ "outcome": "failed", "note": "psql said the password was wrong for backup" }),
        ),
    )
    .await;
    for loan in [&api_loan, &added_loan, &login_loan] {
        d.call(
            &agent,
            "POST /api/v1/loans/{id}/return",
            Method::POST,
            &format!("/api/v1/loans/{loan}/return"),
            Some(&json!({})),
        )
        .await;
        d.call(
            &agent,
            "POST /api/v1/loans/{id}/report",
            Method::POST,
            &format!("/api/v1/loans/{loan}/report"),
            Some(
                &json!({ "outcome": "failed", "note": "the dashboard export answered 401 again" }),
            ),
        )
        .await;
    }

    // What they were for: taken once, and refused the second time.
    for _ in 0..2 {
        d.call(
            &agent,
            "POST /api/v1/used/{id}",
            Method::POST,
            &format!("/api/v1/used/{api_loan}"),
            Some(&json!({ "points": ["Read the backup list", "Compared two exports"] })),
        )
        .await;
    }

    // Everything again after the loans ended, and the errors: unknown ids, routes and methods.
    for (op, method, path) in [
        (
            "GET /api/v1/status",
            Method::GET,
            "/api/v1/status".to_owned(),
        ),
        (
            "GET /api/v1/whoami",
            Method::GET,
            "/api/v1/whoami".to_owned(),
        ),
        (
            "GET /api/v1/requests/{id}",
            Method::GET,
            "/api/v1/requests/r_01jfz3q8w2k7m4n6p8r0s2t4va".to_owned(),
        ),
        (
            "POST /api/v1/loans/{id}/return",
            Method::POST,
            "/api/v1/loans/l_01jfz3q8w2k7m4n6p8r0s2t4va/return".to_owned(),
        ),
        (
            "unknown route",
            Method::GET,
            format!("/api/v1/keys/{api_key}"),
        ),
        ("unknown route", Method::GET, "/api/v1/values".to_owned()),
        ("wrong method", Method::GET, "/api/v1/read".to_owned()),
    ] {
        d.call(&agent, op, method, &path, Some(&json!({}))).await;
    }
    for path in ["/api/v1/whoami", "/api/v1/status"] {
        let r = stranger.call(Method::GET, path, None).await.unwrap();
        d.see(&format!("{path} as a stranger"), &r);
    }
    assert_eq!(vault.reads(), 0, "the vault was read for an agent");

    // A machine's root helper: every route, with a marker in an input file and in a command's output.
    let input = d.h.plant("an input file for a root command", Shape::Secret);
    let output = d.h.plant("a root command's output", Shape::Secret);
    let bot = kh_core::id::IdentityId::parse(&id).unwrap();
    let (_, r) = owner
        .step_up("host.enrol", None, json!({ "name": "web" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let m = Machine::enrol(&base, &code).await.unwrap();
    d.token = Some(m.token.clone());
    let (_, _, again) = Machine::hello(&base, &code).await.unwrap();
    d.see("POST /api/v1/root/enrol again", &again);
    d.called.insert("POST /api/v1/root/enrol".to_owned());
    let rules = with_delivery(
        rules_with_ssh(bot, true, &good),
        KeyId::parse(&api_key).unwrap(),
    );
    let rules = json!({ "machines": { m.answer.host.to_string(): rules } });
    let (_, r) = owner
        .step_up("root.policy", None, rules, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let section = m.section().await.unwrap();
    let files: BTreeMap<String, String> =
        [("conf".to_owned(), format!("password = {}\n", input.value()))].into();
    let doc = m
        .document(&section, "agent", "install-conf", &[], &[], &files)
        .unwrap();
    let run = doc.id.to_string();
    let ask = json!({ "run": doc.text(), "reason": REASON, "files": files });
    let one = format!("/api/v1/root/requests/{run}");
    // As a careless agent would type it. The helper takes it out before anything leaves the machine.
    let args = [
        "mysql".to_owned(),
        format!("-p{}", input.value()),
        format!("--password={}", input.value()),
    ];
    let did = Batch {
        number: 1,
        from: 1,
        to: 1,
        ran: vec![Ran::new(1, "agent", "/usr/bin/mysql", &args, false, false)],
        more: 0,
        files: Vec::new(),
        more_files: 0,
        floods: Vec::new(),
        record_sha256: "0a".repeat(32),
    };
    let sha = "ab".repeat(32);
    for (op, method, path, body) in [
        (
            "GET /api/v1/root/policy",
            Method::GET,
            "/api/v1/root/policy".to_owned(),
            None,
        ),
        (
            "POST /api/v1/root/report",
            Method::POST,
            "/api/v1/root/report".to_owned(),
            Some(json!({ "accepted_serial": 1, "low_disk": true, "recording": "on" })),
        ),
        (
            "POST /api/v1/root/activity",
            Method::POST,
            "/api/v1/root/activity".to_owned(),
            Some(serde_json::to_value(&did).unwrap()),
        ),
        (
            "POST /api/v1/root/requests",
            Method::POST,
            "/api/v1/root/requests".to_owned(),
            Some(ask.clone()),
        ),
        (
            "POST /api/v1/root/requests",
            Method::POST,
            "/api/v1/root/requests".to_owned(),
            Some(ask),
        ),
        (
            "GET /api/v1/root/requests/{id}",
            Method::GET,
            one.clone(),
            None,
        ),
        (
            "POST /api/v1/root/refusals",
            Method::POST,
            "/api/v1/root/refusals".to_owned(),
            Some(json!({
                "id": "x_01jfz3q8w2k7m4n6p8r0s2t4va", "account": "agent", "task": "one-off", "reason": REASON,
                "rule": "path_ai_can_change",
            })),
        ),
    ] {
        d.call(&m.api, op, method, &path, body.as_ref()).await;
    }
    let (_, r) = owner
        .step_up("root.approve", Some(&run), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    for (op, method, path, body) in [
        (
            "GET /api/v1/root/requests/{id}",
            Method::GET,
            one.clone(),
            None,
        ),
        (
            "POST /api/v1/root/requests/{id}/start",
            Method::POST,
            format!("{one}/start"),
            Some(json!({})),
        ),
        (
            "POST /api/v1/root/requests/{id}/result",
            Method::POST,
            format!("{one}/result"),
            // A helper that wrongly sent the output itself: refused, and not echoed.
            Some(json!({
                "outcome": "exited", "exit_code": 0, "duration_ms": 1, "output_bytes": 1, "output_sha256": sha,
                "output": output.value(),
            })),
        ),
        (
            "POST /api/v1/root/requests/{id}/result",
            Method::POST,
            format!("{one}/result"),
            Some(json!({
                "outcome": "exited", "exit_code": 0, "duration_ms": 1, "output_bytes": 1, "output_sha256": sha,
            })),
        ),
        (
            "DELETE /api/v1/root/requests/{id}",
            Method::DELETE,
            one.clone(),
            None,
        ),
        (
            "GET /api/v1/root/requests/{id}",
            Method::GET,
            one.clone(),
            None,
        ),
    ] {
        d.call(&m.api, op, method, &path, body.as_ref()).await;
    }
    // A folder, from the request to the end.
    let doc = m.folder(&section, "agent", "/srv/projects/site").unwrap();
    let folder = doc.id.to_string();
    let lent = format!("/api/v1/root/folders/{folder}");
    for (op, path, body) in [
        (
            "POST /api/v1/root/folders",
            "/api/v1/root/folders".to_owned(),
            json!({ "folder": doc.text(), "reason": REASON }),
        ),
        (
            "POST /api/v1/root/folders/refusals",
            "/api/v1/root/folders/refusals".to_owned(),
            json!({
                "id": "g_01jfz3q8w2k7m4n6p8r0s2t4va", "account": "agent", "path": "/etc", "write": false,
                "reason": REASON, "rule": "never_lent",
            }),
        ),
    ] {
        d.call(&m.api, op, Method::POST, &path, Some(&body)).await;
    }
    let (_, r) = owner
        .step_up(
            "grant.approve",
            Some(&folder),
            json!({ "minutes": 30 }),
            None,
        )
        .await
        .unwrap();
    r.ok_json().unwrap();
    for (op, method, path, body) in [
        (
            "GET /api/v1/root/folders/{id}",
            Method::GET,
            lent.clone(),
            None,
        ),
        (
            "POST /api/v1/root/folders/{id}/start",
            Method::POST,
            format!("{lent}/start"),
            Some(json!({})),
        ),
        (
            "POST /api/v1/root/folders/{id}/report",
            Method::POST,
            format!("{lent}/report"),
            // A helper that wrongly sent what a file says: refused, and not echoed.
            Some(json!({ "state": "opened", "content": output.value() })),
        ),
        (
            "POST /api/v1/root/folders/{id}/report",
            Method::POST,
            format!("{lent}/report"),
            Some(json!({ "state": output.value() })),
        ),
        (
            "POST /api/v1/root/folders/{id}/report",
            Method::POST,
            format!("{lent}/report"),
            Some(json!({ "state": "opened" })),
        ),
        (
            "DELETE /api/v1/root/folders/{id}",
            Method::DELETE,
            lent.clone(),
            None,
        ),
        (
            "POST /api/v1/root/folders/{id}/report",
            Method::POST,
            format!("{lent}/report"),
            Some(
                json!({ "state": "ended", "why": "time_up", "handed_over": 0, "programs_ended": 0, "linked_outside": 0, "not_found": 0 }),
            ),
        ),
    ] {
        d.call(&m.api, op, method, &path, body.as_ref()).await;
    }
    // A visit over SSH, from the request to the end. A private key sent by mistake comes back in no answer.
    let visits = "/api/v1/ssh/visits";
    let mut visit = String::new();
    for (machine, reason) in [
        (private.value(), REASON),
        ("web", private.value()),
        ("web", REASON),
    ] {
        let body = json!({ "machine": machine, "minutes": 5, "reason": reason });
        let op = "POST /api/v1/ssh/visits";
        let r = d.call(&agent, op, Method::POST, visits, Some(&body)).await;
        if r.status == reqwest::StatusCode::CREATED {
            r.json().unwrap()["id"]
                .as_str()
                .unwrap()
                .clone_into(&mut visit);
        }
    }
    let doc = m
        .visit(&section, SshVisitId::parse(&visit).unwrap(), "visitor", 5)
        .unwrap();
    let (theirs, its) = (
        format!("{visits}/{visit}"),
        format!("/api/v1/root/ssh/{visit}"),
    );
    let work = "/api/v1/root/ssh/work";
    d.call(&m.api, "GET /api/v1/root/ssh/work", Method::GET, work, None)
        .await;
    let body = json!({ "visit": doc.text() });
    let r = d
        .call(
            &m.api,
            "POST /api/v1/root/ssh/{id}/visit",
            Method::POST,
            &format!("{its}/visit"),
            Some(&body),
        )
        .await;
    assert_eq!(r.status, reqwest::StatusCode::OK, "{}", r.body);
    let (_, r) = owner
        .step_up("ssh.approve", Some(&visit), json!({ "minutes": 5 }), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let report = "POST /api/v1/root/ssh/{id}/report";
    for (op, path, body) in [
        ("POST /api/v1/root/ssh/{id}/start", "start", json!({})),
        // A helper that wrongly sent a private host key: refused, and not echoed.
        (
            report,
            "report",
            json!({ "state": "opened", "host_keys": [private.value()], "port": 22 }),
        ),
        (
            report,
            "report",
            json!({ "state": "opened", "host_keys": [good], "port": 22 }),
        ),
        (
            "POST /api/v1/root/ssh/{id}/refusal",
            "refusal",
            json!({ "rule": private.value() }),
        ),
    ] {
        let path = format!("{its}/{path}");
        d.call(&m.api, op, Method::POST, &path, Some(&body)).await;
    }
    for (op, method, path) in [
        ("GET /api/v1/ssh/visits", Method::GET, visits),
        ("GET /api/v1/ssh/visits/{id}", Method::GET, &theirs),
        ("DELETE /api/v1/ssh/visits/{id}", Method::DELETE, &theirs),
    ] {
        let r = d.call(&agent, op, method, path, None).await;
        assert_eq!(r.status, reqwest::StatusCode::OK, "{}", r.body);
        assert!(r.body.contains(&good), "it is open: {}", r.body);
    }
    for r in [
        json!({ "state": "ended", "why": private.value(), "programs_ended": 0 }),
        json!({ "state": "ended", "why": "taken_back", "programs_ended": 0 }),
    ] {
        let path = format!("{its}/report");
        d.call(&m.api, report, Method::POST, &path, Some(&r)).await;
    }
    for account in ["visitor", private.value()] {
        d.call(
            &m.api,
            "POST /api/v1/root/ssh/strays",
            Method::POST,
            "/api/v1/root/ssh/strays",
            Some(&json!({ "account": account, "programs_ended": 1 })),
        )
        .await;
    }
    // A delivery of the stored API key, as far as the machine's helper sees it here. tests/delivery.rs has the rest.
    let deliveries = "/api/v1/root/deliveries";
    let doc = m.delivery(&section, "agent", "site-db", &[9; 32]).unwrap();
    let delivery = doc.id.to_string();
    let its = format!("{deliveries}/{delivery}");
    let op = "POST /api/v1/root/deliveries";
    for reason in [private.value(), REASON] {
        let body = json!({ "delivery": doc.text(), "reason": reason });
        d.call(&m.api, op, Method::POST, deliveries, Some(&body))
            .await;
    }
    let (_, r) = owner
        .step_up("delivery.approve", Some(&delivery), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let op = "GET /api/v1/root/deliveries/{id}";
    let r = d.call(&m.api, op, Method::GET, &its, None).await;
    assert_eq!(r.ok_json().unwrap()["order"], "fetch");
    for (op, method, path, body) in [
        (
            "GET /api/v1/root/deliveries/work",
            Method::GET,
            format!("{deliveries}/work"),
            None,
        ),
        (
            "DELETE /api/v1/root/deliveries/{id}",
            Method::DELETE,
            its.clone(),
            None,
        ),
        (
            "POST /api/v1/root/deliveries/{id}/report",
            Method::POST,
            format!("{its}/report"),
            Some(json!({ "state": "removed", "why": private.value() })),
        ),
        (
            "POST /api/v1/root/deliveries/{id}/report",
            Method::POST,
            format!("{its}/report"),
            Some(json!({ "state": "removed", "why": "fetch_failed" })),
        ),
    ] {
        d.call(&m.api, op, method, &path, body.as_ref()).await;
    }
    // Last, because it is one request too many: the brake pauses the agent.
    let refusal = json!({
        "id": "d_01jfz3q8w2k7m4n6p8r0s2t4va", "account": "agent", "delivery": private.value(), "reason": REASON,
        "rule": "not_listed",
    });
    d.call(
        &m.api,
        "POST /api/v1/root/deliveries/refusals",
        Method::POST,
        &format!("{deliveries}/refusals"),
        Some(&refusal),
    )
    .await;
    // The owner asks what changed in it. Nothing of the answer reaches an agent.
    let (_, r) = owner
        .step_up("activity.show", Some(&folder), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let orders = "/api/v1/root/activity/orders";
    d.call(
        &m.api,
        "GET /api/v1/root/activity/orders",
        Method::GET,
        orders,
        None,
    )
    .await;
    let r = m.api.get(orders).await.unwrap().ok_json().unwrap();
    let order = r["orders"][0]["id"].as_str().unwrap();
    let change = json!({
        "path": "notes", "was": 1, "now": 1, "programs": [], "unexplained": true, "same": false,
        "lines": output.value(), "cut": false,
    });
    d.call(
        &m.api,
        "POST /api/v1/root/activity/orders/{id}",
        Method::POST,
        &format!("{orders}/{order}"),
        Some(&json!({ "answer": "changes", "files": [change], "more": 0 })),
    )
    .await;
    // The agent, trying the machine's routes with its own token.
    for path in ["/api/v1/root/policy", orders, one.as_str(), lent.as_str()] {
        let r = agent.call(Method::GET, path, None).await.unwrap();
        assert_eq!(r.status, reqwest::StatusCode::UNAUTHORIZED, "{}", r.body);
        d.see("a root route as an agent", &r);
    }
    d.call(
        &agent,
        "GET /api/v1/status",
        Method::GET,
        "/api/v1/status",
        None,
    )
    .await;

    // Every operation in the contract was called.
    let ops = contract_operations();
    let missing: Vec<_> = ops.difference(&d.called).collect();
    assert!(
        missing.is_empty(),
        "contract operations with no scenario here: {missing:?}; add them to tests/agent_api.rs"
    );
    assert!(d.h.observed() > 30);
    d.h.assert_clean();

    // The harness itself: the vault's own copy of a value is found.
    d.h.observe_str(
        "the vault's own copy",
        &vault.value(&api_key).unwrap_or_default(),
    );
    assert!(d.h.check().is_err());
}
