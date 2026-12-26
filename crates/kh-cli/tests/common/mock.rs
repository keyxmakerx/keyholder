//! A mock Keyholder server following docs/api/openapi.yaml.
//!
//! It is a plain blocking HTTP/1.1 server on 127.0.0.1 with one connection per
//! request (`Connection: close`), so it needs no extra dependencies. The
//! no-leak suite includes this file too (`crates/kh-noleak/tests/kh_cli.rs`),
//! so it must not refer to anything only kh-cli's tests have.

#![allow(dead_code, clippy::unwrap_used)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{Value, json};

pub const TOKEN: &str = "kh_test-token-for-the-mock";
pub const REQUEST_ID: &str = "r_01jfz3q8w2k7m4n6p8r0s2t4v6";
pub const LOAN_ID: &str = "l_01jfz3q8w2k7m4n6p8r0s2t4v7";

pub const VISIT_ID: &str = "s_01jfz3q8w2k7m4n6p8r0s2t4vb";
pub const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEl8n1PGz2ztjPDkPOgFkpEsPuVFTOvWKzlqZrrAkcSe";

/// One call the mock received.
#[derive(Debug, Clone)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub auth: Option<String>,
    pub body: Value,
}

/// How the mock behaves.
#[derive(Debug, Clone)]
pub struct Behaviour {
    pub enforce: bool,
    pub published: Vec<String>,
    pub kind: &'static str,
    pub fields: Value,
    pub pending_polls: usize,
    pub final_state: &'static str,
    pub read_error: Option<(u16, Value)>,
    /// The bearer token the mock accepts.
    pub token: String,
    /// Whether a retry has been invited.
    pub retry_invited: bool,
    /// Whether the loan has been reported.
    pub reported: bool,
    /// What a visit over SSH becomes once it stops waiting.
    pub visit_state: &'static str,
    /// Whether a visit is there before one is asked for.
    pub visit_there: bool,
    /// The host key that the visit names.
    pub visit_host_key: String,
}

impl Default for Behaviour {
    fn default() -> Self {
        Self {
            enforce: true,
            published: Vec::new(),
            kind: "api_key",
            fields: json!({"value": "s3cr3t-VALUE-0123456789"}),
            pending_polls: 0,
            final_state: "approved",
            read_error: None,
            token: TOKEN.to_owned(),
            retry_invited: false,
            reported: false,
            visit_state: "open",
            visit_there: false,
            visit_host_key: HOST_KEY.to_owned(),
        }
    }
}

pub struct Mock {
    pub url: String,
    pub calls: Arc<Mutex<Vec<Call>>>,
}

impl Mock {
    pub fn start(b: Behaviour) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = Arc::new(Mutex::new((b, 0usize)));
        let c = calls.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let c = c.clone();
                let s = state.clone();
                thread::spawn(move || handle(stream, &c, &s));
            }
        });
        Self { url, calls }
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    pub fn reads(&self) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.path == "/api/v1/read")
            .collect()
    }
}

fn loan(uses_left: u32) -> Value {
    json!({
        "id": LOAN_ID, "request_id": REQUEST_ID,
        "key": {"id": "k_01jfz3q8w2k7m4n6p8r0s2t4v8", "name": "forge-token"},
        "tier": "exposed", "state": "active",
        "terms": {"duration_secs": 3600, "uses": 5},
        "uses_made": 5 - uses_left, "uses_left": uses_left,
        "created_at": "2026-12-19T18:00:00.000Z", "expires_at": "2026-12-19T19:00:00.000Z"
    })
}

fn request(state: &str) -> Value {
    let mut r = json!({
        "id": REQUEST_ID, "state": state, "asks": "existing", "key_ref": "forge-token",
        "requested": {"duration_secs": 3600, "uses": 5},
        "reason": "Push the release tag to the forge",
        "created_at": "2026-12-19T18:00:00.000Z"
    });
    if state == "approved" {
        r["loan"] = loan(5);
        r["approved"] = json!({"duration_secs": 3600, "uses": 5});
    }
    if state == "declined" {
        r["decision_note"] = json!("not today");
    }
    r
}

fn visit(b: &Behaviour, state: &str) -> Value {
    let mut v = json!({
        "id": VISIT_ID, "machine": "web", "account": "visitor", "state": state, "minutes": 30,
        "asked_at": "2026-12-19T18:00:00.000Z",
    });
    match state {
        "open" => {
            v["ends_at"] = json!("2026-12-19T18:30:00.000Z");
            v["port"] = json!(2222);
            v["host_keys"] = json!([b.visit_host_key]);
        }
        "refused" => v["refusal"] = json!({"rule": "time_too_long", "message": "at most 20"}),
        "ended" => v["ended_why"] = json!("time_over"),
        _ => {}
    }
    v
}

fn handle(stream: TcpStream, calls: &Mutex<Vec<Call>>, state: &Mutex<(Behaviour, usize)>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut first = String::new();
    if reader.read_line(&mut first).is_err() {
        return;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or_default().to_owned();
    let mut len = 0usize;
    let mut auth = None;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').unwrap();
        let k = k.to_ascii_lowercase();
        if k == "content-length" {
            len = v.trim().parse().unwrap();
        } else if k == "authorization" {
            auth = Some(v.trim().to_owned());
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let path = target.split('?').next().unwrap_or_default().to_owned();
    calls.lock().unwrap().push(Call {
        method: method.clone(),
        path: path.clone(),
        auth: auth.clone(),
        body: body.clone(),
    });

    let (status, answer) = if auth.as_deref() != Some(&format!("Bearer {TOKEN}")) {
        (
            401,
            json!({"error": {"code": "unauthorized", "message": "unknown token"}}),
        )
    } else {
        let mut st = state.lock().unwrap();
        let (b, polls) = &mut *st;
        let req_path = format!("/api/v1/requests/{REQUEST_ID}");
        match (method.as_str(), path.as_str()) {
            ("GET", "/api/v1/client") => {
                let clients: Vec<Value> = b
                    .published
                    .iter()
                    .map(|h| json!({"version": "0.0.0", "target": "test", "sha256": h}))
                    .collect();
                (
                    200,
                    json!({"server_version": "0.0.0", "enforce": b.enforce, "clients": clients}),
                )
            }
            ("GET", "/api/v1/whoami") => (
                200,
                json!({"identity": {"id": "i_01jfz3q8w2k7m4n6p8r0s2t4v9", "name": "test agent\u{202E}"}}),
            ),
            ("POST", "/api/v1/ssh/key") if b.read_error.is_some() => {
                let (s, e) = b.read_error.clone().unwrap();
                (s, e)
            }
            // What a hacked server might answer. `kh` must show its own key all the same.
            ("POST", "/api/v1/ssh/key") => (
                200,
                json!({"public_key": "ssh-ed25519 OTHER", "fingerprint": "SHA256:other"}),
            ),
            ("GET", "/api/v1/ssh/visits") => {
                let all = if b.visit_there {
                    vec![visit(b, "open")]
                } else {
                    vec![]
                };
                (200, json!({ "visits": all }))
            }
            ("POST", "/api/v1/ssh/visits") => (201, visit(b, "waiting")),
            ("GET", p) if p == format!("/api/v1/ssh/visits/{VISIT_ID}") => {
                (200, visit(b, b.visit_state))
            }
            ("DELETE", p) if p == format!("/api/v1/ssh/visits/{VISIT_ID}") => {
                (200, visit(b, "ending"))
            }
            ("GET", "/api/v1/status") => (
                200,
                json!({"requests": [], "loans": [loan(5)], "say_what_for": [
                    {"id": LOAN_ID, "kind": "key", "name": "forge\u{202E}token", "ended_at": "x"},
                    {"id": "l_; rm -rf /", "kind": "key", "name": "bad", "ended_at": "x"},
                ]}),
            ),
            ("POST", p) if p == format!("/api/v1/used/{LOAN_ID}") => {
                (200, json!({"id": LOAN_ID, "said": true}))
            }
            ("POST", "/api/v1/requests/key")
                if body.get("retry_of").is_some() && !b.retry_invited =>
            {
                (
                    409,
                    json!({"error": {"code": "retry_not_invited", "message": "no open invitation"}}),
                )
            }
            ("POST", "/api/v1/requests/key") | ("POST", "/api/v1/requests/new") => {
                (201, request("pending"))
            }
            ("POST", p) if p == format!("/api/v1/loans/{LOAN_ID}/report") => {
                if b.reported {
                    (
                        409,
                        json!({"error": {"code": "already_reported", "message": "reported"}}),
                    )
                } else {
                    b.reported = true;
                    (200, json!({"loan": loan(0), "revocation": "revoked"}))
                }
            }
            ("GET", p) if p == req_path => {
                if *polls < b.pending_polls {
                    *polls += 1;
                    (200, request("pending"))
                } else {
                    (200, request(b.final_state))
                }
            }
            ("DELETE", p) if p == req_path => (200, request("cancelled")),
            ("POST", p) if p == format!("/api/v1/loans/{LOAN_ID}/return") => {
                (200, json!({"loan": loan(0), "revocation": "revoked"}))
            }
            ("POST", "/api/v1/read") => match &b.read_error {
                Some((s, e)) => (*s, e.clone()),
                None => (
                    200,
                    json!({"fields": b.fields, "kind": b.kind, "loan": loan(4),
                           "use": {"id": "u_01jfz3q8w2k7m4n6p8r0s2t4va", "n": 1}}),
                ),
            },
            _ => (
                404,
                json!({"error": {"code": "not_found", "message": "no such route"}}),
            ),
        }
    };
    let body = answer.to_string();
    let mut s = stream;
    let _ = write!(
        s,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}
