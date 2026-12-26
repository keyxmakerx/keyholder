//! Test-only helpers for Keyholder. **Never a dependency of a shipped binary**: only crates'
//! `[dev-dependencies]` and test jobs use it.
//!
//! Everything here goes through the server's real HTTP flows, so a seeded server is in exactly the
//! state a person would leave it in:
//!
//! - [`SoftKey`]: a software P-256 passkey ("none" attestation, user verified).
//! - [`Browser`]: an HTTP client that keeps the session cookie and the CSRF token like a browser.
//! - [`Owner`]: runs the setup wizard (setup code, owner passkey, a test alert to a local webhook,
//!   the recovery sheet, identities), then approves requests and sets ceilings with real step-ups.
//! - [`Agent`]: calls `/api/v1` with an identity's token.
//! - [`ai::StandIn`]: a stand-in for the AI service that reviews, over TLS.
//! - [`FakeVault`]: an in-memory [`kh_lend::Backend`], for servers under test without a vault.
//!
//! The server binary has no seeding or approval shortcut; this crate is the only way tests get
//! there, and it needs a setup code from `keyholder setup-code` like anyone else.

#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod ai;
mod fake;
pub mod machine;

use std::collections::BTreeMap;

use anyhow::{Context as _, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use reqwest::header::{self, HeaderMap};
use reqwest::{Method, StatusCode};
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

pub use fake::FakeVault;

/// Writes a script that can be started. Another process writes it: a file that this one has open for writing can't be
/// started, and a test beside this one may just have copied the open file into a process of its own.
pub fn program(path: &std::path::Path, text: &str) {
    let done = std::process::Command::new("sh")
        .args(["-c", r#"printf '%s' "$2" > "$1" && chmod 700 "$1""#, "sh"])
        .arg(path)
        .arg(text)
        .status()
        .unwrap();
    assert!(done.success());
}

fn b64url(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn b64url_decode(s: &str) -> anyhow::Result<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(s)?)
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the OS random source is available");
    b
}

/// Runs `keyholder setup-code` (as `cmd` is set up: binary, data dir and environment) and returns
/// the code it printed.
///
/// # Errors
///
/// The command failed or printed no code.
pub fn setup_code_from(cmd: &mut std::process::Command) -> anyhow::Result<String> {
    let out = cmd.arg("setup-code").output()?;
    if !out.status.success() {
        bail!(
            "keyholder setup-code failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("Setup code: ").map(str::to_owned))
        .ok_or_else(|| anyhow!("keyholder setup-code printed no code"))
}

// ---- the passkey ----

/// A software passkey: P-256, "none" attestation, user verified.
#[derive(Debug)]
pub struct SoftKey {
    key: SigningKey,
    cred_id: Vec<u8>,
    handle: Vec<u8>,
    counter: u32,
    origin: String,
    rp_id: String,
}

impl SoftKey {
    /// A new passkey for `origin`, such as `http://localhost:8080`.
    #[must_use]
    pub fn new(origin: &Url) -> Self {
        let key = loop {
            if let Ok(k) = SigningKey::from_slice(&random::<32>()) {
                break k;
            }
        };
        Self {
            key,
            cred_id: random::<16>().to_vec(),
            handle: Vec::new(),
            counter: 0,
            origin: origin.origin().ascii_serialization(),
            rp_id: origin.host_str().unwrap_or_default().to_owned(),
        }
    }

    fn client_data(&self, kind: &str, challenge: &str) -> Vec<u8> {
        json!({ "type": kind, "challenge": challenge, "origin": self.origin, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    /// Answers a registration's `options` with a new credential.
    ///
    /// # Errors
    ///
    /// The options are not a registration's.
    pub fn register(&mut self, options: &Value) -> anyhow::Result<Value> {
        let pk = &options["publicKey"];
        self.handle = b64url_decode(pk["user"]["id"].as_str().context("no user id")?)?;
        let cd = self.client_data(
            "webauthn.create",
            pk["challenge"].as_str().context("no challenge")?,
        );
        let point = self.key.verifying_key().to_sec1_point(false);
        let xy = point.as_bytes();
        let mut cose = BTreeMap::new();
        cose.insert(Cbor::Integer(1), Cbor::Integer(2));
        cose.insert(Cbor::Integer(3), Cbor::Integer(-7));
        cose.insert(Cbor::Integer(-1), Cbor::Integer(1));
        cose.insert(Cbor::Integer(-2), Cbor::Bytes(xy[1..33].to_vec()));
        cose.insert(Cbor::Integer(-3), Cbor::Bytes(xy[33..65].to_vec()));
        let mut auth = sha256(self.rp_id.as_bytes()).to_vec();
        auth.push(0x45); // user present, user verified, attested credential data
        auth.extend(self.counter.to_be_bytes());
        auth.extend([0u8; 16]);
        auth.extend(u16::try_from(self.cred_id.len())?.to_be_bytes());
        auth.extend(&self.cred_id);
        auth.extend(serde_cbor_2::to_vec(&Cbor::Map(cose))?);
        let mut att = BTreeMap::new();
        att.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
        att.insert(Cbor::Text("attStmt".into()), Cbor::Map(BTreeMap::new()));
        att.insert(Cbor::Text("authData".into()), Cbor::Bytes(auth));
        Ok(json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "response": {
                "attestationObject": b64url(&serde_cbor_2::to_vec(&Cbor::Map(att))?),
                "clientDataJSON": b64url(&cd),
            },
        }))
    }

    /// Signs an assertion for `options`.
    ///
    /// # Errors
    ///
    /// The options have no challenge.
    pub fn assert(&mut self, options: &Value) -> anyhow::Result<Value> {
        let ch = options["publicKey"]["challenge"]
            .as_str()
            .context("no challenge")?;
        let cd = self.client_data("webauthn.get", ch);
        self.counter += 1;
        let mut auth = sha256(self.rp_id.as_bytes()).to_vec();
        auth.push(0x05); // user present, user verified
        auth.extend(self.counter.to_be_bytes());
        let mut msg = auth.clone();
        msg.extend(sha256(&cd));
        let sig: Signature = self.key.sign(&msg);
        Ok(json!({
            "id": b64url(&self.cred_id),
            "rawId": b64url(&self.cred_id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64url(&auth),
                "clientDataJSON": b64url(&cd),
                "signature": b64url(sig.to_der().as_bytes()),
                "userHandle": b64url(&self.handle),
            },
        }))
    }
}

// ---- the browser ----

/// One answer.
#[derive(Debug)]
pub struct Resp {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body, as text.
    pub body: String,
}

impl Resp {
    /// The body as JSON.
    ///
    /// # Errors
    ///
    /// It is not JSON.
    pub fn json(&self) -> anyhow::Result<Value> {
        serde_json::from_str(&self.body)
            .with_context(|| format!("not JSON ({}): {}", self.status, self.body))
    }

    /// The `Location` header.
    #[must_use]
    pub fn location(&self) -> &str {
        self.headers
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    /// The body as JSON, if the status is a success.
    ///
    /// # Errors
    ///
    /// Any other status.
    pub fn ok_json(&self) -> anyhow::Result<Value> {
        if !self.status.is_success() {
            bail!("{}: {}", self.status, self.body);
        }
        self.json()
    }
}

/// Where `path` is reached. The clients here speak no TLS, so a test with an `https` origin has a front on that port
/// which also passes plain connections on.
fn address(base: &Url, path: &str) -> anyhow::Result<Url> {
    let mut url = base.join(path)?;
    if url.scheme() == "https" {
        let set = url.set_scheme("http");
        anyhow::ensure!(set.is_ok(), "no plain address for {url}");
    }
    Ok(url)
}

/// A browser: keeps the session cookie and the page's CSRF token, and sends the configured
/// `Origin` on every change.
#[derive(Debug)]
pub struct Browser {
    base: Url,
    http: reqwest::Client,
    cookie: Option<String>,
    csrf: Option<String>,
}

impl Browser {
    /// A browser for the Keyholder at `base`, which must be its configured origin.
    ///
    /// # Errors
    ///
    /// The HTTP client could not be built.
    pub fn new(base: Url) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            base,
            http,
            cookie: None,
            csrf: None,
        })
    }

    /// The origin.
    #[must_use]
    pub fn base(&self) -> &Url {
        &self.base
    }

    async fn send(&mut self, rb: reqwest::RequestBuilder) -> anyhow::Result<Resp> {
        let resp = rb.send().await?;
        let status = resp.status();
        let headers = resp.headers().clone();
        for c in headers.get_all(header::SET_COOKIE) {
            let c = c.to_str()?;
            let pair = c.split(';').next().unwrap_or_default();
            self.cookie = (!c.contains("Max-Age=0")).then(|| pair.to_owned());
        }
        let body = resp.text().await?;
        let pat = r#"name="csrf-token" content=""#;
        if let Some(i) = body.find(pat) {
            let rest = &body[i + pat.len()..];
            if let Some(end) = rest.find('"') {
                self.csrf = Some(rest[..end].to_owned());
            }
        }
        Ok(Resp {
            status,
            headers,
            body,
        })
    }

    fn req(&self, method: Method, path: &str) -> anyhow::Result<reqwest::RequestBuilder> {
        let mut b = self
            .http
            .request(method.clone(), address(&self.base, path)?);
        if method != Method::GET {
            b = b.header(header::ORIGIN, self.base.origin().ascii_serialization());
            if let Some(t) = &self.csrf {
                b = b.header("x-csrf-token", t);
            }
        }
        if let Some(c) = &self.cookie {
            b = b.header(header::COOKIE, c);
        }
        Ok(b)
    }

    /// `GET path`.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn get(&mut self, path: &str) -> anyhow::Result<Resp> {
        let rb = self.req(Method::GET, path)?;
        self.send(rb).await
    }

    /// `POST path` with a JSON body.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn post_json(&mut self, path: &str, v: &Value) -> anyhow::Result<Resp> {
        let rb = self.req(Method::POST, path)?.json(v);
        self.send(rb).await
    }

    /// `POST path` with a form, including the CSRF field.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn post_form(&mut self, path: &str, fields: &[(&str, &str)]) -> anyhow::Result<Resp> {
        let mut f = url::form_urlencoded::Serializer::new(String::new());
        f.append_pair("_csrf", self.csrf.as_deref().unwrap_or(""));
        for (k, v) in fields {
            f.append_pair(k, v);
        }
        let rb = self
            .req(Method::POST, path)?
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(f.finish());
        self.send(rb).await
    }
}

// ---- the owner ----

/// An identity added in the wizard: its name and its one-time enrollment token.
#[derive(Debug, Clone)]
pub struct Enrolled {
    /// The name.
    pub name: String,
    /// The `kh_` token.
    pub token: String,
}

/// The owner, signed in with a software passkey.
#[derive(Debug)]
pub struct Owner {
    /// The signed-in browser.
    pub browser: Browser,
    /// The owner's passkey.
    pub passkey: SoftKey,
}

/// A webhook receiver on 127.0.0.1 that answers one POST with 200.
async fn one_shot_webhook() -> anyhow::Result<(String, tokio::task::JoinHandle<String>)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return String::new();
        };
        let mut buf = vec![0u8; 16 * 1024];
        let n = s.read(&mut buf).await.unwrap_or(0);
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
            .await;
        String::from_utf8_lossy(&buf[..n]).into_owned()
    });
    Ok((format!("http://127.0.0.1:{port}/testkit-hook"), task))
}

fn between<'a>(body: &'a str, start: &str, end: char) -> Option<&'a str> {
    let i = body.find(start)? + start.len();
    let rest = &body[i..];
    Some(&rest[..rest.find(end)?])
}

impl Owner {
    /// Runs the whole setup wizard on the Keyholder at `base` with `setup_code`: an owner called
    /// `name` with a new passkey, a webhook alert channel on 127.0.0.1 that gets the test alert,
    /// the recovery sheet, and one identity for each of `identities`. Returns the owner, still
    /// signed in, and the identities' tokens.
    ///
    /// # Errors
    ///
    /// Any step answered something other than what the wizard expects.
    pub async fn set_up(
        base: Url,
        setup_code: &str,
        name: &str,
        identities: &[&str],
    ) -> anyhow::Result<(Self, Vec<Enrolled>)> {
        let mut b = Browser::new(base.clone())?;
        b.get("/setup").await?;
        let r = b.post_form("/setup/code", &[("code", setup_code)]).await?;
        if r.location() != "/setup/owner" {
            bail!("the setup code was refused: {} {}", r.status, r.body);
        }
        b.get("/setup/owner").await?;
        let start = b
            .post_json("/setup/owner/start", &json!({ "name": name }))
            .await?
            .ok_json()?;
        let mut key = SoftKey::new(&base);
        let cred = key.register(&start["options"])?;
        b.post_json(
            "/setup/owner/finish",
            &json!({ "ceremony": start["ceremony"], "credential": cred }),
        )
        .await?
        .ok_json()?;

        let (url, hook) = one_shot_webhook().await?;
        b.get("/setup/alerts").await?;
        b.post_form(
            "/setup/alerts/add",
            &[("kind", "webhook"), ("name", "Test kit"), ("url", &url)],
        )
        .await?;
        let page = b.get("/setup/alerts").await?;
        let id = between(&page.body, r#"name="id" value=""#, '"')
            .context("no alert channel on the page")?
            .to_owned();
        b.post_form("/setup/alerts/test", &[("id", &id)]).await?;
        tokio::time::timeout(std::time::Duration::from_secs(10), hook)
            .await
            .context("the test alert never arrived")??;

        b.get("/setup/recovery").await?;
        let r = b.post_form("/setup/recovery", &[("saved", "yes")]).await?;
        if r.location() != "/setup/identity" {
            bail!("the recovery step did not finish: {} {}", r.status, r.body);
        }
        let mut enrolled = Vec::new();
        for n in identities {
            b.get("/setup/identity").await?;
            let r = b.post_form("/setup/identity", &[("name", n)]).await?;
            let token = between(&r.body, r#"id="enrollment-token">"#, '<')
                .context("no enrollment token on the page")?;
            enrolled.push(Enrolled {
                name: (*n).to_owned(),
                token: token.to_owned(),
            });
        }
        let r = b.post_form("/setup/finish", &[]).await?;
        if r.location() != "/" {
            bail!("setup did not finish: {} {}", r.status, r.body);
        }
        Ok((
            Self {
                browser: b,
                passkey: key,
            },
            enrolled,
        ))
    }

    /// Starts a step-up, shows nothing, taps the passkey and finishes it. Returns the signed
    /// terms and the finish's answer.
    ///
    /// # Errors
    ///
    /// The start or the finish was refused; the error holds the answer.
    pub async fn step_up(
        &mut self,
        action: &str,
        subject: Option<&str>,
        input: Value,
        value: Option<&str>,
    ) -> anyhow::Result<(Value, Resp)> {
        let start = self
            .browser
            .post_json(
                "/auth/step-up/start",
                &json!({ "action": action, "subject": subject, "input": input }),
            )
            .await?
            .ok_json()?;
        let a = self.passkey.assert(&start["options"])?;
        let mut body = json!({ "action": action, "ceremony": start["ceremony"], "credential": a });
        if let Some(v) = value {
            body["value"] = json!(v);
        }
        let fin = self
            .browser
            .post_json("/auth/step-up/finish", &body)
            .await?;
        Ok((start["terms"].clone(), fin))
    }

    /// Adds a second passkey called `name` and returns it. The first one still signs.
    ///
    /// # Errors
    ///
    /// Keyholder refused it.
    pub async fn add_passkey(&mut self, base: &Url, name: &str) -> anyhow::Result<SoftKey> {
        let (_, r) = self
            .step_up("passkey.add", None, json!({ "nickname": name }), None)
            .await?;
        let start = self
            .browser
            .post_json("/settings/passkeys/register/start", &r.ok_json()?)
            .await?
            .ok_json()?;
        let mut key = SoftKey::new(base);
        let cred = key.register(&start["options"])?;
        self.browser
            .post_json(
                "/settings/passkeys/register/finish",
                &json!({ "ceremony": start["ceremony"], "credential": cred }),
            )
            .await?
            .ok_json()?;
        Ok(key)
    }

    /// Sets an identity's ceiling, with a step-up.
    ///
    /// # Errors
    ///
    /// The step-up was refused.
    pub async fn set_ceiling(&mut self, identity: &str, ceiling: Value) -> anyhow::Result<()> {
        let (_, r) = self
            .step_up("identity.ceiling", Some(identity), ceiling, None)
            .await?;
        r.ok_json().map(drop)
    }

    /// Approves a request for an existing key with these terms. Returns the finish's answer:
    /// `request`, `loan`, `key` and the loan's `state`.
    ///
    /// # Errors
    ///
    /// The step-up was refused.
    pub async fn approve(
        &mut self,
        request: &str,
        duration_secs: u32,
        uses: u32,
    ) -> anyhow::Result<Value> {
        let (_, r) = self
            .step_up(
                "request.approve",
                Some(request),
                json!({ "duration_secs": duration_secs, "uses": uses }),
                None,
            )
            .await?;
        r.ok_json()
    }

    /// Approves a new-key request, saving the key as `name` with `value`, to be sent to
    /// `host` for reading: as a bearer token, or as basic auth when it is a login's JSON.
    ///
    /// # Errors
    ///
    /// The step-up was refused.
    pub async fn approve_new_key(
        &mut self,
        request: &str,
        duration_secs: u32,
        uses: u32,
        name: &str,
        host: &str,
        value: &str,
    ) -> anyhow::Result<Value> {
        let sent_as = if value.starts_with('{') {
            "login"
        } else {
            "bearer"
        };
        let input = json!({
            "duration_secs": duration_secs,
            "uses": uses,
            "new_key": {
                "name": name, "tier": "brokered", "admin": false, "value_source": "entered",
                "destination": { "hosts": host, "sent_as": sent_as, "allow": "GET HEAD /**" },
            },
        });
        let (_, r) = self
            .step_up("request.approve", Some(request), input, Some(value))
            .await?;
        r.ok_json()
    }

    /// Presses "Allow one retry" on a loan its agent reported as not working
    /// (`POST /loans/{id}/retry`). No passkey: the retry is still a request a person approves.
    ///
    /// # Errors
    ///
    /// The server did not send the owner back to the Now screen.
    pub async fn invite_retry(&mut self, loan: &str) -> anyhow::Result<()> {
        self.browser.get("/").await?;
        let r = self
            .browser
            .post_form(&format!("/loans/{loan}/retry"), &[])
            .await?;
        if r.status != StatusCode::SEE_OTHER || r.location() != "/" {
            bail!("the retry invitation was refused: {} {}", r.status, r.body);
        }
        Ok(())
    }
}

/// A ceiling that lets an identity ask for the keys in `keys` and for new keys of `new_kinds`,
/// up to an hour and 100 uses, exposed tier, five loans open, at any time.
#[must_use]
pub fn open_ceiling(keys: &[&str], new_kinds: &[&str]) -> Value {
    json!({
        "max_terms": { "duration_secs": 3600, "uses": 100 },
        "max_open_loans": 5,
        "scope": { "folders": [], "keys": keys },
        "max_tier": "exposed",
        "new_key_kinds": new_kinds,
        "allow_ssh": false,
        "allow_admin": false,
        "hours": null,
    })
}

// ---- the agent ----

/// An AI identity calling `/api/v1` with its token.
#[derive(Debug, Clone)]
pub struct Agent {
    base: Url,
    token: String,
    http: reqwest::Client,
}

impl Agent {
    /// An agent for the Keyholder at `base`.
    ///
    /// # Errors
    ///
    /// The HTTP client could not be built.
    pub fn new(base: Url, token: &str) -> anyhow::Result<Self> {
        Ok(Self {
            base,
            token: token.to_owned(),
            http: reqwest::Client::builder().build()?,
        })
    }

    /// Calls `method path` with an optional JSON body.
    ///
    /// # Errors
    ///
    /// The request failed (any status is an answer).
    pub async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> anyhow::Result<Resp> {
        let mut rb = self
            .http
            .request(method, address(&self.base, path)?)
            .bearer_auth(&self.token);
        if let Some(b) = body {
            rb = rb.json(b);
        }
        let resp = rb.send().await?;
        Ok(Resp {
            status: resp.status(),
            headers: resp.headers().clone(),
            body: resp.text().await?,
        })
    }

    /// `GET path`.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn get(&self, path: &str) -> anyhow::Result<Resp> {
        self.call(Method::GET, path, None).await
    }

    /// `POST path` with a JSON body.
    ///
    /// # Errors
    ///
    /// The request failed.
    pub async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Resp> {
        self.call(Method::POST, path, Some(body)).await
    }

    /// The identity's id, from `whoami`.
    ///
    /// # Errors
    ///
    /// `whoami` failed.
    pub async fn id(&self) -> anyhow::Result<String> {
        let w = self.get("/api/v1/whoami").await?.ok_json()?;
        w["identity"]["id"]
            .as_str()
            .map(str::to_owned)
            .context("whoami has no identity id")
    }
}
