//! The agent API, `/api/v1`, as `docs/api/openapi.yaml` describes it.
//!
//! Every call but `GET /api/v1/openapi.json` carries an identity's `kh_` bearer token; only its
//! SHA-256 is stored. Cookies never reach these routes and bearer tokens never reach the UI (see
//! [`crate::web::security::origin_check`]). Bodies are JSON, at most 16 KiB, with no unknown
//! fields. Every answer is `Cache-Control: no-store`.

pub mod json;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use kh_core::id::{IdentityId, LoanId, RequestId};
use kh_core::model::KeyKind;
use kh_core::root::ssh::SshKey;
use kh_core::text::{TextError, TextField};
use kh_lend::{AuthOutcome, Caller, Halt, KeyRequest, LendError, NewKeyRequest};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::lending::Lending;
use crate::web::client::From;
use crate::web::ratelimit::Who;
use crate::web::{AppState, BODY_LIMIT};

/// The contract, as JSON, built from `docs/api/openapi.yaml` (checked by a test).
pub const OPENAPI_JSON: &str = include_str!("../../../../docs/api/openapi.json");

/// Calls one token may make in a minute, counted apart here and through the broker.
pub(crate) const CALLS_PER_MINUTE: usize = 600;
/// Tries a refused token gets in ten minutes, and different refused tokens an address gets, before
/// the next ones get a 429 without a lookup. A token that worked lately is let through all the
/// same: programs on one machine, or behind one router, share an address.
pub(crate) const BAD_TOKENS: usize = 20;
pub(crate) const BAD_TOKEN_WINDOW: Duration = Duration::from_secs(600);

/// The routes, to be nested at `/api`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/whoami", get(whoami))
        .route("/v1/status", get(status))
        .route("/v1/requests/key", post(request_key))
        .route("/v1/requests/new", post(request_new))
        .route("/v1/requests/{id}", get(get_request).delete(cancel_request))
        .route("/v1/read", post(read_gone))
        .route("/v1/ssh/key", post(set_ssh_key))
        .route("/v1/loans/{id}/return", post(return_loan))
        .route("/v1/loans/{id}/report", post(report_loan))
        .route("/v1/used/{id}", post(say_used))
        .route("/v1/client", get(client))
        .route("/v1/openapi.json", get(openapi))
        .merge(crate::root::visits::agent_routes())
        .merge(crate::root::api::routes())
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such route") })
}

// ---- errors ----

/// An error in the contract's shape: `{"error": {"code", "message", ...}}`.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: Value,
    retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({ "error": { "code": code, "message": message.into() } }),
            retry_after: None,
        }
    }

    /// The status, the code and the message, for the broker's channel.
    pub(crate) fn parts(&self) -> (StatusCode, &str, &str) {
        let field = |k| self.body["error"][k].as_str().unwrap_or_default();
        (self.status, field("code"), field("message"))
    }

    fn with(mut self, k: &'static str, v: Value) -> Self {
        self.body["error"][k] = v;
        self
    }

    pub(crate) fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "this token does not work here: it may be wrong, expired, replaced, or used from another machine",
        )
    }

    pub(crate) fn rate_limited(secs: u64) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many calls; wait and try again",
        );
        e.retry_after = Some(secs);
        e
    }

    pub(crate) fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", message)
    }

    pub(crate) fn halted(h: Halt) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lending_halted",
            h.message(),
        )
        .with("halted", json::halted(h))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut r = (self.status, axum::Json(self.body)).into_response();
        if let Some(s) = self.retry_after
            && let Ok(v) = HeaderValue::from_str(&s.to_string())
        {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        r
    }
}

fn text_problem(e: &TextError, argv_index: Option<usize>) -> Value {
    let field = |f: TextField| match f {
        TextField::Reason => "reason",
        TextField::CommandLine => "command_line",
        TextField::ServiceName => "service",
        TextField::AccessWanted => "access",
        TextField::KeyRef => "key",
        TextField::Note => "note",
        TextField::Point => "point",
    };
    let mut v = match *e {
        TextError::TooShort { field: f, .. } => {
            json!({ "field": field(f), "problem": "too_short" })
        }
        TextError::TooLong { field: f } => json!({ "field": field(f), "problem": "too_long" }),
        TextError::EdgeWhitespace { field: f } => {
            json!({ "field": field(f), "problem": "edge_whitespace" })
        }
        TextError::Forbidden {
            field: f,
            position,
            code_point,
            ..
        } => json!({
            "field": field(f), "problem": "forbidden", "position": position, "code_point": code_point,
        }),
        TextError::CombiningRun { field: f, position } => {
            json!({ "field": field(f), "problem": "combining_run", "position": position })
        }
        TextError::WhitespaceRun { field: f, position } => {
            json!({ "field": field(f), "problem": "whitespace_run", "position": position })
        }
    };
    if let Some(i) = argv_index {
        v["argv_index"] = json!(i);
    }
    v
}

/// The lending core's error as the API's. Database details are logged, never sent.
pub(crate) fn lend_error(e: LendError) -> ApiError {
    let status = StatusCode::from_u16(e.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    match e {
        LendError::Store(err) => {
            tracing::error!(error = %err, "lending database error");
            ApiError::new(status, "internal", "something went wrong inside Keyholder")
        }
        LendError::Halted(h) => ApiError::halted(h),
        LendError::TooManyKeys => {
            let mut err = ApiError::new(status, "rate_limited", e.to_string());
            err.retry_after = Some(3600);
            err
        }
        LendError::Refused { refusal, request } => {
            let message = refusal.to_string();
            ApiError::new(status, "refused", message.clone())
                .with(
                    "refusal",
                    json!({ "rule": refusal.rule(), "message": message }),
                )
                .with("request_id", json!(request.to_string()))
        }
        LendError::RootRefused { rule, why, request } => {
            let e = ApiError::new(status, "refused", why.clone())
                .with("refusal", json!({ "rule": rule, "message": why }));
            match request {
                Some(id) => e.with("request_id", json!(id.to_string())),
                None => e,
            }
        }
        LendError::IdentityPaused { at_ms, reason } => {
            let p = kh_lend::Paused { at_ms, reason };
            ApiError::new(status, "identity_paused", e_paused_message())
                .with("paused", json::paused(Some(&p)))
        }
        LendError::InvalidText { error, argv_index } => {
            ApiError::new(status, "invalid_text", error.to_string())
                .with("text", text_problem(&error, argv_index))
        }
        LendError::Vault(f) => {
            tracing::warn!(error = %f, "the vault failed a lending call");
            ApiError::new(
                status,
                "vault_failed",
                "the vault failed; the use stays counted. Do not retry automatically",
            )
        }
        other => ApiError::new(status, other.code(), other.to_string()),
    }
}

fn e_paused_message() -> &'static str {
    "this identity is paused; a person must resume it"
}

// ---- the caller ----

/// The calling identity, from its bearer token.
#[derive(Debug)]
pub struct Agent {
    pub identity: IdentityId,
    pub lending: Arc<dyn Lending>,
}

impl FromRequestParts<AppState> for Agent {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, ApiError> {
        let Ok(From(caller)) = From::from_request_parts(parts, app).await;
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        may_be_older_copy(app, &parts.method).await?;
        let identity = identify(app, caller, token, "api").await?;
        let lending = app
            .lending
            .clone()
            .ok_or_else(|| ApiError::halted(Halt::VaultUnreachable))?;
        Ok(Self { identity, lending })
    }
}

/// Refuses agents while this database is an older copy: it may still know a token that was revoked since. Until that was
/// checked after a start, an agent may look, such as at why nothing is lent, but change nothing.
async fn may_be_older_copy(app: &AppState, method: &axum::http::Method) -> Result<(), ApiError> {
    let s = async { kh_lend::store_state(&mut *app.store.pool().acquire().await?).await }
        .await
        .map_err(|e: sqlx::Error| lend_error(e.into()))?;
    if s.behind {
        return Err(ApiError::halted(Halt::StoreBehind));
    }
    if s.waiting && method != axum::http::Method::GET {
        return Err(ApiError::halted(Halt::StoreUnchecked));
    }
    Ok(())
}

/// Refuses a call before its token is looked up: from a token that made too many calls or was refused too often, or
/// from an address that sent too many different refused tokens. A token that worked lately skips the last one, so a
/// flood of made-up tokens is stopped here and doesn't hold up the good ones beside it.
pub(crate) fn before_lookup(
    app: &AppState,
    ip: IpAddr,
    who: Who,
    bucket: &'static str,
) -> Result<(), ApiError> {
    let l = &app.limiter;
    if l.exhausted(bucket, who, CALLS_PER_MINUTE, Duration::from_secs(60)) {
        return Err(ApiError::rate_limited(60));
    }
    let bad = |w: Who| l.exhausted("api_bad_token", w, BAD_TOKENS, BAD_TOKEN_WINDOW);
    if bad(who) || (!app.known_tokens.contains(who) && bad(ip.into())) {
        return Err(ApiError::rate_limited(BAD_TOKEN_WINDOW.as_secs()));
    }
    Ok(())
}

/// Counts a call with a good token, and remembers the token.
pub(crate) fn count_call(app: &AppState, who: Who, bucket: &'static str) -> Result<(), ApiError> {
    app.known_tokens.remember(who);
    if app
        .limiter
        .allow(bucket, who, CALLS_PER_MINUTE, Duration::from_secs(60))
    {
        Ok(())
    } else {
        Err(ApiError::rate_limited(60))
    }
}

/// The answer to a missing or refused token. Each token is counted, and the address once for each different one: a
/// program that keeps sending one bad token uses up its own tries, not those of its neighbours.
pub(crate) fn bad_token(app: &AppState, ip: IpAddr, token: Option<&str>) -> ApiError {
    let l = &app.limiter;
    // A missing token counts as one token, the empty one.
    let who = Who::token(ip, token.unwrap_or_default());
    if !l.exhausted("api_bad_token", who, 1, BAD_TOKEN_WINDOW) {
        l.allow("api_bad_token", ip, BAD_TOKENS, BAD_TOKEN_WINDOW);
    }
    if l.allow("api_bad_token", who, BAD_TOKENS, BAD_TOKEN_WINDOW) {
        ApiError::unauthorized()
    } else {
        ApiError::rate_limited(BAD_TOKEN_WINDOW.as_secs())
    }
}

/// The identity a token belongs to, whichever way it came in. `bucket` counts its calls: the API
/// and the broker each have their own.
pub(crate) async fn identify(
    app: &AppState,
    caller: Caller,
    token: Option<&str>,
    bucket: &'static str,
) -> Result<IdentityId, ApiError> {
    let ip = caller.ip;
    let token = token.ok_or_else(|| bad_token(app, ip, None))?;
    let who = Who::token(ip, token);
    before_lookup(app, ip, who, bucket)?;
    // Without a vault nothing can be lent, so no token is worth checking.
    let Some(lending) = &app.lending else {
        return Err(ApiError::halted(Halt::VaultUnreachable));
    };
    // Every refusal answers the same, so a copied token teaches its holder nothing. The owner sees why.
    match lending
        .authenticate(token, caller)
        .await
        .map_err(lend_error)?
    {
        AuthOutcome::Agent(identity) => {
            count_call(app, who, bucket)?;
            return Ok(identity);
        }
        AuthOutcome::Unknown | AuthOutcome::Expired => {}
        AuthOutcome::MachineUnknown => tracing::warn!(
            address = %ip,
            "an agent's first call came through a proxy Keyholder does not trust, so its token could not be \
             bound to a machine: set KEYHOLDER_TRUSTED_PROXIES to that proxy's address"
        ),
        AuthOutcome::WrongMachine {
            identity,
            name,
            first,
        } => {
            tracing::warn!(%identity, address = %ip, "a live agent token was used from another machine");
            // Each of these writes a row, so it matters that `bad_token` stops one token that keeps doing it.
            if first {
                alert_wrong_machine(app, &name, ip);
            }
        }
    }
    Err(bad_token(app, ip, Some(token)))
}

/// Tells the owner, without holding up the answer.
fn alert_wrong_machine(app: &AppState, name: &str, ip: std::net::IpAddr) {
    crate::alerts::notify_soon(
        app,
        crate::alerts::Weight::Important,
        "Keyholder: an AI's token was used from another machine",
        format!(
            "The token of {name} was used from {ip}, which is not the machine it is bound to, and was refused. \
             Someone may have copied it. If you did not move this AI, replace or revoke its token on its page."
        ),
    );
}

/// A JSON body: at most 16 KiB, no unknown fields. Read by hand so every failure is in the
/// contract's shape.
#[derive(Debug)]
pub struct Body16<T>(pub T);

impl<T: DeserializeOwned> axum::extract::FromRequest<AppState> for Body16<T> {
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, _: &AppState) -> Result<Self, ApiError> {
        read_json(req, BODY_LIMIT, "the body is over 16 KiB")
            .await
            .map(Body16)
    }
}

/// Reads a JSON body of at most `limit` bytes.
pub(crate) async fn read_json<T: DeserializeOwned>(
    req: axum::extract::Request,
    limit: usize,
    too_large: &'static str,
) -> Result<T, ApiError> {
    let ct = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !ct.starts_with("application/json") {
        return Err(ApiError::bad("the body must be application/json"));
    }
    let bytes: Bytes = axum::body::to_bytes(req.into_body(), limit)
        .await
        .map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large", too_large))?;
    // serde's message names the field or position, never a value from the body.
    serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::bad(format!("the body is not valid: {}", body_problem(&e))))
}

fn body_problem(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    match e.classify() {
        Category::Syntax | Category::Eof | Category::Io => {
            format!("not JSON (line {}, column {})", e.line(), e.column())
        }
        // Data errors name the field and the expected type. Strip anything quoted, which may be
        // part of the agent's input.
        Category::Data => {
            let s = e.to_string();
            let mut out = String::new();
            let mut quoted = false;
            for c in s.chars() {
                if c == '`' || c == '"' {
                    quoted = !quoted;
                    if quoted {
                        out.push_str("`…`");
                    }
                    continue;
                }
                if !quoted {
                    out.push(c);
                }
            }
            out
        }
    }
}

pub(crate) fn ok(v: Value) -> Response {
    (StatusCode::OK, axum::Json(v)).into_response()
}

fn created(v: Value, id: RequestId) -> Response {
    let mut r = (StatusCode::CREATED, axum::Json(v)).into_response();
    if let Ok(loc) = HeaderValue::from_str(&format!("/api/v1/requests/{id}")) {
        r.headers_mut().insert(header::LOCATION, loc);
    }
    r
}

/// The identity's ceiling, to word refusals.
async fn ceiling_of(a: &Agent) -> Option<kh_core::ceiling::Ceiling> {
    a.lending
        .whoami(a.identity)
        .await
        .ok()
        .map(|w| w.ceiling.ceiling)
}

async fn request_json(a: &Agent, r: &kh_lend::RequestView) -> Value {
    let c = if r.refusal_rule.is_some() {
        ceiling_of(a).await
    } else {
        None
    };
    json::request(r, c.as_ref())
}

// ---- handlers ----

pub(crate) type ApiResult = Result<Response, ApiError>;

async fn whoami(State(app): State<AppState>, a: Agent) -> ApiResult {
    let w = a.lending.whoami(a.identity).await.map_err(lend_error)?;
    let broker = app.cfg.broker.as_ref();
    let broker = broker.map(|b| b.origin.origin().ascii_serialization());
    Ok(ok(json::whoami(&w, broker.as_deref())))
}

async fn status(a: Agent) -> ApiResult {
    let s = a.lending.status(a.identity).await.map_err(lend_error)?;
    let c = if s.requests.iter().any(|r| r.refusal_rule.is_some()) {
        ceiling_of(&a).await
    } else {
        None
    };
    let unsaid = a.lending.unsaid(a.identity).await.map_err(lend_error)?;
    Ok(ok(json::status(&s, c.as_ref(), &unsaid)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshKeyBody {
    public_key: String,
}

async fn set_ssh_key(a: Agent, Body16(b): Body16<SshKeyBody>) -> ApiResult {
    let key = SshKey::parse(&b.public_key).ok_or_else(|| {
        ApiError::bad("public_key must be one line with an Ed25519 key: ssh-ed25519 AAAA…")
    })?;
    let set = a
        .lending
        .set_ssh_key(a.identity, key)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({
        "public_key": set.key.to_string(),
        "fingerprint": set.key.fingerprint(),
        "set_at": json::time(set.set_ms),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyRequestBody {
    key: String,
    duration_secs: u32,
    uses: u32,
    reason: String,
    #[serde(default)]
    retry_of: Option<String>,
}

async fn request_key(a: Agent, Body16(b): Body16<KeyRequestBody>) -> ApiResult {
    let retry_of = b
        .retry_of
        .as_deref()
        .map(RequestId::parse)
        .transpose()
        .map_err(|_| ApiError::bad("retry_of must be a request id"))?;
    let r = a
        .lending
        .request_key(
            a.identity,
            KeyRequest {
                key: b.key,
                duration_secs: b.duration_secs,
                uses: b.uses,
                reason: b.reason,
                retry_of,
            },
        )
        .await
        .map_err(lend_error)?;
    let id = r.id;
    Ok(created(request_json(&a, &r).await, id))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKeyRequestBody {
    service: String,
    kind: KeyKind,
    #[serde(default)]
    access: Option<String>,
    duration_secs: u32,
    uses: u32,
    reason: String,
}

async fn request_new(a: Agent, Body16(b): Body16<NewKeyRequestBody>) -> ApiResult {
    let r = a
        .lending
        .request_new_key(
            a.identity,
            NewKeyRequest {
                service: b.service,
                kind: b.kind,
                access: b.access,
                duration_secs: b.duration_secs,
                uses: b.uses,
                reason: b.reason,
            },
        )
        .await
        .map_err(lend_error)?;
    let id = r.id;
    Ok(created(request_json(&a, &r).await, id))
}

fn request_id(s: &str) -> Result<RequestId, ApiError> {
    // A malformed id is no different from one that does not exist.
    RequestId::parse(s).map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

async fn get_request(
    a: Agent,
    Path(id): Path<String>,
    q: Result<Query<WaitQuery>, axum::extract::rejection::QueryRejection>,
) -> ApiResult {
    let id = request_id(&id)?;
    let Query(q) = q.map_err(|_| ApiError::bad("wait is a number of seconds from 0 to 30"))?;
    if q.wait > 30 {
        return Err(ApiError::bad("wait is a number of seconds from 0 to 30"));
    }
    let r = a
        .lending
        .wait_request(a.identity, id, Duration::from_secs(q.wait))
        .await
        .map_err(lend_error)?;
    Ok(ok(request_json(&a, &r).await))
}

async fn cancel_request(a: Agent, Path(id): Path<String>) -> ApiResult {
    let id = request_id(&id)?;
    match a.lending.cancel_request(a.identity, id).await {
        Ok(r) => Ok(ok(request_json(&a, &r).await)),
        Err(LendError::RequestDecided) => {
            let r = a
                .lending
                .wait_request(a.identity, id, Duration::ZERO)
                .await
                .map_err(lend_error)?;
            let v = request_json(&a, &r).await;
            Err(lend_error(LendError::RequestDecided).with("request", v))
        }
        Err(e) => Err(lend_error(e)),
    }
}

/// `POST /api/v1/read` is gone: Keyholder never hands a stored secret to an agent. The route stays
/// only to say so, with `410 Gone`, whatever the body. It reads nothing and spends nothing.
async fn read_gone(_a: Agent) -> ApiError {
    ApiError::new(
        StatusCode::GONE,
        "values_not_given",
        "Keyholder never hands a stored value to an agent; use the loan through Keyholder instead",
    )
}

async fn return_loan(a: Agent, Path(id): Path<String>) -> ApiResult {
    let id = LoanId::parse(&id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found"))?;
    match a.lending.return_loan(a.identity, id).await {
        Ok((l, rev)) => Ok(ok(
            json!({ "loan": json::loan(&l), "revocation": rev.as_str() }),
        )),
        Err(LendError::LoanEnded) => {
            let mut err = lend_error(LendError::LoanEnded);
            if let Ok(s) = a.lending.status(a.identity).await
                && let Some(l) = s.loans.iter().find(|l| l.id == id)
            {
                err = err.with("loan", json::loan(l));
            }
            Err(err)
        }
        Err(e) => Err(lend_error(e)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportBody {
    outcome: String,
    note: String,
}

async fn report_loan(a: Agent, Path(id): Path<String>, Body16(b): Body16<ReportBody>) -> ApiResult {
    let id = LoanId::parse(&id)
        .map_err(|_| ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found"))?;
    if b.outcome != "failed" {
        return Err(ApiError::bad("outcome must be failed"));
    }
    match a.lending.report_failure(a.identity, id, b.note).await {
        Ok((l, rev)) => Ok(ok(
            json!({ "loan": json::loan(&l), "revocation": rev.as_str() }),
        )),
        Err(e @ (LendError::LoanEnded | LendError::AlreadyReported)) => {
            let mut err = lend_error(e);
            if let Ok(s) = a.lending.status(a.identity).await
                && let Some(l) = s.loans.iter().find(|l| l.id == id)
            {
                err = err.with("loan", json::loan(l));
            }
            Err(err)
        }
        Err(e) => Err(lend_error(e)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaidBody {
    points: Vec<String>,
}

async fn say_used(a: Agent, Path(id): Path<String>, Body16(b): Body16<SaidBody>) -> ApiResult {
    let id = kh_lend::AccessId::parse(&id)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found"))?;
    a.lending
        .say_used(a.identity, id, b.points)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({ "id": id.to_string(), "said": true })))
}

/// One `kh` build of this release.
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientBuild {
    pub version: String,
    pub target: String,
    pub sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientsFile {
    clients: Vec<ClientBuild>,
}

/// Reads the release's `clients.json` (`{"clients":[{version,target,sha256}]}`).
///
/// # Errors
///
/// The file is missing, not that shape, or holds a hash that is not 64 lower-case hex digits.
pub fn read_clients(path: &std::path::Path) -> anyhow::Result<Vec<ClientBuild>> {
    use anyhow::Context as _;
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read KEYHOLDER_CLIENTS_FILE {}", path.display()))?;
    let f: ClientsFile =
        serde_json::from_str(&text).context("KEYHOLDER_CLIENTS_FILE is not a clients.json")?;
    for c in &f.clients {
        if c.sha256.len() != 64
            || !c
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            anyhow::bail!("KEYHOLDER_CLIENTS_FILE has a hash that is not 64 lower-case hex digits");
        }
    }
    Ok(f.clients)
}

async fn client(State(app): State<AppState>, _a: Agent) -> ApiResult {
    // Enforcement is the owner's setting, which arrives with the settings screens; off until then.
    Ok(ok(json!({
        "server_version": env!("CARGO_PKG_VERSION"),
        "enforce": false,
        "clients": app.clients,
    })))
}

async fn openapi() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        OPENAPI_JSON,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clients_json() {
        let dir = std::env::temp_dir().join(format!("kh-clients-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("clients.json");
        let h = "ab".repeat(32);
        std::fs::write(
            &p,
            format!(r#"{{"clients":[{{"version":"0.1.0","target":"x86_64-unknown-linux-musl","sha256":"{h}"}}]}}"#),
        )
        .unwrap();
        assert_eq!(read_clients(&p).unwrap()[0].sha256, h);
        std::fs::write(
            &p,
            r#"{"clients":[{"version":"0.1.0","target":"t","sha256":"AB"}]}"#,
        )
        .unwrap();
        assert!(read_clients(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
