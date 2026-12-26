//! What a machine's helper calls, under `/api/v1/root/`, as `docs/api/openapi.yaml` describes it.
//!
//! Every call but the enrolment carries the machine's `khh_` token. An agent's `kh_` token gets a 401 here, and a
//! `khh_` token gets one everywhere else. Nothing here returns an input file's contents or a stored value.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::routing::{get, post};
use kh_core::activity::{Batch, Recording};
use kh_core::id::{HostId, RootRunId};
use kh_lend::{
    Caller, Halt, LendError, RootAsk, RootOutcome, RootRefusal, RootResult, RootState, RootView,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sqlx::{Row, SqliteConnection};

use super::activity::{self, Taken};
use super::{enrol, host_for_token, looks, owner_keys};
use crate::api::{
    ApiError, ApiResult, BAD_TOKEN_WINDOW, BAD_TOKENS, bad_token, before_lookup, count_call,
    lend_error, ok, read_json,
};
use crate::events::{Actor, ev};
use crate::lending::Lending;
use crate::web::AppState;
use crate::web::client::From;
use crate::web::error::AppError;
use crate::web::ratelimit::Who;

/// A run document and 128 KiB of files, with room for JSON's escapes.
const ASK_LIMIT: usize = 512 * 1024;

/// The routes, to be merged into `/api`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/root/enrol", post(enrol_host))
        .route("/v1/root/policy", get(policy))
        .route("/v1/root/report", post(report))
        .route("/v1/root/activity", post(recorded))
        .route("/v1/root/activity/orders", get(looks::orders))
        .route("/v1/root/activity/orders/{id}", post(looks::answered))
        .route("/v1/root/requests", post(ask))
        .route("/v1/root/refusals", post(refused))
        .route("/v1/root/requests/{id}", get(wait).delete(cancel))
        .route("/v1/root/requests/{id}/start", post(start))
        .route("/v1/root/requests/{id}/result", post(result))
        .merge(super::folders::routes())
        .merge(super::visits::routes())
        .merge(super::deliveries::routes())
}

pub(super) fn internal(e: AppError) -> ApiError {
    tracing::error!(error = ?e, "a root helper's call failed");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "something went wrong inside Keyholder",
    )
}

pub(super) fn db(e: sqlx::Error) -> ApiError {
    internal(e.into())
}

pub(super) fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "not found")
}

/// Counts one try at enrolling from an address, and refuses if it made too many. A try carries no token, only what
/// the enrolment code proves, so it is counted before it is checked, and apart from everything else.
fn enrol_limited(app: &AppState, ip: std::net::IpAddr) -> Result<(), ApiError> {
    if app
        .limiter
        .allow("root_enrol", ip, BAD_TOKENS, BAD_TOKEN_WINDOW)
    {
        Ok(())
    } else {
        Err(ApiError::rate_limited(BAD_TOKEN_WINDOW.as_secs()))
    }
}

/// Refuses machines while this database is known to be an older copy: it may still know one that was removed since. While
/// that is only unchecked after a start, they are served, so that what they record keeps arriving.
async fn not_older_copy(app: &AppState) -> Result<(), ApiError> {
    let mut conn = app.store.pool().acquire().await.map_err(db)?;
    if kh_lend::store_state(&mut conn).await.map_err(db)?.behind {
        return Err(ApiError::halted(Halt::StoreBehind));
    }
    Ok(())
}

/// The machine that a token belongs to. A wrong one counts against the address, and a right one against its limit.
pub(crate) async fn machine(
    app: &AppState,
    caller: Caller,
    token: Option<&str>,
    bucket: &'static str,
) -> Result<HostId, ApiError> {
    let token = token.ok_or_else(|| bad_token(app, caller.ip, None))?;
    let who = Who::token(caller.ip, token);
    before_lookup(app, caller.ip, who, bucket)?;
    not_older_copy(app).await?;
    let host = host_for_token(&app.store, token)
        .await
        .map_err(internal)?
        .ok_or_else(|| bad_token(app, caller.ip, Some(token)))?;
    count_call(app, who, bucket)?;
    Ok(host)
}

/// The calling machine, from its bearer token.
#[derive(Debug)]
pub struct Machine {
    pub(super) host: HostId,
    pub(super) lending: Arc<dyn Lending>,
}

impl FromRequestParts<AppState> for Machine {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, ApiError> {
        let Ok(From(caller)) = From::from_request_parts(parts, app).await;
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        let host = machine(app, caller, token, "api").await?;
        let lending = app
            .lending
            .clone()
            .ok_or_else(|| ApiError::halted(Halt::VaultUnreachable))?;
        Ok(Self { host, lending })
    }
}

/// A JSON body of at most [`ASK_LIMIT`], with no unknown fields.
#[derive(Debug)]
pub(super) struct Body<T>(pub(super) T);

impl<T: DeserializeOwned> FromRequest<AppState> for Body<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, _: &AppState) -> Result<Self, ApiError> {
        read_json(req, ASK_LIMIT, "the body is over 512 KiB")
            .await
            .map(Body)
    }
}

fn hex32(s: &str) -> Result<[u8; 32], ApiError> {
    let mut out = [0; 32];
    hex::decode_to_slice(s, &mut out)
        .map(|()| out)
        .map_err(|_| ApiError::bad("a hash or random number is 64 hex digits"))
}

fn run_id(s: &str) -> Result<RootRunId, ApiError> {
    RootRunId::parse(s).map_err(|_| not_found())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hello {
    random: String,
    proof: String,
}

async fn enrol_host(
    State(app): State<AppState>,
    From(caller): From,
    Body(b): Body<Hello>,
) -> ApiResult {
    enrol_limited(&app, caller.ip)?;
    not_older_copy(&app).await?;
    let (random, proof) = (hex32(&b.random)?, hex32(&b.proof)?);
    let done = enrol(&app.store, &app.origin, app.cfg.rp_id(), &random, &proof)
        .await
        .map_err(internal)?
        .ok_or_else(ApiError::unauthorized)?;
    Ok(ok(
        json!({ "answer": done.answer, "proof": hex::encode(done.proof) }),
    ))
}

/// A signed step-up, for the helper to check with the keys it trusts.
pub(super) async fn proof_json(conn: &mut SqliteConnection, id: &str) -> Result<Value, ApiError> {
    let r = sqlx::query(
        "SELECT passkey_id, terms_text, nonce, assertion_json FROM step_up_proofs WHERE id = ?",
    )
    .bind(id)
    .fetch_one(conn)
    .await
    .map_err(db)?;
    let nonce: Vec<u8> = r.try_get("nonce").map_err(db)?;
    Ok(json!({
        "passkey": r.try_get::<String, _>("passkey_id").map_err(db)?,
        "terms": r.try_get::<String, _>("terms_text").map_err(db)?,
        "nonce": hex::encode(nonce),
        "assertion": r.try_get::<String, _>("assertion_json").map_err(db)?,
    }))
}

/// The newest policy: the signed list and this machine's own section. Also which owner passkeys still exist, so a
/// removed one stops working here, and who vouched for the newer ones.
async fn policy(State(app): State<AppState>, m: Machine) -> ApiResult {
    let mut conn = app.store.pool().acquire().await.map_err(db)?;
    let newest: Option<(i64, String)> =
        sqlx::query_as("SELECT serial, proof_id FROM root_policies ORDER BY serial DESC LIMIT 1")
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
    let signed = match newest {
        None => Value::Null,
        Some((serial, proof)) => {
            let section: Option<String> = sqlx::query_scalar(
                "SELECT section FROM root_policy_sections WHERE serial = ? AND host_id = ?",
            )
            .bind(serial)
            .bind(m.host.to_string())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db)?;
            json!({
                "serial": serial,
                "section": section,
                "proof": proof_json(&mut conn, &proof).await?,
            })
        }
    };
    let keys = owner_keys(&mut conn).await.map_err(internal)?;
    let vouched: Vec<(String, String)> =
        sqlx::query_as("SELECT proof_id, passkey_id FROM host_trusts ORDER BY created_at")
            .fetch_all(&mut *conn)
            .await
            .map_err(db)?;
    let mut trusts = Vec::new();
    for (proof, id) in vouched {
        if let Some(k) = keys.iter().find(|k| k.id == id) {
            trusts.push(json!({ "passkey": k, "proof": proof_json(&mut conn, &proof).await? }));
        }
    }
    Ok(ok(json!({
        "policy": signed,
        "passkeys": keys.iter().map(|k| &k.id).collect::<Vec<_>>(),
        "trusts": trusts,
        "broker": super::deliveries::broker(&app),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    accepted_serial: u32,
    low_disk: bool,
    /// Left out while the helper doesn't know yet.
    recording: Option<Recording>,
    /// When records were lost, in Unix milliseconds, if the owner hasn't looked since.
    lost_at: Option<u64>,
}

/// What the helper has accepted at its console, whether its disk is nearly full, and whether it records what the
/// accounts do. Nothing starts as root on a machine that hasn't lately said that it does.
async fn report(State(app): State<AppState>, m: Machine, Body(b): Body<Report>) -> ApiResult {
    let mut tx = app
        .store
        .begin_write()
        .await
        .map_err(|e| internal(e.into()))?;
    let before: Option<i64> = sqlx::query_scalar("SELECT low_disk_at FROM hosts WHERE id = ?")
        .bind(m.host.to_string())
        .fetch_one(tx.conn())
        .await
        .map_err(db)?;
    let low = b.low_disk.then(|| before.unwrap_or_else(kh_store::now_ms));
    sqlx::query(
        "UPDATE hosts SET accepted_serial = ?, low_disk_at = ? WHERE id = ? AND removed_at IS NULL",
    )
    .bind(b.accepted_serial)
    .bind(low)
    .bind(m.host.to_string())
    .execute(tx.conn())
    .await
    .map_err(db)?;
    if low.is_some() && before.is_none() {
        tx.append_event(ev(
            "host.low_disk",
            Actor::System,
            Some(m.host.to_string()),
            json!({}),
        ))
        .await
        .map_err(|e| internal(e.into()))?;
    }
    let mut tell = false;
    if let Some(r) = b.recording {
        let lost_at = b.lost_at.map(i64::try_from).transpose();
        let lost_at = lost_at.map_err(|_| ApiError::bad("lost_at is out of range"))?;
        tell = activity::note(&mut tx, m.host, (r, lost_at), kh_store::now_ms())
            .await
            .map_err(internal)?;
    }
    tx.commit().await.map_err(|e| internal(e.into()))?;
    if tell {
        activity::tell_stopped(&app);
    }
    Ok(ok(json!({})))
}

/// One summary of what the accounts on the machine did.
async fn recorded(State(app): State<AppState>, m: Machine, Body(b): Body<Batch>) -> ApiResult {
    b.check().map_err(|e| ApiError::bad(e.to_string()))?;
    match activity::take(&app.store, m.host, &b, kh_store::now_ms())
        .await
        .map_err(internal)?
    {
        Taken::Yes { left_out, flooded } => {
            if left_out {
                activity::tell_left_out(&app);
            }
            if flooded {
                activity::tell_flooded(&app);
            }
            Ok(ok(json!({})))
        }
        Taken::No { tell } => {
            if tell {
                activity::tell_refused(&app);
            }
            Err(ApiError::new(
                StatusCode::CONFLICT,
                "batch_out_of_order",
                "this batch's number doesn't follow the last one, or belongs to another batch",
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    run: String,
    reason: String,
    #[serde(default)]
    files: BTreeMap<String, String>,
}

fn state_json(r: &RootView) -> Value {
    json!({ "id": r.id.to_string(), "state": r.state.as_str() })
}

/// The request as it stands. Once approved, it carries the owner's signature for the helper to check.
async fn view(app: &AppState, r: &RootView) -> ApiResult {
    let mut v = state_json(r);
    if r.state == RootState::Approved
        && let Some(p) = &r.proof_id
    {
        let mut conn = app.store.pool().acquire().await.map_err(db)?;
        v["proof"] = proof_json(&mut conn, p).await?;
    }
    Ok(ok(v))
}

/// Tells the owner when a request set off the alarm. The words are Keyholder's own, never the agent's.
fn root_error(app: &AppState, e: LendError) -> ApiError {
    if matches!(&e, LendError::RootRefused { rule, .. } if rule == "alarm") {
        super::alert(
            app,
            "Keyholder: an AI asked for something on the alarm list",
            "An AI asked to run something as root that is on the alarm list, such as adding an account or changing \
             sudo rules. It was refused and nothing ran. Look at it on the Requests page.",
        );
    }
    lend_error(e)
}

async fn ask(State(app): State<AppState>, m: Machine, Body(b): Body<AskBody>) -> ApiResult {
    let ask = RootAsk {
        run_doc: b.run,
        reason: b.reason,
        files: b.files,
    };
    let r = m
        .lending
        .root_ask(m.host, ask)
        .await
        .map_err(|e| root_error(&app, e))?;
    Ok(ok(state_json(&r)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalBody {
    id: String,
    account: String,
    task: String,
    reason: String,
    rule: String,
}

/// The helper refused an agent before writing a run document. The answer is that refusal, once it is stored.
async fn refused(State(app): State<AppState>, m: Machine, Body(b): Body<RefusalBody>) -> ApiResult {
    let refusal = RootRefusal {
        id: run_id(&b.id)?,
        account: b.account,
        task: b.task,
        reason: b.reason,
        rule: b.rule,
    };
    let r = m
        .lending
        .root_refused(m.host, refusal)
        .await
        .map_err(|e| root_error(&app, e))?;
    Ok(ok(state_json(&r)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

async fn wait(
    State(app): State<AppState>,
    m: Machine,
    Path(id): Path<String>,
    q: Result<Query<WaitQuery>, axum::extract::rejection::QueryRejection>,
) -> ApiResult {
    let id = run_id(&id)?;
    let secs = q
        .ok()
        .map(|Query(q)| q.wait)
        .filter(|w| *w <= 30)
        .ok_or_else(|| ApiError::bad("wait is a number of seconds from 0 to 30"))?;
    let r = m
        .lending
        .root_wait(m.host, id, Duration::from_secs(secs))
        .await
        .map_err(lend_error)?;
    view(&app, &r).await
}

async fn cancel(m: Machine, Path(id): Path<String>) -> ApiResult {
    let r = m
        .lending
        .root_cancel(m.host, run_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(state_json(&r)))
}

async fn start(m: Machine, Path(id): Path<String>) -> ApiResult {
    m.lending
        .root_start(m.host, run_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    outcome: String,
    #[serde(default)]
    exit_code: Option<u8>,
    duration_ms: u32,
    output_bytes: u32,
    output_sha256: String,
}

async fn result(m: Machine, Path(id): Path<String>, Body(b): Body<ResultBody>) -> ApiResult {
    let outcome = match (b.outcome.as_str(), b.exit_code) {
        ("exited", Some(c)) => RootOutcome::Exited(c),
        ("killed", None) => RootOutcome::Killed,
        ("timed_out", None) => RootOutcome::TimedOut,
        ("not_started", None) => RootOutcome::NotStarted,
        _ => {
            return Err(ApiError::bad(
                "the outcome is not one of the known ones, or its exit code doesn't fit",
            ));
        }
    };
    let result = RootResult {
        outcome,
        duration_ms: b.duration_ms,
        output_bytes: b.output_bytes,
        output_sha256: hex32(&b.output_sha256)?,
    };
    m.lending
        .root_finish(m.host, run_id(&id)?, result)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}
