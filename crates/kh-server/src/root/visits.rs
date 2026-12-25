//! What a machine's helper calls about visits over SSH, under `/api/v1/root/ssh`, and what an AI calls, under
//! `/api/v1/ssh/visits`. Decision 0006.
//!
//! The AI asks here because it isn't on that machine yet. Nothing here is secret: an answer to an AI holds the machine's
//! public host keys at most, so that it never has to trust whoever answers.

use std::time::Duration;

use axum::Router;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use kh_core::id::SshVisitId;
use kh_lend::{VisitAsk, VisitReport, VisitView, VisitWork, refusal_words};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{Body, Machine, db, not_found, proof_json};
use crate::api::json::time;
use crate::api::{Agent, ApiError, ApiResult, Body16, lend_error, ok};
use crate::web::AppState;

/// The machine's routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/root/ssh/work", get(work))
        .route("/v1/root/ssh/strays", post(stray))
        .route("/v1/root/ssh/{id}/visit", post(written))
        .route("/v1/root/ssh/{id}/refusal", post(refused))
        .route("/v1/root/ssh/{id}/start", post(start))
        .route("/v1/root/ssh/{id}/report", post(report))
}

/// The AI's routes.
pub fn agent_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/ssh/visits", post(ask).get(list))
        .route("/v1/ssh/visits/{id}", get(one).delete(done))
}

fn visit_id(s: &str) -> Result<SshVisitId, ApiError> {
    SshVisitId::parse(s).map_err(|_| not_found())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitQuery {
    #[serde(default)]
    wait: u64,
}

fn wait_for(q: Result<Query<WaitQuery>, QueryRejection>) -> Result<Duration, ApiError> {
    q.ok()
        .map(|Query(q)| q.wait)
        .filter(|w| *w <= 30)
        .map(Duration::from_secs)
        .ok_or_else(|| ApiError::bad("wait is a number of seconds from 0 to 30"))
}

// ---- the AI ----

/// What an AI hears about its own request.
fn view(r: &VisitView) -> Value {
    let visit = r.visit.as_ref();
    let refusal = r
        .refusal_rule
        .as_ref()
        .map(|rule| json!({ "rule": rule, "message": refusal_words(rule) }));
    let why = r
        .failed_why
        .as_ref()
        .or_else(|| visit.and_then(|v| v.ended_why.as_ref()));
    json!({
        "id": r.id.to_string(),
        "machine": r.machine,
        "account": r.account,
        "state": r.phase(),
        "minutes": r.minutes.unwrap_or(r.asked_minutes),
        "asked_at": time(r.created_ms),
        "ends_at": visit.and_then(|v| v.ends_ms).map(time),
        "port": visit.and_then(|v| v.port),
        "host_keys": visit.map(|v| &v.host_keys[..]).unwrap_or_default(),
        "refusal": refusal,
        "ended_why": why,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    machine: String,
    #[serde(default)]
    account: Option<String>,
    minutes: u32,
    reason: String,
}

async fn ask(a: Agent, Body16(b): Body16<AskBody>) -> ApiResult {
    let ask = VisitAsk {
        machine: b.machine,
        account: b.account,
        minutes: b.minutes,
        reason: b.reason,
    };
    let r = a
        .lending
        .visit_ask(a.identity, ask)
        .await
        .map_err(lend_error)?;
    let mut answer = (StatusCode::CREATED, axum::Json(view(&r))).into_response();
    if let Ok(at) = HeaderValue::from_str(&format!("/api/v1/ssh/visits/{}", r.id)) {
        answer.headers_mut().insert(header::LOCATION, at);
    }
    Ok(answer)
}

async fn list(a: Agent) -> ApiResult {
    let all = a.lending.visits(a.identity).await.map_err(lend_error)?;
    Ok(ok(
        json!({ "visits": all.iter().map(view).collect::<Vec<_>>() }),
    ))
}

async fn one(
    a: Agent,
    Path(id): Path<String>,
    q: Result<Query<WaitQuery>, QueryRejection>,
) -> ApiResult {
    let r = a
        .lending
        .visit_wait(a.identity, visit_id(&id)?, wait_for(q)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(view(&r)))
}

async fn done(a: Agent, Path(id): Path<String>) -> ApiResult {
    let r = a
        .lending
        .visit_done(a.identity, visit_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(view(&r)))
}

// ---- the machine ----

/// Every visit of this machine's that isn't over, with what to do about it.
async fn work(
    State(app): State<AppState>,
    m: Machine,
    q: Result<Query<WaitQuery>, QueryRejection>,
) -> ApiResult {
    let all = m
        .lending
        .visit_work(m.host, wait_for(q)?)
        .await
        .map_err(lend_error)?;
    let mut work = Vec::new();
    for w in all {
        work.push(match w {
            VisitWork::Look(r) => json!({
                "order": "look", "id": r.id.to_string(), "account": r.account, "minutes": r.asked_minutes,
            }),
            // Once approved, there are both.
            VisitWork::Open(VisitView {
                id,
                proof_id: Some(p),
                minutes: Some(minutes),
                ..
            }) => {
                let mut conn = app.store.pool().acquire().await.map_err(db)?;
                let proof = proof_json(&mut conn, &p).await?;
                json!({ "order": "open", "id": id.to_string(), "minutes": minutes, "proof": proof })
            }
            VisitWork::Open(_) => continue,
            VisitWork::Keep(id) => json!({ "order": "keep", "id": id.to_string() }),
            VisitWork::End(id) => json!({ "order": "end", "id": id.to_string() }),
        });
    }
    Ok(ok(json!({ "work": work })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenBody {
    visit: String,
}

async fn written(m: Machine, Path(id): Path<String>, Body(b): Body<WrittenBody>) -> ApiResult {
    m.lending
        .visit_written(m.host, visit_id(&id)?, b.visit)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalBody {
    rule: String,
}

async fn refused(m: Machine, Path(id): Path<String>, Body(b): Body<RefusalBody>) -> ApiResult {
    m.lending
        .visit_refused(m.host, visit_id(&id)?, b.rule)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

async fn start(m: Machine, Path(id): Path<String>) -> ApiResult {
    m.lending
        .visit_start(m.host, visit_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ReportBody {
    Opened { host_keys: Vec<String>, port: u16 },
    // Braces, because serde ignores unknown fields next to a variant without them.
    Stuck {},
    Ended { why: String, programs_ended: u32 },
}

async fn report(m: Machine, Path(id): Path<String>, Body(b): Body<Value>) -> ApiResult {
    let b: ReportBody =
        serde_json::from_value(b).map_err(|_| ApiError::bad("that is not a known report"))?;
    let report = match b {
        ReportBody::Opened { host_keys, port } => VisitReport::Opened { host_keys, port },
        ReportBody::Stuck {} => VisitReport::Stuck,
        ReportBody::Ended {
            why,
            programs_ended,
        } => VisitReport::Ended {
            why,
            programs_ended,
        },
    };
    m.lending
        .visit_report(m.host, visit_id(&id)?, report)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrayBody {
    account: String,
    programs_ended: u32,
}

async fn stray(State(app): State<AppState>, m: Machine, Body(b): Body<StrayBody>) -> ApiResult {
    let tell = m
        .lending
        .visit_stray(m.host, b.account, b.programs_ended)
        .await
        .map_err(lend_error)?;
    if tell {
        super::alert(
            &app,
            "Keyholder: something ran under an account that is only for visits",
            "On one of your machines, a program ran under an account for an AI's SSH visits while no visit was open. It \
             was ended. The AI may have left something behind there, such as a cron job. Look at that machine.",
        );
    }
    Ok(ok(json!({})))
}
