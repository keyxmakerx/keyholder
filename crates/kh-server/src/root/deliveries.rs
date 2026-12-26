//! What a machine's helper calls about deliveries, under `/api/v1/root/deliveries`, with the machine's `khh_` token.
//! Decision 0007.
//!
//! No answer here holds the value, or says anything about it. The helper gets it from the broker, sealed.

use std::time::Duration;

use axum::Router;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use kh_core::id::DeliveryId;
use kh_lend::{
    DeliveryAsk, DeliveryOrder, DeliveryRefusal, DeliveryReport, DeliveryView, RootState,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{Body, Machine, db, not_found, proof_json};
use crate::api::{ApiError, ApiResult, lend_error, ok};
use crate::web::AppState;

/// The routes, to be merged into the machine's others.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/root/deliveries", post(ask))
        .route("/v1/root/deliveries/refusals", post(refused))
        .route("/v1/root/deliveries/work", get(work))
        .route("/v1/root/deliveries/{id}", get(wait).delete(cancel))
        .route("/v1/root/deliveries/{id}/report", post(report))
}

fn delivery_id(s: &str) -> Result<DeliveryId, ApiError> {
    DeliveryId::parse(s).map_err(|_| not_found())
}

/// The request as it stands and what to do now. Once approved, it carries the owner's signature for the helper to check.
/// The broker's origin. For a machine it is only a hint: it sends its token to the address that its owner accepted at the
/// console.
pub(super) fn broker(app: &AppState) -> Option<String> {
    let b = app.cfg.broker.as_ref()?;
    Some(b.origin.origin().ascii_serialization())
}

async fn view(app: &AppState, r: &DeliveryView, order: DeliveryOrder) -> ApiResult {
    let mut v = json!({
        "id": r.id.to_string(),
        "state": r.state.as_str(),
        "order": order.as_str(),
        // Said from the start, so that the owner isn't asked for something that no broker can hand over.
        "broker": broker(app),
    });
    if r.state == RootState::Approved
        && let Some(p) = &r.proof_id
    {
        let mut conn = app.store.pool().acquire().await.map_err(db)?;
        v["proof"] = proof_json(&mut conn, p).await?;
    }
    Ok(ok(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    delivery: String,
    /// An agent's reason. Empty for one that the owner wants again.
    #[serde(default)]
    reason: String,
    renews: Option<String>,
}

async fn ask(State(app): State<AppState>, m: Machine, Body(b): Body<AskBody>) -> ApiResult {
    let ask = DeliveryAsk {
        delivery_doc: b.delivery,
        reason: b.reason,
        renews: b.renews.as_deref().map(delivery_id).transpose()?,
    };
    let r = m
        .lending
        .delivery_ask(m.host, ask)
        .await
        .map_err(lend_error)?;
    view(&app, &r, DeliveryOrder::Wait).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalBody {
    id: String,
    account: String,
    delivery: String,
    #[serde(default)]
    reason: String,
    rule: String,
    renews: Option<String>,
}

/// The helper refused an agent before writing a document. The answer is that refusal, once it is stored.
async fn refused(State(app): State<AppState>, m: Machine, Body(b): Body<RefusalBody>) -> ApiResult {
    let refusal = DeliveryRefusal {
        id: delivery_id(&b.id)?,
        account: b.account,
        delivery: b.delivery,
        reason: b.reason,
        rule: b.rule,
        renews: b.renews.as_deref().map(delivery_id).transpose()?,
    };
    let r = m
        .lending
        .delivery_refused(m.host, refusal)
        .await
        .map_err(lend_error)?;
    view(&app, &r, DeliveryOrder::Remove).await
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

async fn wait(
    State(app): State<AppState>,
    m: Machine,
    Path(id): Path<String>,
    q: Result<Query<WaitQuery>, QueryRejection>,
) -> ApiResult {
    let (r, order) = m
        .lending
        .delivery_wait(m.host, delivery_id(&id)?, wait_for(q)?)
        .await
        .map_err(lend_error)?;
    view(&app, &r, order).await
}

/// Every delivery that this machine fetched and hasn't removed, with what to do about it.
async fn work(m: Machine, q: Result<Query<WaitQuery>, QueryRejection>) -> ApiResult {
    let all = m
        .lending
        .delivery_work(m.host, wait_for(q)?)
        .await
        .map_err(lend_error)?;
    let work: Vec<Value> = all
        .iter()
        .map(|(id, order)| json!({ "order": order.as_str(), "id": id.to_string() }))
        .collect();
    Ok(ok(json!({ "work": work })))
}

async fn cancel(m: Machine, Path(id): Path<String>) -> ApiResult {
    m.lending
        .delivery_cancel(m.host, delivery_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ReportBody {
    Written { restarted: bool },
    ReadByOther { uid: u32 },
    // Braces, because serde ignores unknown fields next to a variant without them.
    Stuck {},
    Removed { why: String },
}

async fn report(
    State(app): State<AppState>,
    m: Machine,
    Path(id): Path<String>,
    Body(b): Body<Value>,
) -> ApiResult {
    let b: ReportBody =
        serde_json::from_value(b).map_err(|_| ApiError::bad("that is not a known report"))?;
    let report = match b {
        ReportBody::Written { restarted } => DeliveryReport::Written { restarted },
        ReportBody::ReadByOther { uid } => DeliveryReport::ReadByOther { uid },
        ReportBody::Stuck {} => DeliveryReport::Stuck,
        ReportBody::Removed { why } => DeliveryReport::Removed { why },
    };
    let tell = m
        .lending
        .delivery_report(m.host, delivery_id(&id)?, report)
        .await
        .map_err(lend_error)?;
    if tell {
        super::alert(
            &app,
            "Keyholder: something other than its service read a delivered value",
            "On one of your machines, an account that isn't the service's read a value that Keyholder delivered there. \
             Take the delivery back, change the key, and look at that machine.",
        );
    }
    Ok(ok(json!({})))
}
