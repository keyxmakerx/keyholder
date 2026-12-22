//! What a machine's helper calls about folders, under `/api/v1/root/folders`, with the machine's `khh_` token.
//! Decision 0004.
//!
//! No answer names a file, and none says more about a folder than the machine sent.

use std::time::Duration;

use axum::Router;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use kh_core::id::FolderLoanId;
use kh_lend::{FolderAsk, FolderOrder, FolderRefusal, FolderReport, FolderView, RootState};
use serde::Deserialize;
use serde_json::{Value, json};

use super::api::{Body, Machine, db, not_found, proof_json};
use crate::api::{ApiError, ApiResult, lend_error, ok};
use crate::web::AppState;

/// The routes, to be merged into the machine's others.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/root/folders", post(ask))
        .route("/v1/root/folders/refusals", post(refused))
        .route("/v1/root/folders/{id}", get(wait).delete(cancel))
        .route("/v1/root/folders/{id}/start", post(start))
        .route("/v1/root/folders/{id}/report", post(report))
}

fn loan_id(s: &str) -> Result<FolderLoanId, ApiError> {
    FolderLoanId::parse(s).map_err(|_| not_found())
}

/// The request as it stands and what to do now. Once approved, it carries the owner's signature for the helper to check.
async fn view(app: &AppState, r: &FolderView, order: FolderOrder) -> ApiResult {
    let mut v = json!({
        "id": r.id.to_string(),
        "state": r.state.as_str(),
        "order": order.as_str(),
    });
    if r.state == RootState::Approved
        && let (Some(p), Some(minutes)) = (&r.proof_id, r.minutes)
    {
        let mut conn = app.store.pool().acquire().await.map_err(db)?;
        v["proof"] = proof_json(&mut conn, p).await?;
        v["minutes"] = minutes.into();
    }
    Ok(ok(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskBody {
    folder: String,
    reason: String,
}

async fn ask(State(app): State<AppState>, m: Machine, Body(b): Body<AskBody>) -> ApiResult {
    let ask = FolderAsk {
        folder_doc: b.folder,
        reason: b.reason,
    };
    let r = m
        .lending
        .folder_ask(m.host, ask)
        .await
        .map_err(lend_error)?;
    view(&app, &r, FolderOrder::Wait).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalBody {
    id: String,
    account: String,
    path: String,
    write: bool,
    reason: String,
    rule: String,
}

/// The helper refused an agent before writing a document. The answer is that refusal, once it is stored.
async fn refused(State(app): State<AppState>, m: Machine, Body(b): Body<RefusalBody>) -> ApiResult {
    let refusal = FolderRefusal {
        id: loan_id(&b.id)?,
        account: b.account,
        path: b.path,
        write: b.write,
        reason: b.reason,
        rule: b.rule,
    };
    let r = m
        .lending
        .folder_refused(m.host, refusal)
        .await
        .map_err(lend_error)?;
    view(&app, &r, FolderOrder::End).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitQuery {
    #[serde(default)]
    wait: u64,
    /// The order the helper is following.
    #[serde(default)]
    known: Option<String>,
}

async fn wait(
    State(app): State<AppState>,
    m: Machine,
    Path(id): Path<String>,
    q: Result<Query<WaitQuery>, QueryRejection>,
) -> ApiResult {
    let id = loan_id(&id)?;
    let Query(q) = q.map_err(|_| ApiError::bad("the query is not in the expected form"))?;
    if q.wait > 30 {
        return Err(ApiError::bad("wait is a number of seconds from 0 to 30"));
    }
    let known = match q.known.as_deref() {
        None | Some("wait") => FolderOrder::Wait,
        Some("lend") => FolderOrder::Lend,
        Some("close") => FolderOrder::Close,
        Some(_) => return Err(ApiError::bad("known is wait, lend or close")),
    };
    let (r, order) = m
        .lending
        .folder_wait(m.host, id, known, Duration::from_secs(q.wait))
        .await
        .map_err(lend_error)?;
    view(&app, &r, order).await
}

async fn cancel(m: Machine, Path(id): Path<String>) -> ApiResult {
    m.lending
        .folder_cancel(m.host, loan_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

async fn start(m: Machine, Path(id): Path<String>) -> ApiResult {
    m.lending
        .folder_start(m.host, loan_id(&id)?)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ReportBody {
    // Braces, because serde ignores unknown fields next to a variant without them.
    Opened {},
    Closed {
        why: String,
    },
    Stuck {},
    Ended {
        why: String,
        handed_over: u32,
        programs_ended: u32,
        linked_outside: u32,
        not_found: u32,
    },
}

async fn report(m: Machine, Path(id): Path<String>, Body(b): Body<Value>) -> ApiResult {
    let b: ReportBody =
        serde_json::from_value(b).map_err(|_| ApiError::bad("that is not a known report"))?;
    let report = match b {
        ReportBody::Opened {} => FolderReport::Opened,
        ReportBody::Closed { why } => FolderReport::Closed { why },
        ReportBody::Stuck {} => FolderReport::Stuck,
        ReportBody::Ended {
            why,
            handed_over,
            programs_ended,
            linked_outside,
            not_found,
        } => FolderReport::Ended {
            why,
            handed_over,
            programs_ended,
            linked_outside,
            not_found,
        },
    };
    m.lending
        .folder_report(m.host, loan_id(&id)?, report)
        .await
        .map_err(lend_error)?;
    Ok(ok(json!({})))
}
