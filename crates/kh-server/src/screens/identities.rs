//! AI identities and their ceilings. Lowering a ceiling applies at once; raising one goes through
//! the `identity.ceiling` passkey step-up, which the page starts when this route says so.

use std::collections::HashMap;

use askama::Template;
use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderId, IdentityId, KeyId};
use kh_core::model::{ExposureTier, KeyKind};
use serde_json::json;

use super::ceiling::no_looser;
use super::query::{self, IdentityRow};
use super::{Tier, chrome, fmt, person_or_redirect};
use crate::auth::lend_actions::check_ceiling;
use crate::auth::routes::require_person;
use crate::events::ev;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page};

#[derive(Debug)]
pub struct IdentityView {
    pub href: String,
    pub name: String,
    pub status: String,
    pub paused: bool,
    pub last_seen: String,
    pub open: String,
    pub pending: i64,
    pub loans_30d: i64,
    pub ceiling: String,
}

fn status(i: &IdentityRow) -> (String, bool) {
    match (i.paused_ms, &i.paused_reason) {
        (Some(_), Some(r)) => (format!("Paused: {r}"), true),
        (Some(_), None) => ("Paused".into(), true),
        _ => ("Active".into(), false),
    }
}

fn ceiling_line(c: &Ceiling) -> String {
    format!(
        "{}, {} a loan · {} open · up to {}",
        fmt::duration(i64::from(c.max_terms.duration_secs)),
        fmt::uses(i64::from(c.max_terms.uses)),
        c.max_open_loans,
        Tier::from(c.max_tier).word
    )
}

impl IdentityView {
    fn new(i: &IdentityRow, now: i64) -> Self {
        let (status, paused) = status(i);
        Self {
            href: format!("/identities/{}", i.id),
            name: i.name.clone(),
            status,
            paused,
            last_seen: i
                .last_seen_ms
                .map_or_else(|| "never".into(), |t| fmt::ago(t, now)),
            open: format!("{} of {}", i.open_loans, i.ceiling.max_open_loans),
            pending: i.pending,
            loans_30d: i.loans_30d,
            ceiling: ceiling_line(&i.ceiling),
        }
    }
}

#[derive(Template)]
#[template(path = "identities.html")]
struct ListPage {
    c: Chrome,
    identities: Vec<IdentityView>,
}

/// `GET /identities`.
pub async fn list(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let now = fmt::now_ms();
    let identities = query::identities(app.store.pool(), now)
        .await?
        .iter()
        .map(|i| IdentityView::new(i, now))
        .collect();
    page(&ListPage {
        c: chrome(&app, "AI identities", "identities", &s).await?,
        identities,
    })
}

/// A checkbox or radio in the ceiling editor.
#[derive(Debug)]
pub struct Choice {
    pub value: String,
    pub label: String,
    pub note: String,
    pub checked: bool,
}

#[derive(Debug)]
pub struct TierChoice {
    pub tier: Tier,
    pub note: &'static str,
    pub checked: bool,
}

#[derive(Template)]
#[template(path = "identity.html")]
struct ShowPage {
    c: Chrome,
    id: String,
    i: IdentityView,
    max_open: u32,
    dur_value: i64,
    dur_hours: bool,
    uses: u32,
    /// The hourly limits: this identity's, empty when it has none, and the server's own.
    rate: String,
    rate_all: u32,
    refused: String,
    refused_all: u32,
    any_time: bool,
    from: String,
    to: String,
    tiers: Vec<TierChoice>,
    folders: Vec<Choice>,
    keys: Vec<Choice>,
    kinds: Vec<Choice>,
    allow_ssh: bool,
    allow_admin: bool,
}

/// `GET /identities/{id}`.
pub async fn show(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = IdentityId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let row = query::identity(pool, &id.to_string(), now)
        .await?
        .ok_or(AppError::NotFound)?;
    let c = &row.ceiling;
    let keys = query::keys(pool).await?;
    let folders = query::folders(pool)
        .await?
        .into_iter()
        .map(|f| {
            let n = keys
                .iter()
                .filter(|k| k.folder_id.as_deref() == Some(f.id.as_str()))
                .count();
            Choice {
                checked: c.scope.folders.iter().any(|x| x.to_string() == f.id),
                note: format!("whole folder, {n} {}", if n == 1 { "key" } else { "keys" }),
                label: format!("{}/", f.name),
                value: f.id,
            }
        })
        .collect();
    let key_choices = keys
        .iter()
        .map(|k| Choice {
            value: k.id.clone(),
            label: k.name.clone(),
            note: match &k.folder {
                Some(f) => format!("one key, in {f}"),
                None => "one key".into(),
            },
            checked: c.scope.keys.iter().any(|x| x.to_string() == k.id),
        })
        .collect();
    let kinds = KeyKind::ALL
        .iter()
        .map(|k| Choice {
            value: k.as_str().into(),
            label: fmt::kind(*k).into(),
            note: String::new(),
            checked: c.new_key_kinds.contains(k),
        })
        .collect();
    let tiers = ExposureTier::ALL
        .iter()
        .map(|t| TierChoice {
            tier: (*t).into(),
            note: match t {
                ExposureTier::Brokered => {
                    "Keyholder adds the key to the request. The agent never sees it."
                }
                ExposureTier::Minted => "A short-lived key made for one loan and destroyed after.",
                ExposureTier::Exposed => {
                    "A key with nowhere it may be sent. No agent can use one, whatever you choose here."
                }
            },
            checked: *t == c.max_tier,
        })
        .collect();
    let secs = i64::from(c.max_terms.duration_secs);
    let dur_hours = secs % 3600 == 0;
    let (any_time, from, to) = match c.hours {
        Some(h) if h.start != h.end => (false, fmt::hhmm(h.start), fmt::hhmm(h.end)),
        _ => (true, "08:00".into(), "23:00".into()),
    };
    let all = kh_lend::Config::default();
    let limit = |n: Option<u32>| n.map(|n| n.to_string()).unwrap_or_default();
    page(&ShowPage {
        c: chrome(&app, row.name.clone(), "identity", &s).await?,
        id: row.id.clone(),
        i: IdentityView::new(&row, now),
        max_open: c.max_open_loans,
        dur_value: if dur_hours {
            secs / 3600
        } else {
            (secs / 60).max(1)
        },
        dur_hours,
        uses: c.max_terms.uses,
        rate: limit(c.max_requests_per_hour),
        rate_all: all.broker_requests_per_hour,
        refused: limit(c.max_refusals_per_hour),
        refused_all: all.broker_refusals_per_hour,
        any_time,
        from,
        to,
        tiers,
        folders,
        keys: key_choices,
        kinds,
        allow_ssh: c.allow_ssh,
        allow_admin: c.allow_admin,
    })
}

/// `POST /identities/{id}/ceiling` with a ceiling. When it only takes access away it is saved
/// at once and the answer is `{"saved": true}`. Otherwise nothing changes and the answer is
/// `{"needs_passkey": true}`: the page then asks for the `identity.ceiling` step-up.
pub async fn lower(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Json(to): Json<Ceiling>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = IdentityId::parse(&id).map_err(|_| AppError::NotFound)?;
    check_ceiling(&to)?;
    let mut tx = app.store.begin_write().await?;
    let was: Option<String> = sqlx::query_scalar("SELECT ceiling FROM identities WHERE id = ?")
        .bind(id.to_string())
        .fetch_optional(tx.conn())
        .await?;
    let Some(was) = was else {
        tx.rollback().await?;
        return Err(AppError::NotFound);
    };
    let was: Ceiling = serde_json::from_str(&was)?;
    if was == to {
        tx.rollback().await?;
        return Ok(Json(json!({ "saved": false, "unchanged": true })).into_response());
    }
    let mut folder_of: HashMap<KeyId, Option<FolderId>> = HashMap::new();
    for k in &to.scope.keys {
        let f: Option<Option<String>> =
            sqlx::query_scalar("SELECT folder_id FROM keys WHERE id = ?")
                .bind(k.to_string())
                .fetch_optional(tx.conn())
                .await?;
        let f = f.flatten().and_then(|f| FolderId::parse(&f).ok());
        folder_of.insert(*k, f);
    }
    if !no_looser(&was, &to, &folder_of) {
        tx.rollback().await?;
        return Ok(Json(json!({ "needs_passkey": true })).into_response());
    }
    sqlx::query("UPDATE identities SET ceiling = ? WHERE id = ?")
        .bind(serde_json::to_string(&to)?)
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
    tx.append_event(ev(
        "identity.ceiling_lowered",
        Actor::Person(person),
        Some(id.to_string()),
        json!({ "was": was, "to": to }),
    ))
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "saved": true })).into_response())
}
