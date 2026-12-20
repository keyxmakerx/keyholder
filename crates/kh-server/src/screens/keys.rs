//! Keys: every key by folder, with its tier badge. Values are never shown here.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::KeyId;
use kh_core::model::ExposureTier;
use serde::Deserialize;

use super::lending;
use super::query;
use super::{Tier, chrome, fmt, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

#[derive(Debug)]
pub struct KeyView {
    pub id: String,
    /// Offer "Mark rotated": an Exposed key read since its last rotation, and not out now.
    pub rotate: bool,
    pub name: String,
    pub description: String,
    pub tier: Tier,
    pub kind: &'static str,
    pub last_lent: String,
    pub rotated: String,
    pub tags: Vec<(&'static str, bool)>,
}

#[derive(Debug)]
pub struct Group {
    pub name: String,
    pub count: String,
    pub keys: Vec<KeyView>,
}

#[derive(Template)]
#[template(path = "keys.html")]
struct KeysPage {
    c: Chrome,
    summary: String,
    groups: Vec<Group>,
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// `GET /keys`.
pub async fn list(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let now = fmt::now_ms();
    let keys = query::keys(app.store.pool()).await?;
    let mut groups: Vec<Group> = Vec::new();
    for k in &keys {
        let folder = k.folder.clone().unwrap_or_else(|| "No folder".into());
        if groups.last().is_none_or(|g| g.name != folder) {
            groups.push(Group {
                name: folder,
                count: String::new(),
                keys: Vec::new(),
            });
        }
        let mut tags = Vec::new();
        if k.out_now {
            tags.push(("out now", false));
        }
        if k.tier == ExposureTier::Exposed && k.used_since_rotation {
            tags.push(("used, consider rotating", true));
        }
        if k.admin {
            tags.push(("admin", false));
        }
        if k.canary {
            tags.push(("canary", false));
        }
        let view = KeyView {
            id: k.id.clone(),
            rotate: k.tier == ExposureTier::Exposed && k.used_since_rotation && !k.out_now,
            name: k.name.clone(),
            description: k.description.clone(),
            tier: k.tier.into(),
            kind: fmt::kind(k.kind),
            last_lent: k
                .last_lent_ms
                .map_or_else(|| "never".into(), |t| fmt::ago(t, now)),
            rotated: match (k.tier, k.rotated_ms) {
                (ExposureTier::Minted, _) => "per loan".into(),
                (_, Some(t)) => fmt::ago(t, now),
                (_, None) => "never".into(),
            },
            tags,
        };
        if let Some(g) = groups.last_mut() {
            g.keys.push(view);
        }
    }
    let folders = groups.len();
    for g in &mut groups {
        g.count = count(g.keys.len(), "key", "keys");
    }
    let summary = if keys.is_empty() {
        "No keys yet. A key is added when you approve an AI's request for a new one.".into()
    } else {
        format!(
            "{} in {}. Values are never shown here.",
            count(keys.len(), "key", "keys"),
            count(folders, "group", "groups")
        )
    };
    page(&KeysPage {
        c: chrome(&app, "Keys", "keys", &s).await?,
        summary,
        groups,
    })
}

#[derive(Debug, Deserialize)]
pub struct RotatedForm {
    /// Where to go after: Now or Keys.
    #[serde(default)]
    back: String,
}

/// `POST /keys/{id}/rotated`, a plain form. Recording a rotation takes nothing away from anyone
/// and gives nothing, so it needs no passkey.
pub async fn mark_rotated(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(f): Form<RotatedForm>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let key = KeyId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .mark_rotated(key, person)
        .await
        .map_err(app_error)?;
    Ok(see_other(if f.back == "/keys" { "/keys" } else { "/" }))
}
