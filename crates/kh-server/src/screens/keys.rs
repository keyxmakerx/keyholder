//! Keys: every key by folder, with its tier badge. Values are never shown here.

use askama::Template;
use axum::extract::State;
use axum::response::Response;
use kh_core::model::ExposureTier;

use super::query;
use super::{Tier, chrome, fmt, person_or_redirect};
use crate::web::error::AppResult;
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page};

#[derive(Debug)]
pub struct KeyView {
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
