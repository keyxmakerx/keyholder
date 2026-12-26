//! A key's new value for the services that have the old one: what each machine would do with it, on one page, for one
//! signature. Decision 0007.

use askama::Template;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::{DeliveryId, KeyId};
use kh_core::root::delivery::{DeliveryDoc, MAX_RENEWED, ServiceFile, renewal_list};
use kh_core::root::shown::shown;
use sqlx::SqlitePool;

use super::deliveries::{DeliveryRow, details, facts, how, rows, warnings};
use super::now::Ask;
use super::requests::Fact;
use super::{chrome, halt_note, lending, person_or_redirect, query};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::root::actions::root_error;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// The keys whose new value waits for a signature, each with when the first machine was ready.
pub async fn waiting(pool: &SqlitePool) -> AppResult<Vec<(i64, Ask)>> {
    let all: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT json_extract(r.delivery_doc, '$.rule.key') AS key,
                coalesce(k.name, json_extract(r.delivery_doc, '$.rule.key_name')), count(*), min(r.created_at)
           FROM delivery_requests r LEFT JOIN keys k ON k.id = json_extract(r.delivery_doc, '$.rule.key')
          WHERE r.state = 'pending' AND r.renews IS NOT NULL GROUP BY key",
    )
    .fetch_all(pool)
    .await?;
    let ask = |(key, name, n, at): (String, String, i64, i64)| {
        let to = match n {
            1 => "1 service".into(),
            n => format!("{n} services"),
        };
        let ask = Ask {
            href: format!("/keys/{key}/deliveries"),
            who: "You".into(),
            verb: "changed",
            what: shown(&name),
            line: format!("Its new value can go to {to} now"),
        };
        (at, ask)
    };
    Ok(all.into_iter().map(ask).collect())
}

/// One place where a value from before the last change stands, or stood.
struct Place {
    machine: String,
    service: String,
    key: String,
    state: String,
    /// The card of the new delivery, once it was answered, and of the old one before.
    href: String,
    ready: Option<Ready>,
    /// The machine hasn't answered yet, or hasn't written it since the approval.
    asking: bool,
    /// The old value stands, and nothing newer is on its way.
    can_ask: bool,
}

/// What the machine would do, waiting for the signature.
struct Ready {
    id: String,
    /// What stands for it in what the passkey signs.
    hash: String,
    /// What is different from what was approved there last.
    changed: Vec<String>,
    warnings: Vec<String>,
    facts: Vec<Fact>,
    details: Vec<Fact>,
    /// Why it can't be approved now.
    blocked: Option<String>,
}

#[derive(Template)]
#[template(path = "key_deliveries.html")]
struct RenewPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    name: String,
    places: Vec<Place>,
    /// The ones that one signature approves now.
    sign: Vec<String>,
    /// A machine hasn't answered yet.
    waiting: bool,
    /// There is one that the machines can be asked for.
    ask: bool,
}

/// The service's settings without what the helper itself added there to deliver values. That names the delivery, so it is
/// another one each time. Only root can put a file there.
fn own_settings(d: &DeliveryDoc) -> impl Iterator<Item = &ServiceFile> {
    let added = format!("/{}.d/60-keyholder-", d.rule.service);
    let is_added = move |f: &ServiceFile| f.owner == 0 && f.path.contains(&added);
    d.service.unit.iter().filter(move |f| !is_added(f))
}

/// What the machine found that isn't as it was when this was approved last.
fn changed(new: &DeliveryDoc, old: &DeliveryDoc) -> Vec<String> {
    let service = shown(&new.rule.service);
    let mut out = Vec::new();
    if new.service.programs != old.service.programs {
        out.push(format!(
            "The program that {service} starts isn't the one from when you approved this last."
        ));
    }
    if !own_settings(new).eq(own_settings(old)) {
        out.push(format!(
            "The settings of {service} aren't the ones from when you approved this last."
        ));
    }
    if (&new.service.user, &new.service.groups) != (&old.service.user, &old.service.groups) {
        out.push(format!(
            "{service} runs as another user or with other groups than when you approved this last."
        ));
    }
    if new.rule != old.rule {
        out.push("Your rule for it changed since you approved this last.".into());
    }
    out
}

/// The deliveries from before the key's last change that still stand, or that a newer one was made for since.
async fn outdated(pool: &SqlitePool, key: KeyId) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE h.removed_at IS NULL AND k.id = ? AND d.fetched_at <= k.rotated_at
                  AND ((d.state = 'written' AND d.recalled_at IS NULL)
                       OR EXISTS (SELECT 1 FROM delivery_requests n JOIN deliveries nd ON nd.request_id = n.id
                                   WHERE n.renews = r.id AND n.created_at >= k.rotated_at AND nd.state = 'written'))
                ORDER BY h.name, r.created_at LIMIT 200";
    rows(pool, rest, &key.to_string()).await
}

async fn place(app: &AppState, old: &DeliveryRow, now: i64) -> AppResult<Place> {
    let pool = app.store.pool();
    let rest = "WHERE r.renews = ? ORDER BY r.created_at DESC, r.id DESC LIMIT 1";
    let new = rows(pool, rest, &old.id).await?.pop();
    // An answer from before the owner asked again is over.
    let new = new.filter(|n| old.renew_at.is_some_and(|t| n.created_at >= t));
    let expects = old.renew_at.is_some_and(|t| now - t < kh_lend::ROOT_TTL_MS);
    let coming = new.as_ref().is_some_and(|n| n.is_open(now));
    let was = old.doc()?.ok_or(AppError::NotFound)?;
    let mut p = Place {
        machine: old.machine.clone(),
        service: shown(&was.rule.service),
        key: shown(&was.rule.key_name),
        asking: match &new {
            // Approved, and not written yet.
            Some(n) => coming && n.state == "approved",
            None => expects,
        },
        can_ask: old.stands() && !coming && (new.is_some() || !expects),
        state: match &new {
            Some(n) => how(n, now),
            None if expects => "asking the machine".into(),
            None if old.renew_at.is_some() => {
                "the machine didn't answer. It may be off, or its root helper is too old".into()
            }
            None => "has the old value".into(),
        },
        href: format!("/deliveries/{}", old.id),
        ready: None,
    };
    let Some(n) = new else {
        return Ok(p);
    };
    if n.state != "pending" {
        p.href = format!("/deliveries/{}", n.id);
        return Ok(p);
    }
    let Some(d) = n.doc()? else { return Ok(p) };
    let id = DeliveryId::parse(&n.id).map_err(|_| AppError::NotFound)?;
    let mut conn = pool.acquire().await?;
    let blocked = match lending(app)?.delivery_approvable(&mut conn, id).await {
        Ok(_) => None,
        Err(e) => match root_error(e) {
            AppError::Internal(e) => return Err(AppError::Internal(e)),
            e => Some(e.to_string()),
        },
    };
    p.state = "waiting for you".into();
    p.ready = Some(Ready {
        changed: changed(&d, &was),
        warnings: warnings(&d)
            .into_iter()
            .chain(n.not_recorded(now))
            .collect(),
        facts: facts(&n, &d),
        details: details(&d),
        hash: renewal_list([d.text().as_str()]),
        id: n.id,
        blocked,
    });
    Ok(p)
}

/// `GET /keys/{id}/deliveries`.
pub async fn show(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = KeyId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let name = query::keys(pool)
        .await?
        .into_iter()
        .find(|k| k.id == id.to_string())
        .ok_or(AppError::NotFound)?
        .name;
    let now = super::fmt::now_ms();
    let mut places = Vec::new();
    for old in outdated(pool, id).await? {
        places.push(place(&app, &old, now).await?);
    }
    let ready = places.iter().filter_map(|p| p.ready.as_ref());
    let sign = ready
        .filter(|r| r.blocked.is_none())
        .take(MAX_RENEWED)
        .map(|r| r.id.clone())
        .collect();
    page(&RenewPage {
        c: chrome(
            &app,
            format!("Deliver the new value of {name}"),
            "key-deliveries",
            &s,
        )
        .await?,
        halt: halt_note(&app).await,
        id: id.to_string(),
        name,
        ask: places.iter().any(|p| p.can_ask),
        waiting: places.iter().any(|p| p.asking),
        places,
        sign,
    })
}

/// `POST /keys/{id}/deliveries`, a plain form: ask the machines. Nothing is delivered before the signature.
pub async fn ask(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = KeyId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .delivery_renew_ask(id, person)
        .await
        .map_err(app_error)?;
    Ok(see_other(&format!("/keys/{id}/deliveries")))
}
