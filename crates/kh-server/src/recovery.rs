//! The recovery code on the recovery sheet, and the single-use links that `keyholder recover` prints.
//!
//! Recovery always starts inside the container: `keyholder recover` asks for the recovery code, then prints a
//! link that is good for one new passkey within 15 minutes. Every step is an event and an alert.

use argon2::{Argon2, PasswordHasher as _, PasswordVerifier as _};
use askama::Template;
use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use sqlx::{SqliteExecutor, SqlitePool};
use time::Duration;

use crate::auth::people;
use crate::auth::routes::FinishRegistration;
use crate::db::settings;
use crate::events::{Actor, PersonId, ev};
use crate::util::{
    b64url, b64url_decode, human_code, new_id, normalise_code, now, now_rfc3339, parse_rfc3339,
    random_bytes, rfc3339, sha256,
};
use crate::web::error::{AppError, AppResult};
use crate::web::session::{self, Kind, Session};
use crate::web::{AppState, Chrome, page};

pub const LINK_TTL: Duration = Duration::minutes(15);

fn hash_code(code: &str) -> anyhow::Result<String> {
    Argon2::default()
        .hash_password(normalise_code(code).as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))
}

/// Replaces every unused recovery code with a new one and returns it. It is shown once and never stored.
pub async fn replace_code(
    db: &mut sqlx::SqliteConnection,
    confirmed: bool,
) -> anyhow::Result<String> {
    let code = human_code(6);
    let phc = hash_code(&code)?;
    sqlx::query("DELETE FROM recovery_codes WHERE used_at IS NULL")
        .execute(&mut *db)
        .await?;
    let t = now_rfc3339();
    sqlx::query(
        "INSERT INTO recovery_codes (id, phc, created_at, confirmed_at) VALUES (?, ?, ?, ?)",
    )
    .bind(new_id("rc"))
    .bind(phc)
    .bind(&t)
    .bind(confirmed.then_some(&t))
    .execute(&mut *db)
    .await?;
    Ok(code)
}

/// Marks the newest unconfirmed code as saved by the owner.
pub async fn confirm_pending(db: &SqlitePool) -> sqlx::Result<bool> {
    let r = sqlx::query(
        "UPDATE recovery_codes SET confirmed_at = ? WHERE confirmed_at IS NULL AND used_at IS NULL",
    )
    .bind(now_rfc3339())
    .execute(db)
    .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn current_code_id<'e, E: SqliteExecutor<'e>>(db: E) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT id FROM recovery_codes WHERE confirmed_at IS NOT NULL AND used_at IS NULL ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(db)
    .await
}

/// Checks a typed recovery code and, if it is right, uses it up.
pub async fn use_code(db: &SqlitePool, typed: &str) -> anyhow::Result<bool> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, phc FROM recovery_codes WHERE confirmed_at IS NOT NULL AND used_at IS NULL",
    )
    .fetch_all(db)
    .await?;
    let typed = normalise_code(typed);
    for (id, phc) in rows {
        if Argon2::default()
            .verify_password(typed.as_bytes(), phc.as_str())
            .is_ok()
        {
            sqlx::query("UPDATE recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL")
                .bind(now_rfc3339())
                .bind(&id)
                .execute(db)
                .await?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Creates a single-use link token for a person. Only its hash is stored.
pub async fn issue_link<'e, E: SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
) -> sqlx::Result<String> {
    let raw: [u8; 32] = random_bytes();
    let t = now();
    sqlx::query("INSERT INTO recovery_links (token_hash, person_id, created_at, expires_at) VALUES (?, ?, ?, ?)")
        .bind(sha256(&raw).as_slice())
        .bind(person.to_string())
        .bind(rfc3339(t))
        .bind(rfc3339(t + LINK_TTL))
        .execute(db)
        .await?;
    Ok(b64url(&raw))
}

/// The person a live link belongs to.
async fn link_person(db: &SqlitePool, token: &str) -> sqlx::Result<Option<(PersonId, [u8; 32])>> {
    let Some(raw) = b64url_decode(token).filter(|r| r.len() == 32) else {
        return Ok(None);
    };
    let h = sha256(&raw);
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT person_id, expires_at FROM recovery_links WHERE token_hash = ? AND used_at IS NULL",
    )
    .bind(h.as_slice())
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(|(p, exp)| {
        let live = parse_rfc3339(&exp).is_some_and(|e| e > now());
        live.then(|| crate::events::parse_person(&p).map(|p| (p, h)))
            .flatten()
    }))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/recover/{token}", get(recover_page))
        .route("/recover/start", post(recover_start))
        .route("/recover/finish", post(recover_finish))
}

#[derive(Template)]
#[template(path = "recover.html")]
struct RecoverPage {
    c: Chrome,
    token: String,
    valid: bool,
    name: String,
}

async fn recover_page(
    State(app): State<AppState>,
    s: Session,
    Path(token): Path<String>,
) -> AppResult<Response> {
    let found = link_person(app.store.pool(), &token).await?;
    let name = match &found {
        Some((p, _)) => people::get(app.store.pool(), p)
            .await?
            .map(|p| p.display_name)
            .unwrap_or_default(),
        None => String::new(),
    };
    page(&RecoverPage {
        c: Chrome::new("Recover access", "recover", &s),
        token,
        valid: found.is_some(),
        name,
    })
}

#[derive(Deserialize)]
struct RecoverStart {
    token: String,
}

async fn recover_start(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<RecoverStart>,
) -> AppResult<Response> {
    let (person, h) = link_person(app.store.pool(), &body.token)
        .await?
        .ok_or_else(|| {
            AppError::forbidden(
                "This recovery link was used or has expired. Run keyholder recover again.",
            )
        })?;
    let me = people::get(app.store.pool(), &person)
        .await?
        .ok_or(AppError::NotFound)?;
    let exclude = people::passkeys_for(app.store.pool(), &person)
        .await?
        .into_iter()
        .map(|k| k.cred.cred_id)
        .collect();
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (options, state) =
        app.passkeys
            .start_registration(&me.handle, &me.display_name, require_uv, exclude)?;
    let id = people::save_ceremony(
        app.store.pool(),
        &s.id_hash,
        "recover",
        Some(&hex::encode(h)),
        &serde_json::to_string(&state)?,
        None,
        None,
        Duration::minutes(5),
    )
    .await?;
    Ok(Json(json!({ "ceremony": id, "options": options })).into_response())
}

async fn recover_finish(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<FinishRegistration>,
) -> AppResult<Response> {
    let c = people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, "recover")
        .await?
        .ok_or_else(|| {
            AppError::forbidden("That passkey setup expired. Open the recovery link again.")
        })?;
    let token_hash = c
        .subject
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .ok_or(AppError::NotFound)?;
    let state = serde_json::from_str(&c.state_json)?;
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (cred, uv) = app
        .passkeys
        .finish_registration(&body.credential, &state, require_uv)?;

    let mut tx = app.store.begin_write().await?;
    crate::auth::routes::newest_copy(tx.conn(), "").await?;
    let person: Option<String> = sqlx::query_scalar(
        "UPDATE recovery_links SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
         RETURNING person_id",
    )
    .bind(now_rfc3339())
    .bind(&token_hash)
    .bind(now_rfc3339())
    .fetch_optional(tx.conn())
    .await?;
    let person = person
        .and_then(|p| crate::events::parse_person(&p))
        .ok_or_else(|| AppError::forbidden("This recovery link was used or has expired."))?;
    let nickname = format!("Added by recovery, {}", now().date());
    let id = people::insert_passkey(tx.conn(), &person, &nickname, &cred, uv)
        .await
        .map_err(|_| AppError::Conflict("That passkey is already registered.".into()))?;
    session::delete(tx.conn(), &s.id_hash).await?;
    // Whoever holds a lost passkey may be logged in with it.
    let ended = session::end_for_person(tx.conn(), &person, None).await?;
    let (_, raw) = session::create(tx.conn(), Kind::Person, Some(&person)).await?;
    tx.append_event(ev(
        "recovery.passkey_added",
        Actor::Recovery,
        Some(person.to_string()),
        json!({ "passkey": id, "user_verified": uv, "sessions_ended": ended }),
    ))
    .await?;
    tx.commit().await?;

    let (ok, failed) = crate::alerts::notify_all(
        app.store.pool(),
        app.alert_key.as_ref(),
        &app.http,
        crate::alerts::Weight::Important,
        "Keyholder: passkey added through recovery",
        "A new passkey was just added with a recovery link. If this was not you, shut Keyholder down now.",
    )
    .await;
    tracing::info!(delivered = ok, failed, "recovery alert sent");

    let mut resp = Json(json!({ "next": "/settings" })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, session::cookie(&raw, Kind::Person));
    Ok(resp)
}
