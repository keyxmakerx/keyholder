//! Login, logout, step-up, and the passkeys page.

use askama::Template;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use time::Duration;
use webauthn_rs_core::proto::{PublicKeyCredential, RegisterPublicKeyCredential};

use super::people::{self, StoredPasskey};
use super::stepup::{self, Action, Terms};
use crate::db::settings;
use crate::events::{Actor, PersonId, ev};
use crate::util::{b64url, clean_line, random_bytes, sha256};
use crate::web::error::{AppError, AppResult};
use crate::web::session::{self, Kind, Session};
use crate::web::{AppState, Chrome, ClientIp, page, see_other, see_other_with_cookie};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login_page))
        .route("/auth/login/start", post(login_start))
        .route("/auth/login/finish", post(login_finish))
        .route("/logout", post(logout))
        .route("/auth/step-up/start", post(step_up_start))
        .route("/auth/step-up/finish", post(step_up_finish))
        .route("/settings", get(settings_page))
        .route("/settings/passkeys/register/start", post(add_passkey_start))
        .route(
            "/settings/passkeys/register/finish",
            post(add_passkey_finish),
        )
}

const CEREMONY_TTL: Duration = Duration::minutes(5);

#[derive(Template)]
#[template(path = "login.html")]
struct LoginPage {
    c: Chrome,
}

async fn login_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if !people::owner_exists(app.store.pool()).await? {
        return Ok(see_other("/setup"));
    }
    if s.person().is_some() {
        return Ok(see_other("/"));
    }
    page(&LoginPage {
        c: Chrome::new("Log in", "login", &s),
    })
}

async fn login_start(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (options, state) = app.passkeys.start_login(require_uv)?;
    let id = people::save_ceremony(
        app.store.pool(),
        &s.id_hash,
        "login",
        None,
        &serde_json::to_string(&state)?,
        None,
        None,
        CEREMONY_TTL,
    )
    .await?;
    Ok(Json(json!({ "ceremony": id, "options": options })).into_response())
}

#[derive(Debug, Deserialize)]
pub struct FinishAssertion {
    ceremony: String,
    credential: PublicKeyCredential,
}

/// Finds the person and passkey an assertion claims, and verifies it against the ceremony state.
async fn verify_assertion(
    app: &AppState,
    person: &PersonId,
    state_json: &str,
    rsp: &PublicKeyCredential,
) -> AppResult<(StoredPasskey, bool)> {
    let state = serde_json::from_str(state_json)?;
    let mut keys = people::passkeys_for(app.store.pool(), person).await?;
    let idx = keys
        .iter()
        .position(|k| k.cred.cred_id.as_slice() == rsp.raw_id.as_slice())
        .ok_or_else(|| AppError::forbidden("That passkey is not registered here."))?;
    let mut key = keys.swap_remove(idx);
    let result = app.passkeys.finish(rsp, &state, &key.cred)?;
    if result.counter() > key.cred.counter {
        key.cred.counter = result.counter();
    }
    key.cred.backup_state = result.backup_state();
    key.cred.backup_eligible = result.backup_eligible();
    people::record_use(app.store.pool(), &key.id, &key.cred).await?;
    Ok((key, result.user_verified()))
}

async fn login_failed(app: &AppState, ip: ClientIp, reason: &str) -> AppError {
    // A bounded number of failure events per address, so the log cannot be flooded.
    if app.limiter.allow(
        "login_failed_event",
        ip.0,
        20,
        std::time::Duration::from_secs(600),
    ) {
        let ev = ev(
            "auth.login_failed",
            Actor::System,
            None,
            json!({ "reason": reason }),
        );
        if let Err(e) = app.store.append_event(ev).await {
            tracing::error!(error = %e, "could not record a failed login");
        }
    }
    AppError::forbidden("That passkey did not log you in.")
}

async fn login_finish(
    State(app): State<AppState>,
    s: Session,
    ip: ClientIp,
    Json(body): Json<FinishAssertion>,
) -> AppResult<Response> {
    if !app
        .limiter
        .allow("login", ip.0, 10, std::time::Duration::from_secs(300))
    {
        return Err(AppError::TooMany);
    }
    let Some(c) =
        people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, "login").await?
    else {
        return Err(login_failed(&app, ip, "unknown or expired ceremony").await);
    };
    let Some(handle) = body.credential.get_user_unique_id() else {
        return Err(login_failed(&app, ip, "no user handle").await);
    };
    let Some(person) = people::by_handle(app.store.pool(), handle).await? else {
        return Err(login_failed(&app, ip, "unknown user handle").await);
    };
    let (key, uv) = match verify_assertion(&app, &person.id, &c.state_json, &body.credential).await
    {
        Ok(v) => v,
        Err(AppError::Internal(e)) => return Err(AppError::Internal(e)),
        Err(_) => return Err(login_failed(&app, ip, "assertion refused").await),
    };
    let mut tx = app.store.begin_write().await?;
    session::delete(tx.conn(), &s.id_hash).await?;
    let (_, raw) = session::create(tx.conn(), Kind::Person, Some(&person.id)).await?;
    tx.append_event(ev(
        "auth.login",
        Actor::Person(person.id),
        Some(person.id.to_string()),
        json!({ "passkey": key.id, "user_verified": uv }),
    ))
    .await?;
    tx.commit().await?;
    let mut resp = Json(json!({ "next": "/" })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, session::cookie(&raw, Kind::Person));
    Ok(resp)
}

async fn logout(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    session::delete(app.store.pool(), &s.id_hash).await?;
    if let Some(p) = s.person() {
        app.store
            .append_event(ev(
                "auth.logout",
                Actor::Person(*p),
                Some(p.to_string()),
                json!({}),
            ))
            .await?;
    }
    Ok(see_other_with_cookie("/login", session::clear_cookie()))
}

/// The signed-in person, or a refusal.
pub fn require_person(s: &Session) -> AppResult<PersonId> {
    s.person()
        .cloned()
        .ok_or_else(|| AppError::forbidden("Log in first."))
}

#[derive(Deserialize)]
struct StepUpStart {
    action: String,
    #[serde(default)]
    subject: Option<String>,
}

/// Builds the terms of an action from the server's own records. Called at start and again at finish.
async fn terms_for(
    app: &AppState,
    person: &PersonId,
    action: Action,
    subject: Option<&str>,
) -> AppResult<Terms> {
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    let base = Terms::new(action)
        .with("person", me.id.to_string())
        .with("person_name", me.display_name);
    match action {
        Action::PasskeyAdd => {
            let nick = subject.and_then(|s| clean_line(s, 64)).ok_or_else(|| {
                AppError::bad("Give the new passkey a short name, up to 64 characters.")
            })?;
            Ok(base.with("nickname", nick))
        }
        Action::PasskeyRemove => {
            let id = subject.ok_or_else(|| AppError::bad("Which passkey?"))?;
            let keys = people::passkeys_for(app.store.pool(), person).await?;
            if keys.len() < 2 {
                return Err(AppError::Conflict(
                    "You can't remove your only passkey. Add another one first.".into(),
                ));
            }
            let k = keys.iter().find(|k| k.id == id).ok_or(AppError::NotFound)?;
            Ok(base
                .with("passkey", k.id.clone())
                .with("nickname", k.nickname.clone())
                .with("created_at", k.created_at.clone()))
        }
        Action::RecoveryRotate => {
            let current = crate::recovery::current_code_id(app.store.pool())
                .await?
                .unwrap_or_else(|| "none".into());
            Ok(base.with("replaces", current))
        }
    }
}

async fn step_up_start(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<StepUpStart>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let action = Action::parse(&body.action).ok_or_else(|| AppError::bad("Unknown action."))?;
    let subject = match action {
        Action::PasskeyAdd => body.subject.as_deref().and_then(|n| clean_line(n, 64)),
        _ => body.subject.clone(),
    };
    let terms = terms_for(&app, &person, action, subject.as_deref()).await?;
    let th = terms.hash();
    let nonce: [u8; 32] = random_bytes();
    let ch = stepup::challenge(&th, &nonce);
    let creds = people::passkeys_for(app.store.pool(), &person)
        .await?
        .into_iter()
        .map(|k| k.cred)
        .collect();
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (options, state) = app.passkeys.start_bound(creds, require_uv, ch)?;
    let id = people::save_ceremony(
        app.store.pool(),
        &s.id_hash,
        &format!("step_up.{}", action.as_str()),
        subject.as_deref(),
        &serde_json::to_string(&state)?,
        Some(&th),
        Some(&nonce),
        Duration::minutes(2),
    )
    .await?;
    Ok(Json(json!({
        "ceremony": id,
        "options": options,
        // Exactly what is hashed and signed, in order, action first.
        "terms": serde_json::from_str::<serde_json::Value>(&terms.text())?,
        "terms_hash": hex::encode(th),
    }))
    .into_response())
}

#[derive(Deserialize)]
struct StepUpFinish {
    action: String,
    ceremony: String,
    credential: PublicKeyCredential,
}

async fn step_up_finish(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<StepUpFinish>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let action = Action::parse(&body.action).ok_or_else(|| AppError::bad("Unknown action."))?;
    let purpose = format!("step_up.{}", action.as_str());
    let c = people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, &purpose)
        .await?
        .ok_or_else(|| AppError::forbidden("That approval expired. Try again."))?;
    let (Some(stored_th), Some(nonce)) = (c.terms_hash.as_deref(), c.nonce.as_deref()) else {
        return Err(AppError::forbidden(
            "That approval is not bound to any terms.",
        ));
    };
    let nonce: [u8; 32] = nonce
        .try_into()
        .map_err(|_| AppError::forbidden("Bad approval state."))?;

    // The signature must cover a challenge derived from the stored terms hash and nonce.
    let stored_th_arr: [u8; 32] = stored_th
        .try_into()
        .map_err(|_| AppError::forbidden("Bad approval state."))?;
    let want = b64url(&stepup::challenge(&stored_th_arr, &nonce));
    if stepup::signed_challenge(&body.credential).as_deref() != Some(want.as_str()) {
        return Err(AppError::forbidden(
            "The passkey signed something other than these terms.",
        ));
    }
    let (key, uv) = verify_assertion(&app, &person, &c.state_json, &body.credential).await?;

    // Rebuild the terms now. If anything they describe changed since the tap, refuse.
    let terms = terms_for(&app, &person, action, c.subject.as_deref()).await?;
    if terms.hash() != stored_th_arr {
        return Err(AppError::Conflict(
            "The terms changed while you were approving. Look again and retry.".into(),
        ));
    }

    let assertion_json = serde_json::to_string(&body.credential)?;
    let assertion_hash = sha256(assertion_json.as_bytes());
    let proof_id = crate::util::new_id("su");
    let mut tx = app.store.begin_write().await?;
    sqlx::query(
        "INSERT INTO step_up_proofs (id, person_id, passkey_id, credential_json, action, subject, terms_text,
           terms_hash, nonce, assertion_json, assertion_hash, user_verified, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&proof_id)
    .bind(person.to_string())
    .bind(&key.id)
    .bind(serde_json::to_string(&key.cred)?)
    .bind(action.as_str())
    .bind(&c.subject)
    .bind(terms.text())
    .bind(stored_th_arr.as_slice())
    .bind(nonce.as_slice())
    .bind(&assertion_json)
    .bind(assertion_hash.as_slice())
    .bind(i64::from(uv))
    .bind(crate::util::now_rfc3339())
    .execute(tx.conn())
    .await?;
    tx.append_event(ev(
        "auth.step_up",
        Actor::Person(person),
        c.subject.clone(),
        json!({
            "action": action.as_str(),
            "proof": proof_id,
            "passkey": key.id,
            "terms_hash": hex::encode(stored_th_arr),
            "assertion_sha256": hex::encode(assertion_hash),
            "user_verified": uv,
        }),
    ))
    .await?;

    // Do what was approved, in the same transaction as its proof.
    let reply = match action {
        Action::PasskeyAdd => {
            let grant = people::save_ceremony(
                tx.conn(),
                &s.id_hash,
                "grant.passkey_add",
                c.subject.as_deref(),
                &proof_id,
                None,
                None,
                Duration::minutes(2),
            )
            .await?;
            json!({ "grant": grant })
        }
        Action::PasskeyRemove => {
            let id = c.subject.clone().unwrap_or_default();
            people::delete_passkey(tx.conn(), &id).await?;
            tx.append_event(ev(
                "auth.passkey_removed",
                Actor::Person(person),
                Some(id),
                json!({ "proof": proof_id }),
            ))
            .await?;
            json!({ "next": "/settings" })
        }
        Action::RecoveryRotate => {
            let code = crate::recovery::replace_code(tx.conn(), true).await?;
            tx.append_event(ev(
                "recovery.code_replaced",
                Actor::Person(person),
                None,
                json!({ "proof": proof_id }),
            ))
            .await?;
            json!({ "recovery_code": code })
        }
    };
    tx.commit().await?;
    Ok(Json(reply).into_response())
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    c: Chrome,
    name: String,
    passkeys: Vec<StoredPasskey>,
    require_uv: bool,
}

async fn settings_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let Some(person) = s.person() else {
        return Ok(see_other("/login"));
    };
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    page(&SettingsPage {
        c: Chrome::new("Settings", "settings", &s),
        name: me.display_name,
        passkeys: people::passkeys_for(app.store.pool(), person).await?,
        require_uv: settings::require_uv(app.store.pool()).await?,
    })
}

#[derive(Deserialize)]
struct GrantBody {
    grant: String,
}

async fn add_passkey_start(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<GrantBody>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let grant = people::take_ceremony(
        app.store.pool(),
        &body.grant,
        &s.id_hash,
        "grant.passkey_add",
    )
    .await?
    .ok_or_else(|| AppError::forbidden("Approve adding a passkey first."))?;
    let nickname = grant.subject.unwrap_or_else(|| "Passkey".into());
    registration_start(&app, &s, &person, "add_passkey", &nickname).await
}

/// Starts creating a passkey for `person`; the nickname rides along as the ceremony subject.
pub async fn registration_start(
    app: &AppState,
    s: &Session,
    person: &PersonId,
    purpose: &str,
    nickname: &str,
) -> AppResult<Response> {
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    let exclude = people::passkeys_for(app.store.pool(), person)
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
        purpose,
        Some(nickname),
        &serde_json::to_string(&state)?,
        None,
        None,
        CEREMONY_TTL,
    )
    .await?;
    Ok(Json(json!({ "ceremony": id, "options": options })).into_response())
}

#[derive(Debug, Deserialize)]
pub struct FinishRegistration {
    pub ceremony: String,
    pub credential: RegisterPublicKeyCredential,
}

async fn add_passkey_finish(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<FinishRegistration>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let c = people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, "add_passkey")
        .await?
        .ok_or_else(|| AppError::forbidden("That passkey setup expired. Try again."))?;
    let state = serde_json::from_str(&c.state_json)?;
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (cred, uv) = app
        .passkeys
        .finish_registration(&body.credential, &state, require_uv)?;
    let nickname = c.subject.unwrap_or_else(|| "Passkey".into());
    let mut tx = app.store.begin_write().await?;
    let id = people::insert_passkey(tx.conn(), &person, &nickname, &cred, uv)
        .await
        .map_err(|_| AppError::Conflict("That passkey is already registered.".into()))?;
    tx.append_event(ev(
        "auth.passkey_added",
        Actor::Person(person),
        Some(id.clone()),
        json!({ "nickname": nickname, "user_verified": uv }),
    ))
    .await?;
    tx.commit().await?;
    Ok(Json(json!({ "next": "/settings" })).into_response())
}
