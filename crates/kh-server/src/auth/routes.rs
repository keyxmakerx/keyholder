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

use super::actions;
use super::people::{self, StoredPasskey};
use super::stepup::{self, StepUpCtx};
use crate::alerts::ChannelView;
use crate::db::settings;
use crate::events::{Actor, PersonId, ev};
use crate::screens::removed::StillOut;
use crate::util::{b64url, random_bytes, sha256};
use crate::web::error::{AppError, AppResult};
use crate::web::session::{self, Kind, Session};
use crate::web::{AppState, Chrome, ClientIp, page, see_other, see_other_with_cookie};

/// The one action that works before the database was compared with the vault's note.
const VAULT_UNSEAL: &str = "vault.unseal";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/login", get(login_page))
        .route("/auth/login/start", post(login_start))
        .route("/auth/login/finish", post(login_finish))
        .route("/logout", post(logout))
        .route("/logout/everywhere", post(logout_everywhere))
        .route("/auth/step-up/finish", post(step_up_finish))
        .route("/settings", get(settings_page))
        .route("/settings/alerts/test", post(super::alert_actions::test))
        .route("/settings/passkeys/register/start", post(add_passkey_start))
        .route(
            "/settings/passkeys/register/finish",
            post(add_passkey_finish),
        )
}

/// Starting a step-up may carry a machine's whole root rules, so it gets a higher limit than [`crate::web::BODY_LIMIT`].
pub fn big_routes() -> Router<AppState> {
    Router::new().route("/auth/step-up/start", post(step_up_start))
}

const CEREMONY_TTL: Duration = Duration::minutes(5);

/// Logins one address may start and finish in [`LOGIN_WINDOW`]. People also start one and cancel the passkey prompt,
/// so there are more starts.
const LOGIN_STARTS: usize = 30;
const LOGIN_FINISHES: usize = 10;
const LOGIN_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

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

async fn login_start(State(app): State<AppState>, s: Session, ip: ClientIp) -> AppResult<Response> {
    // Each start writes a row that lives for CEREMONY_TTL.
    if !app
        .limiter
        .allow("login_start", ip.0, LOGIN_STARTS, LOGIN_WINDOW)
    {
        return Err(AppError::TooMany);
    }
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
        .allow("login", ip.0, LOGIN_FINISHES, LOGIN_WINDOW)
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
    // It may have been removed since it was checked.
    if !people::has_passkey(tx.conn(), &person.id, &key.id).await? {
        tx.rollback().await?;
        return Err(login_failed(&app, ip, "passkey removed").await);
    }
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

/// Ends every session of the signed-in person, this one included. It takes access away, so it needs no passkey.
async fn logout_everywhere(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let person = require_person(&s)?;
    let mut tx = app.store.begin_write().await?;
    let ended = session::end_for_person(tx.conn(), &person, None).await?;
    tx.append_event(ev(
        "auth.logout_everywhere",
        Actor::Person(person),
        Some(person.to_string()),
        json!({ "sessions_ended": ended }),
    ))
    .await?;
    tx.commit().await?;
    Ok(see_other_with_cookie("/login", session::clear_cookie()))
}

/// Refuses if the session ended after the request came in, for example because a passkey was removed. Call it
/// in the write transaction that makes a lasting change.
async fn still_signed_in(conn: &mut sqlx::SqliteConnection, s: &Session) -> AppResult<()> {
    if session::is_live(conn, &s.id_hash).await? {
        Ok(())
    } else {
        Err(AppError::forbidden("You were logged out. Log in again."))
    }
}

/// Refuses while this database may be an older copy: a passkey that was removed since would still work in it. Unsealing
/// the vault is let through, because the check needs the vault.
pub async fn newest_copy(conn: &mut sqlx::SqliteConnection, action: &str) -> AppResult<()> {
    if action == VAULT_UNSEAL {
        return Ok(());
    }
    let s = kh_lend::store_state(conn).await?;
    let why = if s.behind {
        "This is an older copy of Keyholder's database, so nothing can be approved. Run keyholder restored on its \
         machine first. The Now page says more."
    } else if s.waiting {
        "Keyholder has not yet checked that its database is the newest, so nothing can be approved. It needs the vault \
         for that: unseal it if it is sealed, then try again."
    } else {
        return Ok(());
    };
    Err(AppError::Conflict(why.into()))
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
    #[serde(default)]
    input: serde_json::Value,
}

async fn step_up_start(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<StepUpStart>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let action = actions::find(&body.action).ok_or_else(|| AppError::bad("Unknown action."))?;
    let (subject, input) = action.prepare(body.subject, body.input)?;
    let ctx = StepUpCtx {
        person,
        subject,
        input,
        session_hash: s.id_hash,
        lending: app.lending.clone(),
        vault: app.vault.clone(),
        store: Some(app.store.clone()),
        app: app.clone(),
    };
    let mut conn = app.store.pool().acquire().await?;
    newest_copy(&mut conn, action.name()).await?;
    let terms = stepup::build_terms(action, &mut conn, &ctx).await?;
    drop(conn);
    let th = terms.hash();
    let nonce: [u8; 32] = random_bytes();
    let ch = stepup::challenge(&th, &nonce);
    let creds = people::passkeys_for(app.store.pool(), &person)
        .await?
        .into_iter()
        .map(|k| k.cred)
        .collect();
    let require_uv = action.for_root() || settings::require_uv(app.store.pool()).await?;
    let (options, state) = app.passkeys.start_bound(creds, require_uv, ch)?;
    let id = people::save_step_up(
        app.store.pool(),
        &s.id_hash,
        action.name(),
        ctx.subject.as_deref(),
        &ctx.input,
        &serde_json::to_string(&state)?,
        &th,
        &nonce,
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
    /// A new key's value, for an action that takes one. Never stored with the ceremony or the proof.
    #[serde(default)]
    value: Option<String>,
}

impl std::fmt::Debug for StepUpFinish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpFinish")
            .field("action", &self.action)
            .field("value", &self.value.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

async fn step_up_finish(
    State(app): State<AppState>,
    s: Session,
    Json(mut body): Json<StepUpFinish>,
) -> AppResult<Response> {
    let value = body.value.take().map(zeroize::Zeroizing::new);
    let person = require_person(&s)?;
    let action = actions::find(&body.action).ok_or_else(|| AppError::bad("Unknown action."))?;
    let purpose = format!("step_up.{}", action.name());
    let c = people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, &purpose)
        .await?
        .ok_or_else(|| AppError::forbidden("That approval expired. Try again."))?;
    let bad_state = || AppError::forbidden("That approval is not bound to any terms.");
    let stored_th: [u8; 32] = c
        .terms_hash
        .as_deref()
        .and_then(|h| h.try_into().ok())
        .ok_or_else(bad_state)?;
    let nonce: [u8; 32] = c
        .nonce
        .as_deref()
        .and_then(|n| n.try_into().ok())
        .ok_or_else(bad_state)?;
    let input: serde_json::Value = serde_json::from_str(c.input_json.as_deref().unwrap_or("{}"))?;

    // The signature must cover a challenge derived from the stored terms hash and nonce.
    let want = b64url(&stepup::challenge(&stored_th, &nonce));
    if stepup::signed_challenge(&body.credential).as_deref() != Some(want.as_str()) {
        return Err(AppError::forbidden(
            "The passkey signed something other than these terms.",
        ));
    }
    let uv_required =
        crate::auth::passkey::Passkeys::state_requires_uv(&c.state_json).ok_or_else(bad_state)?;
    let (key, uv) = verify_assertion(&app, &person, &c.state_json, &body.credential).await?;
    if uv_required && !uv {
        return Err(AppError::forbidden(
            "This approval needs your PIN or fingerprint on the passkey.",
        ));
    }

    // From here on, one write transaction: rebuild the terms, compare, record the proof, apply. Nothing can
    // change what the terms describe between the comparison and the change.
    let ctx = StepUpCtx {
        person,
        subject: c.subject.clone(),
        input,
        session_hash: s.id_hash,
        lending: app.lending.clone(),
        vault: app.vault.clone(),
        store: Some(app.store.clone()),
        app: app.clone(),
    };
    match (action.takes_value(&ctx), value.as_ref()) {
        (false, Some(_)) => return Err(AppError::bad("This approval does not take a value.")),
        (true, None) => return Err(AppError::bad("Give the new key's value.")),
        (true, Some(v)) if v.is_empty() => {
            return Err(AppError::bad("Give the new key's value."));
        }
        _ => {}
    }
    let mut tx = app.store.begin_write().await?;
    still_signed_in(tx.conn(), &s).await?;
    newest_copy(tx.conn(), action.name()).await?;
    if !people::has_passkey(tx.conn(), &person, &key.id).await? {
        return Err(AppError::forbidden("That passkey is not registered here."));
    }
    let terms = stepup::build_terms(action, tx.conn(), &ctx).await?;
    if terms.hash() != stored_th {
        tx.rollback().await?;
        return Err(AppError::Conflict(
            "The terms changed while you were approving. Look again and retry.".into(),
        ));
    }
    let assertion_json = serde_json::to_string(&body.credential)?;
    let assertion_hash = sha256(assertion_json.as_bytes());
    let proof_id = crate::util::new_id("su");
    sqlx::query(
        "INSERT INTO step_up_proofs (id, person_id, passkey_id, credential_json, action, subject, terms_text,
           terms_hash, nonce, assertion_json, assertion_hash, user_verified, uv_required, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&proof_id)
    .bind(person.to_string())
    .bind(&key.id)
    .bind(serde_json::to_string(&key.cred)?)
    .bind(action.name())
    .bind(&c.subject)
    .bind(terms.text())
    .bind(stored_th.as_slice())
    .bind(nonce.as_slice())
    .bind(&assertion_json)
    .bind(assertion_hash.as_slice())
    .bind(i64::from(uv))
    .bind(i64::from(uv_required))
    .bind(crate::util::now_rfc3339())
    .execute(tx.conn())
    .await?;
    tx.append_event(ev(
        "auth.step_up",
        Actor::Person(person),
        c.subject.clone(),
        json!({
            "action": action.name(),
            "proof": proof_id,
            "passkey": key.id,
            "terms_hash": hex::encode(stored_th),
            "assertion_sha256": hex::encode(assertion_hash),
            "user_verified": uv,
        }),
    ))
    .await?;
    let reply = action.apply(&mut tx, &ctx, &proof_id).await?;
    tx.commit().await?;
    let reply = action.after_commit(&ctx, reply, value).await?;
    Ok(Json(reply).into_response())
}

/// A passkey in Settings.
struct PasskeyRow {
    id: String,
    nickname: String,
    /// When it was added and used last, and whether it was made without a PIN or fingerprint.
    line: String,
}

impl PasskeyRow {
    fn new(k: &StoredPasskey, offset: i32) -> Self {
        let now = crate::screens::fmt::now_ms();
        let ms = |t: &str| crate::util::parse_rfc3339(t).map(|t| t.unix_timestamp() * 1000);
        let added = ms(&k.created_at).map_or_else(
            || "Added".to_owned(),
            |t| format!("Added {}", crate::screens::fmt::date(t, offset)),
        );
        let used = match k.last_used_at.as_deref().and_then(ms) {
            Some(t) => format!("used {}", crate::screens::fmt::ago(t, now)),
            None => "never used".to_owned(),
        };
        let no_uv = if k.registered_with_uv {
            ""
        } else {
            ". Made without a PIN or fingerprint"
        };
        Self {
            id: k.id.clone(),
            nickname: k.nickname.clone(),
            line: format!("{added}, {used}{no_uv}"),
        }
    }
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsPage {
    c: Chrome,
    name: String,
    passkeys: Vec<PasskeyRow>,
    require_uv: bool,
    /// The nicknames of passkeys that were there before this person last got back in through recovery.
    before_recovery: Vec<String>,
    /// What this person's removed passkeys lent.
    still_out: StillOut,
    /// How many browsers this person is logged in on, this one included.
    sessions: i64,
    channels: Vec<ChannelView>,
    /// Whether a channel can be added: its URL is encrypted with a key from the vault token.
    can_add_channel: bool,
    /// Whether this person may change channels.
    owner: bool,
    /// How the outside copy of the event log is doing, in a sentence.
    outside: String,
}

/// How the outside copy of the event log is doing.
async fn outside_copy(app: &AppState) -> AppResult<String> {
    if app.cfg.anchor.is_none() {
        return Ok("Not set up. Someone who can change Keyholder's database could cut off or rewrite its log unseen. deploy/README.md says how to keep a copy on another machine.".into());
    }
    let s = crate::anchor::state(&mut *app.store.pool().acquire().await?).await?;
    let offset = app.cfg.utc_offset_minutes;
    let when = |ms| {
        format!(
            "{} {}",
            crate::screens::fmt::date(ms, offset),
            crate::screens::fmt::clock(ms, offset)
        )
    };
    let confirmed = match (s.confirmed_seq, s.confirmed_at) {
        (Some(seq), Some(at)) => format!("It confirmed event {seq} on {}.", when(at)),
        _ => "It has confirmed nothing yet.".into(),
    };
    Ok(match (s.problem, s.problem_since) {
        (Some(p), Some(t)) => format!("Not answering since {}: {p}. {confirmed}", when(t)),
        _ => confirmed,
    })
}

/// The passkeys that were there before the person last got back in through recovery. Each still logs in, and one of
/// them may be the passkey that was lost.
async fn before_recovery(
    app: &AppState,
    person: &PersonId,
    passkeys: &[StoredPasskey],
) -> AppResult<Vec<String>> {
    let last: Option<(i64, String)> = sqlx::query_as(
        "SELECT at_ms, coalesce(json_extract(data, '$.passkey'), '') FROM events
         WHERE kind = 'recovery.passkey_added' AND subject = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(person.to_string())
    .fetch_optional(app.store.pool())
    .await?;
    let Some((at_ms, added)) = last else {
        return Ok(Vec::new());
    };
    let older = |k: &&StoredPasskey| {
        k.id != added
            && crate::util::parse_rfc3339(&k.created_at)
                .is_none_or(|t| t.unix_timestamp_nanos() / 1_000_000 <= i128::from(at_ms))
    };
    Ok(passkeys
        .iter()
        .filter(older)
        .map(|k| k.nickname.clone())
        .collect())
}

async fn settings_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let Some(person) = s.person() else {
        return Ok(see_other("/login"));
    };
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    let passkeys = people::passkeys_for(app.store.pool(), person).await?;
    page(&SettingsPage {
        c: Chrome::new("Settings", "settings", &s),
        channels: crate::alerts::list(app.store.pool(), app.alert_key.as_ref())
            .await?
            .into_iter()
            .map(ChannelView::from)
            .collect(),
        can_add_channel: app.alert_key.is_some(),
        owner: me.role == "owner",
        name: me.display_name,
        still_out: StillOut::load(app.store.pool(), person, app.cfg.utc_offset_minutes).await?,
        before_recovery: before_recovery(&app, person, &passkeys).await?,
        sessions: session::count_for_person(app.store.pool(), person).await?,
        passkeys: passkeys
            .iter()
            .map(|k| PasskeyRow::new(k, app.cfg.utc_offset_minutes))
            .collect(),
        require_uv: settings::require_uv(app.store.pool()).await?,
        outside: outside_copy(&app).await?,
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
    still_signed_in(tx.conn(), &s).await?;
    newest_copy(tx.conn(), "").await?;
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
    crate::alerts::notify_soon(
        &app,
        crate::alerts::Weight::Important,
        "Keyholder: passkey added",
        format!(
            "A new passkey, {nickname}, can now log in and approve. If this was not you, remove it in Settings now. \
             That also logs out every other browser."
        ),
    );
    Ok(Json(json!({ "next": "/settings" })).into_response())
}
