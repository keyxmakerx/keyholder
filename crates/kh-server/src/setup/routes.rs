//! The wizard's pages: the setup code, step 2 (owner and passkey), 3 (alerts), 4 (recovery sheet) and
//! 5 (a first AI identity). Step 1, the vault, is in [`super::vault`].

use askama::Template;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde::Deserialize;
use serde_json::json;
use time::Duration;

use super::{CodeError, Progress, redeem_code};
use crate::alerts::{self, ChannelKind};
use crate::auth::people;
use crate::auth::routes::FinishRegistration;
use crate::db::settings;
use crate::events::{Actor, PersonId, ev};
use crate::util::{b64url, b64url_decode, clean_line, now, random_bytes, sha256};
use crate::web::error::{AppError, AppResult};
use crate::web::session::{self, Kind, Session};
use crate::web::{AppState, Chrome, ClientIp, page, see_other, see_other_with_cookie};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/setup", get(code_page))
        .route("/setup/code", post(code_submit))
        .route("/setup/owner", get(owner_page))
        .route("/setup/owner/start", post(owner_start))
        .route("/setup/owner/finish", post(owner_finish))
        .route("/setup/alerts", get(alerts_page))
        .route("/setup/alerts/add", post(alerts_add))
        .route("/setup/alerts/test", post(alerts_test))
        .route("/setup/alerts/remove", post(alerts_remove))
        .route("/setup/recovery", get(recovery_page).post(recovery_confirm))
        .route("/setup/identity", get(identity_page).post(identity_submit))
        .route("/setup/finish", post(finish))
        .merge(super::vault::routes())
}

#[derive(Debug)]
pub struct StepView {
    pub num: u8,
    pub title: &'static str,
    /// `done`, `current` or `todo`.
    pub state: &'static str,
}

pub(crate) fn steps(p: Progress, current: u8) -> Vec<StepView> {
    let done = [p.vault, p.owner, p.alerts, p.recovery, p.complete];
    let titles = [
        "Set up the vault",
        "Create the owner",
        "Set up alerts",
        "Save recovery details",
        "Add an AI identity",
    ];
    (1..=5u8)
        .map(|n| {
            let i = usize::from(n - 1);
            let state = if n == current {
                "current"
            } else if done[i] {
                "done"
            } else {
                "todo"
            };
            StepView {
                num: n,
                title: titles[i],
                state,
            }
        })
        .collect()
}

/// Where the wizard stands, with the vault step: done once Keyholder runs with its vault token.
pub(crate) async fn progress(app: &AppState) -> AppResult<Progress> {
    let mut p = Progress::load(app.store.pool()).await?;
    p.vault = app.vault.is_some() && app.vault_setup.is_none();
    Ok(p)
}

/// The owner, while setup is not finished. Anyone else is sent where they belong.
async fn owner_in_setup(
    app: &AppState,
    s: &Session,
) -> AppResult<Result<(PersonId, Progress), Response>> {
    let p = progress(app).await?;
    if p.complete {
        return Ok(Err(see_other("/")));
    }
    let Some(person) = s.person() else {
        return Ok(Err(see_other(if p.owner { "/login" } else { "/setup" })));
    };
    let me = people::get(app.store.pool(), person)
        .await?
        .ok_or(AppError::NotFound)?;
    if me.role != "owner" {
        return Err(AppError::forbidden("Only the owner can run setup."));
    }
    Ok(Ok((*person, p)))
}

#[derive(Template)]
#[template(path = "setup_code.html")]
struct CodePage {
    c: Chrome,
    error: Option<String>,
}

async fn code_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let p = progress(&app).await?;
    if p.owner {
        return Ok(see_other(if s.person().is_some() {
            p.next_path()
        } else {
            "/login"
        }));
    }
    if s.kind == Kind::Setup {
        return Ok(see_other("/setup/owner"));
    }
    page(&CodePage {
        c: Chrome::new("Set up Keyholder", "setup-code", &s),
        error: None,
    })
}

#[derive(Deserialize)]
struct CodeForm {
    code: String,
}

async fn code_submit(
    State(app): State<AppState>,
    s: Session,
    ip: ClientIp,
    Form(f): Form<CodeForm>,
) -> AppResult<Response> {
    if !app
        .limiter
        .allow("setup_code", ip.0, 10, std::time::Duration::from_secs(600))
    {
        return Err(AppError::TooMany);
    }
    let result = redeem_code(app.store.pool(), &f.code).await?;
    if let Err(e) = result {
        if e == CodeError::AlreadySetUp {
            return Ok(see_other("/login"));
        }
        let ev = ev(
            "setup.code_refused",
            Actor::System,
            None,
            json!({ "reason": format!("{e:?}") }),
        );
        app.store.append_event(ev).await?;
        return page(&CodePage {
            c: Chrome::new("Set up Keyholder", "setup-code", &s),
            error: Some(e.to_string()),
        });
    }
    let mut tx = app.store.begin_write().await?;
    session::delete(tx.conn(), &s.id_hash).await?;
    let (_, raw) = session::create(tx.conn(), Kind::Setup, None).await?;
    tx.append_event(ev("setup.code_used", Actor::System, None, json!({})))
        .await?;
    tx.commit().await?;
    Ok(see_other_with_cookie(
        "/setup/owner",
        session::cookie(&raw, Kind::Setup),
    ))
}

#[derive(Template)]
#[template(path = "setup_owner.html")]
struct OwnerPage {
    c: Chrome,
    steps: Vec<StepView>,
    require_uv: bool,
}

async fn owner_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let p = progress(&app).await?;
    if p.owner {
        return Ok(see_other(if s.person().is_some() {
            p.next_path()
        } else {
            "/login"
        }));
    }
    if s.kind != Kind::Setup {
        return Ok(see_other("/setup"));
    }
    if app.vault_setup.is_some() {
        return Ok(see_other("/setup/vault"));
    }
    page(&OwnerPage {
        c: Chrome::new("Create the owner", "setup-owner", &s),
        steps: steps(p, 2),
        require_uv: settings::require_uv(app.store.pool()).await?,
    })
}

#[derive(Deserialize)]
struct OwnerStart {
    name: String,
}

async fn owner_start(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<OwnerStart>,
) -> AppResult<Response> {
    if s.kind != Kind::Setup || people::owner_exists(app.store.pool()).await? {
        return Err(AppError::forbidden("Enter the setup code first."));
    }
    if app.vault_setup.is_some() {
        return Err(AppError::Conflict("Set up the vault first.".into()));
    }
    let name = clean_line(&body.name, 64)
        .ok_or_else(|| AppError::bad("Enter your name, up to 64 characters."))?;
    let p = people::new_person(&name, "owner");
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (options, state) =
        app.passkeys
            .start_registration(&p.handle, &name, require_uv, Vec::new())?;
    let subject =
        json!({ "id": p.id.to_string(), "name": name, "handle": b64url(&p.handle) }).to_string();
    let id = people::save_ceremony(
        app.store.pool(),
        &s.id_hash,
        "setup_owner",
        Some(&subject),
        &serde_json::to_string(&state)?,
        None,
        None,
        Duration::minutes(5),
    )
    .await?;
    Ok(Json(json!({ "ceremony": id, "options": options })).into_response())
}

async fn owner_finish(
    State(app): State<AppState>,
    s: Session,
    Json(body): Json<FinishRegistration>,
) -> AppResult<Response> {
    if s.kind != Kind::Setup {
        return Err(AppError::forbidden("Enter the setup code first."));
    }
    let c = people::take_ceremony(app.store.pool(), &body.ceremony, &s.id_hash, "setup_owner")
        .await?
        .ok_or_else(|| AppError::forbidden("That passkey setup expired. Try again."))?;
    let subject: serde_json::Value = serde_json::from_str(c.subject.as_deref().unwrap_or("{}"))?;
    let (Some(id), Some(name), Some(handle)) = (
        subject["id"].as_str().and_then(crate::events::parse_person),
        subject["name"].as_str(),
        subject["handle"].as_str().and_then(b64url_decode),
    ) else {
        return Err(AppError::bad("Bad setup state."));
    };
    let state = serde_json::from_str(&c.state_json)?;
    let require_uv = settings::require_uv(app.store.pool()).await?;
    let (cred, uv) = app
        .passkeys
        .finish_registration(&body.credential, &state, require_uv)?;

    let person = people::Person {
        id,
        display_name: name.to_owned(),
        role: "owner".into(),
        handle,
    };
    let mut tx = app.store.begin_write().await?;
    if people::owner_exists(tx.conn()).await? {
        return Err(AppError::Conflict("Keyholder already has an owner.".into()));
    }
    people::insert(tx.conn(), &person).await?;
    let pk = people::insert_passkey(tx.conn(), &person.id, "First passkey", &cred, uv).await?;
    session::delete(tx.conn(), &s.id_hash).await?;
    let (_, raw) = session::create(tx.conn(), Kind::Person, Some(&person.id)).await?;
    let actor = Actor::Person(person.id);
    tx.append_event(ev(
        "setup.owner_created",
        actor,
        Some(person.id.to_string()),
        json!({}),
    ))
    .await?;
    tx.append_event(ev(
        "auth.passkey_added",
        actor,
        Some(pk),
        json!({ "nickname": "First passkey", "user_verified": uv }),
    ))
    .await?;
    tx.commit().await?;
    settings::instance_id(app.store.pool()).await?;

    let mut resp = Json(json!({ "next": "/setup/alerts" })).into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, session::cookie(&raw, Kind::Person));
    Ok(resp)
}

#[derive(Debug)]
pub struct ChannelView {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub url: String,
    /// `ok`, `failed` or `untested`.
    pub status: &'static str,
}

#[derive(Template)]
#[template(path = "setup_alerts.html")]
struct AlertsPage {
    c: Chrome,
    steps: Vec<StepView>,
    channels: Vec<ChannelView>,
    can_continue: bool,
    message: Option<String>,
    error: Option<String>,
}

async fn render_alerts(
    app: &AppState,
    s: &Session,
    p: Progress,
    message: Option<String>,
    error: Option<String>,
) -> AppResult<Response> {
    let channels = alerts::list(app.store.pool(), app.alert_key.as_ref())
        .await?
        .into_iter()
        .map(|c| ChannelView {
            url: c.safe_url(),
            status: match c.last_test_ok {
                _ if !c.readable() => "unreadable",
                Some(true) => "ok",
                Some(false) => "failed",
                None => "untested",
            },
            id: c.id,
            kind: c.kind,
            name: c.name,
        })
        .collect();
    page(&AlertsPage {
        c: Chrome::new("Set up alerts", "setup-alerts", s),
        steps: steps(p, 3),
        channels,
        can_continue: p.alerts,
        message,
        error,
    })
}

async fn alerts_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let (_, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    render_alerts(&app, &s, p, None, None).await
}

#[derive(Deserialize)]
struct AddChannel {
    kind: String,
    name: String,
    url: String,
}

async fn alerts_add(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<AddChannel>,
) -> AppResult<Response> {
    let (person, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let kind = ChannelKind::parse(&f.kind).ok_or_else(|| AppError::bad("Pick webhook or ntfy."))?;
    let Some(name) = clean_line(&f.name, 64) else {
        return render_alerts(
            &app,
            &s,
            p,
            None,
            Some("Give the channel a short name.".into()),
        )
        .await;
    };
    let url = match alerts::validate_url(&f.url) {
        Ok(u) => u,
        Err(e) => return render_alerts(&app, &s, p, None, Some(e.into())).await,
    };
    let Some(key) = app.alert_key.as_ref() else {
        let msg = "Keyholder needs its vault token to store a channel: the URL is encrypted with a key from it.";
        return render_alerts(&app, &s, p, None, Some(msg.into())).await;
    };
    let mut tx = app.store.begin_write().await?;
    let id = alerts::add(tx.conn(), key, kind, &name, &url).await?;
    tx.append_event(ev(
        "alerts.channel_added",
        Actor::Person(person),
        Some(id),
        json!({ "kind": kind.as_str(), "name": name, "host": url.host_str() }),
    ))
    .await?;
    tx.commit().await?;
    Ok(see_other("/setup/alerts"))
}

#[derive(Deserialize)]
struct ChannelForm {
    id: String,
}

async fn alerts_test(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<ChannelForm>,
) -> AppResult<Response> {
    let (person, _) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let ch = alerts::get(app.store.pool(), app.alert_key.as_ref(), &f.id)
        .await?
        .ok_or(AppError::NotFound)?;
    let result = alerts::send(
        &app.http,
        &ch,
        "Keyholder test alert",
        "This is a test from the Keyholder setup wizard. Real alerts will look like this.",
    )
    .await;
    alerts::record_test(app.store.pool(), &ch.id, result.is_ok()).await?;
    app.store
        .append_event(ev(
            "alerts.test_sent",
            Actor::Person(person),
            Some(ch.id.clone()),
            json!({ "ok": result.is_ok() }),
        ))
        .await?;
    let p = progress(&app).await?;
    match result {
        Ok(()) => {
            render_alerts(
                &app,
                &s,
                p,
                Some(format!(
                    "Sent a test to {}. Check that it arrived.",
                    ch.name
                )),
                None,
            )
            .await
        }
        Err(e) => {
            render_alerts(
                &app,
                &s,
                p,
                None,
                Some(format!("The test to {} failed: {e}.", ch.name)),
            )
            .await
        }
    }
}

async fn alerts_remove(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<ChannelForm>,
) -> AppResult<Response> {
    let (person, _) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let mut tx = app.store.begin_write().await?;
    alerts::remove(tx.conn(), &f.id).await?;
    tx.append_event(ev(
        "alerts.channel_removed",
        Actor::Person(person),
        Some(f.id),
        json!({}),
    ))
    .await?;
    tx.commit().await?;
    Ok(see_other("/setup/alerts"))
}

#[derive(Template)]
#[template(path = "setup_recovery.html")]
struct RecoveryPage {
    c: Chrome,
    steps: Vec<StepView>,
    code: String,
    owner: String,
    instance: String,
    origin: String,
    date: String,
}

async fn recovery_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let (person, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !p.alerts {
        return Ok(see_other("/setup/alerts"));
    }
    if p.recovery {
        return Ok(see_other("/setup/identity"));
    }
    // A new code each time the page is shown: the code itself is never stored, only its Argon2id hash.
    let mut conn = app.store.pool().acquire().await?;
    let code = crate::recovery::replace_code(&mut conn, false).await?;
    drop(conn);
    let me = people::get(app.store.pool(), &person)
        .await?
        .ok_or(AppError::NotFound)?;
    page(&RecoveryPage {
        c: Chrome::new("Save recovery details", "setup-recovery", &s),
        steps: steps(p, 4),
        code,
        owner: me.display_name,
        instance: settings::instance_id(app.store.pool()).await?,
        origin: app.origin.clone(),
        date: now().date().to_string(),
    })
}

#[derive(Deserialize)]
struct SavedForm {
    #[serde(default)]
    saved: Option<String>,
}

async fn recovery_confirm(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<SavedForm>,
) -> AppResult<Response> {
    let (person, _) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if f.saved.as_deref() != Some("yes") {
        return Err(AppError::bad(
            "Tick the box to say you saved the recovery sheet.",
        ));
    }
    if !crate::recovery::confirm_pending(app.store.pool()).await? {
        return Ok(see_other("/setup/recovery"));
    }
    app.store
        .append_event(ev(
            "recovery.code_created",
            Actor::Person(person),
            None,
            json!({}),
        ))
        .await?;
    Ok(see_other("/setup/identity"))
}

#[derive(Template)]
#[template(path = "setup_identity.html")]
struct IdentityPage {
    c: Chrome,
    steps: Vec<StepView>,
    created: Option<(String, String)>,
    error: Option<String>,
}

async fn identity_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let (_, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !p.recovery {
        return Ok(see_other(p.next_path()));
    }
    page(&IdentityPage {
        c: Chrome::new("Add an AI identity", "setup-identity", &s),
        steps: steps(p, 5),
        created: None,
        error: None,
    })
}

#[derive(Deserialize)]
struct IdentityForm {
    name: String,
}

async fn identity_submit(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<IdentityForm>,
) -> AppResult<Response> {
    let (person, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !p.recovery {
        return Ok(see_other(p.next_path()));
    }
    let c = Chrome::new("Add an AI identity", "setup-identity", &s);
    let Some(name) = clean_line(&f.name, 64) else {
        return page(&IdentityPage {
            c,
            steps: steps(p, 5),
            created: None,
            error: Some("Give it a name, such as CI bot.".into()),
        });
    };
    // The enrollment token is shown once. Only its SHA-256 is kept. The ceiling starts closed: it allows
    // nothing until the owner sets one.
    let token = format!("kh_{}", b64url(&random_bytes::<32>()));
    let ms = kh_store::now_ms();
    let id = loop {
        if let Some(id) =
            kh_core::IdentityId::from_parts(u64::try_from(ms).unwrap_or(0), random_bytes())
        {
            break id;
        }
    };
    let mut tx = app.store.begin_write().await?;
    if kh_store::rows::insert_identity(tx.conn(), id, &name, &kh_core::Ceiling::closed(), ms)
        .await
        .is_err()
    {
        let error = Some("An identity with that name already exists.".into());
        return page(&IdentityPage {
            c,
            steps: steps(p, 5),
            created: None,
            error,
        });
    }
    sqlx::query("UPDATE identities SET token_hash = ? WHERE id = ?")
        .bind(sha256(token.as_bytes()).as_slice())
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
    tx.append_event(ev(
        "identity.created",
        Actor::Person(person),
        Some(id.to_string()),
        json!({ "name": name }),
    ))
    .await?;
    tx.commit().await?;
    page(&IdentityPage {
        c,
        steps: steps(p, 5),
        created: Some((name, token)),
        error: None,
    })
}

async fn finish(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let (person, p) = match owner_in_setup(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !(p.owner && p.alerts && p.recovery) {
        return Ok(see_other(p.next_path()));
    }
    let mut tx = app.store.begin_write().await?;
    settings::set(tx.conn(), settings::SETUP_COMPLETE, "true").await?;
    tx.append_event(ev(
        "setup.completed",
        Actor::Person(person),
        None,
        json!({}),
    ))
    .await?;
    tx.commit().await?;
    Ok(see_other("/"))
}
