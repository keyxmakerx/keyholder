//! The person's screens: Now, the request card, Keys and Identities.
//!
//! Reads are plain SQL in [`query`]. Every change goes through the lending core
//! ([`crate::lending::Lending`]) or a passkey step-up, except three that give no access
//! ([`identities`]): lowering a ceiling, revoking a token, and adding an identity, which starts with
//! a closed ceiling and no token.

pub mod ceiling;
pub mod destination;
pub mod fmt;
pub mod identities;
pub mod keys;
pub mod now;
pub mod query;
pub mod requests;

use std::sync::Arc;

use axum::Router;
use axum::response::Response;
use axum::routing::{get, post};
use kh_core::model::ExposureTier;
use kh_lend::Halt;

use crate::events::PersonId;
use crate::lending::Lending;
use crate::setup::Progress;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, see_other};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/requests", get(requests::list))
        .route("/requests/{id}", get(requests::card))
        .route("/requests/{id}/decline", post(requests::decline))
        .route("/loans/{id}/take-back", post(now::take_back))
        .route("/loans/{id}/retry", post(now::invite_retry))
        .route("/keys/new", get(keys::new_form))
        .route("/keys/{id}/replace", get(keys::replace_page))
        .route("/keys/{id}/destination", get(destination::edit_page))
        .route("/keys/destination/check", post(destination::check))
        .route("/shutdown", post(now::shut_down))
        .route("/keys", get(keys::list).post(keys::add))
        .route(
            "/identities",
            get(identities::list).post(identities::create),
        )
        .route("/identities/{id}", get(identities::show))
        .route("/identities/{id}/ceiling", post(identities::lower))
        .route(
            "/identities/{id}/token/revoke",
            post(identities::revoke_token),
        )
}

/// The signed-in person for a page, or where to send the browser instead: setup, login, or the
/// next setup step.
pub async fn person_or_redirect(
    app: &AppState,
    s: &Session,
) -> AppResult<Result<PersonId, Response>> {
    let p = Progress::load(app.store.pool()).await?;
    if !p.owner {
        return Ok(Err(see_other("/setup")));
    }
    let Some(person) = s.person() else {
        return Ok(Err(see_other("/login")));
    };
    if !p.complete {
        return Ok(Err(see_other(p.next_path())));
    }
    Ok(Ok(*person))
}

/// The page frame, with the count of requests waiting for the nav badge.
pub async fn chrome(
    app: &AppState,
    title: impl Into<String>,
    page: &'static str,
    s: &Session,
) -> AppResult<Chrome> {
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM requests WHERE state = 'pending'")
        .fetch_one(app.store.pool())
        .await?;
    let mut c = Chrome::new(title, page, s);
    c.waiting = waiting;
    Ok(c)
}

/// The lending core, or a refusal when no vault is configured.
pub fn lending(app: &AppState) -> AppResult<&Arc<dyn Lending>> {
    app.lending
        .as_ref()
        .ok_or_else(|| AppError::Conflict("No vault is configured, so nothing can be lent.".into()))
}

/// Why lending is stopped, for the halts these screens own. A sealed or unreachable vault has
/// its own banner (the seal watcher's), so those give `None` here.
#[derive(Debug, Clone)]
pub struct HaltView {
    pub text: &'static str,
    /// What the vault drift check found, for a drift halt.
    pub detail: Option<String>,
    /// The step-up that ends the halt, and its button: "Reopen lending" after a shut-down,
    /// "Acknowledge" after drift. Both give access back, so both need a passkey.
    pub action: Option<HaltAction>,
}

#[derive(Debug, Clone, Copy)]
pub struct HaltAction {
    pub name: &'static str,
    pub label: &'static str,
}

pub async fn halt_note(app: &AppState) -> Option<HaltView> {
    let l = app.lending.as_ref()?;
    match l.halted().await {
        Ok(Some(Halt::ShutDown)) => Some(HaltView {
            text: "Lending is shut down. Every loan was taken back and every identity paused. Nothing is lent until you reopen lending, and each identity stays paused until you resume it.",
            detail: None,
            action: Some(HaltAction {
                name: "lending.reopen",
                label: "Reopen lending with passkey",
            }),
        }),
        Ok(Some(Halt::RevocationsPending)) => Some(HaltView {
            text: "Take-backs are still waiting for the vault. Nothing new is lent until they finish.",
            detail: None,
            action: None,
        }),
        Ok(Some(Halt::VaultDrift)) => Some(HaltView {
            text: "The vault no longer matches the layout Keyholder expects, so nothing is lent or read. Someone may have changed a policy, the loan role, a mount or an audit device. Check the vault, put it back, then acknowledge. If the difference is still there, the next check halts lending again within a minute.",
            detail: crate::ops::drift_halt(&app.store)
                .await
                .ok()
                .flatten()
                .map(|d| d.summary),
            action: Some(HaltAction {
                name: "vault.drift_ack",
                label: "I checked the vault: acknowledge with passkey",
            }),
        }),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not read whether lending is halted");
            None
        }
    }
}

/// The standing warning for a server with no observer token: the drift check, a control in the
/// threat model, is not running.
pub fn drift_unchecked(app: &AppState) -> Option<&'static str> {
    (app.cfg.vault.is_some() && app.cfg.observer.is_none()).then_some(
        "The vault is not checked for drift: KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE is not set. A changed policy or role would go unnoticed. Give Keyholder the observer token that deploy/openbao/setup.sh makes.",
    )
}

/// A tier badge: its class modifier and its word.
#[derive(Debug, Clone, Copy)]
pub struct Tier {
    pub class: &'static str,
    pub word: &'static str,
}

impl From<ExposureTier> for Tier {
    fn from(t: ExposureTier) -> Self {
        let word = match t {
            ExposureTier::Brokered => "Brokered",
            ExposureTier::Minted => "Minted",
            ExposureTier::Exposed => "Exposed",
        };
        Self {
            class: t.as_str(),
            word,
        }
    }
}
