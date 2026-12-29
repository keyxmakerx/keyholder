//! The person's screens: Now, the request cards, Keys, Identities and Machines.
//!
//! Reads are plain SQL in [`query`]. Every change goes through the lending core
//! ([`crate::lending::Lending`]) or a passkey step-up, except four that give no access: lowering a
//! ceiling, revoking a token and adding an identity, which starts with a closed ceiling and no token
//! ([`identities`]), and removing a machine ([`machines`]).

pub mod ceiling;
pub mod deliveries;
pub mod destination;
pub mod findings;
pub mod fmt;
pub mod folders;
pub mod identities;
pub mod keys;
pub mod machines;
pub mod now;
pub mod query;
pub mod removed;
pub mod renewals;
pub mod requests;
pub mod root_query;
pub mod runs;
pub mod said;
pub mod timeline;
pub mod visits;
pub mod watcher;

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

/// Why a machine that also has Keyholder on it refused something, in words.
const BESIDE: &str = "Keyholder or a vault is on that same machine. Run “sudo kh-hostd doctor” there: it says what it found";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/requests", get(requests::list))
        .route("/requests/{id}", get(requests::card))
        .route("/requests/{id}/decline", post(requests::decline))
        .route("/runs/{id}", get(runs::card))
        .route("/runs/{id}/decline", post(runs::decline))
        .route("/folders/{id}", get(folders::card))
        .route("/folders/{id}/changes", get(folders::changes))
        .route("/folders/{id}/decline", post(folders::decline))
        .route("/folders/{id}/take-back", post(folders::take_back))
        .route("/visits/{id}", get(visits::card))
        .route("/visits/{id}/decline", post(visits::decline))
        .route("/visits/{id}/take-back", post(visits::take_back))
        .route("/deliveries/{id}", get(deliveries::card))
        .route("/deliveries/{id}/decline", post(deliveries::decline))
        .route("/deliveries/{id}/take-back", post(deliveries::take_back))
        .route("/machines", get(machines::list))
        .route("/machines/{id}", get(machines::show))
        .route("/machines/{id}/remove", post(machines::remove))
        .route("/machines/{id}/rules", get(machines::rules_page))
        .route("/loans/{id}/take-back", post(now::take_back))
        .route("/loans/{id}/retry", post(now::invite_retry))
        .route("/keys/new", get(keys::new_form))
        .route("/keys/{id}/replace", get(keys::replace_page))
        .route("/keys/{id}/folder", get(keys::move_page))
        .route(
            "/keys/{id}/deliveries",
            get(renewals::show).post(renewals::ask),
        )
        .route("/keys/{id}/destination", get(destination::edit_page))
        .route("/keys/destination/check", post(destination::check))
        .route("/shutdown", post(now::shut_down))
        .route("/keys", get(keys::list).post(keys::add))
        .route(
            "/identities",
            get(identities::list).post(identities::create),
        )
        .route("/identities/{id}", get(identities::show))
        .route("/identities/{id}/timeline", get(timeline::show))
        .route("/identities/{id}/copy", get(findings::copy))
        .route("/watcher", get(watcher::show))
        .route("/reviews/{id}", get(watcher::review))
        .route("/findings", get(findings::list))
        .route("/findings/{id}", get(findings::show))
        .route("/findings/{id}/seen", post(findings::seen))
        .route("/findings/expected/{id}/end", post(findings::end_expected))
        .route("/identities/{id}/ceiling", post(identities::lower))
        .route("/identities/{id}/pause", post(identities::pause))
        .route(
            "/identities/{id}/token/revoke",
            post(identities::revoke_token),
        )
}

/// Pages whose bodies may hold a machine's whole root rules, so they get a higher limit than [`crate::web::BODY_LIMIT`].
pub fn big_routes() -> Router<AppState> {
    Router::new().route("/machines/{id}/rules/check", post(machines::check))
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
    let waiting: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM requests WHERE state = 'pending')
              + (SELECT count(*) FROM root_requests WHERE state = 'pending')
              + (SELECT count(*) FROM folder_requests WHERE state = 'pending')
              + (SELECT count(*) FROM ssh_requests WHERE state = 'pending' AND visit_doc IS NOT NULL)
              + (SELECT count(*) FROM delivery_requests WHERE state = 'pending' AND renews IS NULL)
              + (SELECT count(DISTINCT json_extract(delivery_doc, '$.rule.key')) FROM delivery_requests
                  WHERE state = 'pending' AND renews IS NOT NULL)",
    )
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
    /// What the drift check or the audit match found.
    pub detail: Option<String>,
    /// What to call the detail.
    pub detail_label: &'static str,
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
            detail_label: "",
            action: Some(HaltAction {
                name: "lending.reopen",
                label: "Reopen lending with passkey",
            }),
        }),
        Ok(Some(Halt::RevocationsPending)) => Some(HaltView {
            text: "Take-backs are still waiting for the vault. Nothing new is lent until they finish.",
            detail: None,
            detail_label: "",
            action: None,
        }),
        Ok(Some(Halt::LogMismatch)) => Some(HaltView {
            text: "Keyholder's own event log is not the one it was, so nothing is lent or read. If you just restored an older backup, that is why: acknowledge it. If you did not, someone changed Keyholder's database: press “Shut it all down” and look at this machine.",
            detail: match app.store.pool().acquire().await {
                Ok(mut conn) => crate::anchor::state(&mut conn)
                    .await
                    .ok()
                    .and_then(|s| s.finding),
                Err(_) => None,
            },
            detail_label: "What did not match:",
            action: Some(HaltAction {
                name: "anchor.ack",
                label: "I looked into this: acknowledge with passkey",
            }),
        }),
        Ok(Some(Halt::StoreBehind)) => Some(HaltView {
            text: "This is an older copy of Keyholder's database, so nothing is lent and nothing can be approved. It may still trust AI tokens, passkeys, machines and a recovery code that were taken away since. If you put a backup back, run “docker exec -it keyholder keyholder restored” on Keyholder's machine. It ends every AI token, pauses every AI, and shows you the passkeys and machines to check. If you did not put a backup back, someone changed Keyholder's database: press “Shut it all down” and look at this machine.",
            detail: crate::restored::state(&app.store)
                .await
                .ok()
                .and_then(|s| s.finding),
            detail_label: "What did not match:",
            action: None,
        }),
        Ok(Some(Halt::StoreUnchecked)) => Some(HaltView {
            text: "Keyholder is checking that its database is not an older copy. Nothing is lent and nothing can be approved until that is done. If this stays for more than a minute, look at Keyholder's log.",
            detail: None,
            detail_label: "",
            action: None,
        }),
        Ok(Some(Halt::AuditMismatch)) => Some(HaltView {
            text: "The vault's own log does not match what you approved, so nothing is lent or read. If you can't explain it, someone may hold Keyholder's vault token: press “Shut it all down”, make a new vault token, replace the values of the keys named here, and add your alert channels again in Settings: the old token was the key to them. Halting alone does not lock out a stolen token.",
            detail: match crate::audit::open_findings(&app.store).await {
                Ok(open) => Some(crate::audit::describe(&open, app.cfg.utc_offset_minutes)),
                Err(e) => {
                    tracing::warn!(error = %e, "could not read the audit findings");
                    None
                }
            },
            detail_label: "What did not match:",
            action: Some(HaltAction {
                name: "audit.ack",
                label: "I looked into this: acknowledge with passkey",
            }),
        }),
        Ok(Some(Halt::VaultDrift)) => Some(HaltView {
            text: "The vault no longer matches the layout Keyholder expects, so nothing is lent or read. Someone may have changed a policy, the loan role, a mount or an audit device. Check the vault, put it back, then acknowledge. If the difference is still there, the next check halts lending again within a minute.",
            detail: crate::ops::drift_halt(&app.store)
                .await
                .ok()
                .flatten()
                .map(|d| d.summary),
            detail_label: "What differs:",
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

/// The standing warning while vault reads are not matched with approved loans.
pub async fn audit_unmatched(app: &AppState) -> AppResult<Option<String>> {
    if app.cfg.vault.is_none() {
        return Ok(None);
    }
    if app.cfg.audit_file.is_none() {
        return Ok(Some(
            "KEYHOLDER_VAULT_AUDIT_FILE is not set, so a key read behind Keyholder's back would go unnoticed. Let Keyholder read the vault's audit file; deploy/README.md says how.".into(),
        ));
    }
    let w = kh_lend::audit::watch(&mut *app.store.pool().acquire().await?).await?;
    Ok(match (w.problem, w.running_since) {
        (Some(p), _) => Some(format!(
            "Keyholder can't read the vault's audit file: {p}. A key read behind Keyholder's back would go unnoticed."
        )),
        (None, None) => Some(
            "Keyholder has not seen a token accessor in the vault's audit file yet. If this stays for more than a minute, set hmac_accessor = \"false\" on the audit device and restart the vault; deploy/README.md says how.".into(),
        ),
        (None, Some(_)) => None,
    })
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
