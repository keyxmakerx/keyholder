//! The broker's way in (decision 0002): a Unix socket that only the broker's container shares.
//!
//! The kernel says which user is on the other end. Anyone but the broker's user is cut off before
//! a byte is read. Each connection carries one question and one answer.

use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use kh_core::desk::{self, Answer, Ask, Begin, Deliver, Refused};
use kh_core::id::{DeliveryId, IdentityId};
use kh_lend::{BrokerAsk, LendError};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::api::{ApiError, lend_error};
use crate::config::BrokerConfig;
use crate::events::{Actor, ev};
use crate::web::ratelimit::Who;
use crate::web::{AppState, client};

/// How long the broker may take to ask, and to take its answer.
const EXCHANGE_WITHIN: Duration = Duration::from_secs(10);
/// Questions answered at once. The broker carries 256 requests and asks about each every few
/// seconds.
const MAX_OPEN: usize = 512;
/// Requests on loans that are not the caller's, or don't exist, before that is worth an event.
const WRONG_LOANS: usize = 20;
const WRONG_LOAN_WINDOW: Duration = Duration::from_secs(600);

/// Opens the socket and answers the broker until the process ends.
///
/// # Errors
///
/// A socket that cannot be made, or something else already at its path.
pub fn start(app: AppState, cfg: &BrokerConfig) -> anyhow::Result<()> {
    let listener = bind(&cfg.socket)?;
    tracing::info!(socket = %cfg.socket.display(), broker_uid = cfg.uid, "listening for the broker");
    tokio::spawn(serve(app, listener, cfg.uid));
    Ok(())
}

pub(crate) fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    // A socket left by the last run is in the way. Anything else there is not ours to remove.
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => bail!("{} exists and is not a socket", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
    }
    let l = UnixListener::bind(path)
        .with_context(|| format!("cannot make the socket at {}", path.display()))?;
    // The other end runs as another user, so the mode lets anyone in the shared folder connect. The
    // user check in `serve` is what decides.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

async fn serve(app: AppState, listener: UnixListener, broker_uid: u32) {
    let open = Arc::new(Semaphore::new(MAX_OPEN));
    loop {
        // The semaphore is never closed, so this waits for a place and does not fail.
        let Ok(place) = Arc::clone(&open).acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::error!(error = %e, "the broker's socket failed to accept");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(c) if c.uid() == broker_uid => {}
            other => {
                let uid = other.map(|c| c.uid()).ok();
                tracing::warn!(uid, "something other than the broker opened its socket");
                continue;
            }
        }
        let app = app.clone();
        tokio::spawn(async move {
            let _place = place;
            if let Err(e) = exchange(&app, stream).await {
                tracing::warn!(error = %e, "an exchange with the broker failed");
            }
        });
    }
}

async fn exchange(app: &AppState, mut s: UnixStream) -> anyhow::Result<()> {
    let ask = tokio::time::timeout(EXCHANGE_WITHIN, async {
        let mut prefix = [0u8; 4];
        s.read_exact(&mut prefix).await?;
        let mut body = Zeroizing::new(vec![0u8; desk::message_len(prefix)?]);
        s.read_exact(&mut body).await?;
        anyhow::Ok(desk::decode::<Ask>(&body)?)
    })
    .await??;
    let answer = desk::encode(&answer(app, ask).await)?;
    tokio::time::timeout(EXCHANGE_WITHIN, s.write_all(&answer)).await??;
    Ok(())
}

async fn answer(app: &AppState, ask: Ask) -> Answer {
    let done = match ask {
        Ask::Begin(b) => begin(app, b).await,
        Ask::Finish(f) => match lending(app) {
            Ok(l) => l.broker_finish(f).await.map_err(lend_error),
            Err(e) => Err(e),
        }
        .map(|()| Answer::Done),
        Ask::Alive { use_id } => match lending(app) {
            Ok(l) => l.broker_alive(use_id).await.map_err(lend_error),
            Err(e) => Err(e),
        }
        .map(|alive| Answer::Alive { alive }),
        Ask::Deliver(d) => deliver(app, d).await,
    };
    done.unwrap_or_else(|e| Answer::Refused(refused(&e)))
}

fn lending(app: &AppState) -> Result<&Arc<dyn crate::lending::Lending>, ApiError> {
    app.lending
        .as_ref()
        .ok_or_else(|| ApiError::halted(kh_lend::Halt::VaultUnreachable))
}

async fn begin(app: &AppState, b: Begin) -> Result<Answer, ApiError> {
    let caller = client::caller(b.peer, &forwarded(&b.forwarded)?, &app.cfg.trusted_proxies);
    let identity = crate::api::identify(app, caller, Some(b.token.expose()), "broker").await?;
    let ask = BrokerAsk {
        loan: &b.loan,
        host: &b.host,
        method: &b.method,
        path: &b.path,
        query: b.query.as_deref(),
    };
    match lending(app)?.broker_begin(identity, ask).await {
        Ok(grant) => Ok(Answer::Go(Box::new(grant))),
        Err(e) => {
            if matches!(e, LendError::NoUsableLoan) {
                note_wrong_loan(app, identity, Who::token(caller.ip, b.token.expose())).await?;
            }
            Err(lend_error(e))
        }
    }
}

/// A machine fetches a delivery's value. Its token is checked and counted as on the main API.
async fn deliver(app: &AppState, d: Deliver) -> Result<Answer, ApiError> {
    let caller = client::caller(d.peer, &forwarded(&d.forwarded)?, &app.cfg.trusted_proxies);
    let host = crate::root::api::machine(app, caller, Some(d.token.expose()), "broker").await?;
    let id = DeliveryId::parse(&d.delivery).map_err(|_| lend_error(LendError::NotFound))?;
    lending(app)?
        .delivery_fetch(host, id)
        .await
        .map(|d| Answer::Deliver(Box::new(d)))
        .map_err(lend_error)
}

/// Writes an event when an AI keeps asking for loans that are not its own, once per [`WRONG_LOAN_WINDOW`]. What it asked
/// for is not stored: it could put anything there.
async fn note_wrong_loan(app: &AppState, identity: IdentityId, who: Who) -> Result<(), ApiError> {
    let l = &app.limiter;
    if l.allow("broker_wrong_loan", who, WRONG_LOANS - 1, WRONG_LOAN_WINDOW)
        || !l.allow("broker_wrong_loan_event", who, 1, WRONG_LOAN_WINDOW)
    {
        return Ok(());
    }
    app.store
        .append_event(ev(
            "broker.wrong_loans",
            Actor::Identity(identity),
            Some(identity.to_string()),
            json!({ "at_least": WRONG_LOANS, "within_secs": WRONG_LOAN_WINDOW.as_secs() }),
        ))
        .await
        .map_err(|e| lend_error(e.into()))?;
    Ok(())
}

/// The forwarding headers the broker saw, so that a token is bound to the same machine as on the
/// main API. One that does not read back is refused: left out, it would change who seems to call.
fn forwarded(pairs: &[(String, String)]) -> Result<HeaderMap, ApiError> {
    let mut out = HeaderMap::new();
    for (name, value) in pairs {
        let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse::<HeaderValue>())
        else {
            return Err(ApiError::bad("a forwarding header is malformed"));
        };
        out.append(name, value);
    }
    Ok(out)
}

fn refused(e: &ApiError) -> Refused {
    let (status, code, message) = e.parts();
    Refused {
        status: status.as_u16(),
        code: code.to_owned(),
        message: message.to_owned(),
    }
}
