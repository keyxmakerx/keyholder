//! The way in for `kh-watcher` (decision 0008): a Unix socket that only its container shares, as for the broker. It asks
//! for work, and never gets anything but the stricter copy.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kh_core::desk;
use kh_core::watch::wire::{Answer, Ask, Connect, MAX_MESSAGE, POLL_SECS, Trouble};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, oneshot};
use zeroize::Zeroizing;

use super::reviews::{self, Tell};
use crate::config::WatcherConfig;
use crate::web::AppState;
use crate::web::error::AppResult;

const EXCHANGE_WITHIN: Duration = Duration::from_secs(10);
const MAX_OPEN: usize = 8;
/// `kh-watcher` counts as running for this long after it asked.
const HERE_FOR: Duration = Duration::from_secs(POLL_SECS * 10);
/// How long it may take to try a new service.
const TRY_WITHIN: Duration = Duration::from_secs(55);
/// How often reviews are looked after.
const TICK: Duration = Duration::from_secs(20);

/// What the server knows of `kh-watcher`, and a service that waits for it with its key.
#[derive(Debug, Default)]
pub struct Watcher(Mutex<Inner>);

#[derive(Debug, Default)]
struct Inner {
    asked_at: Option<Instant>,
    offer: Option<Offer>,
}

#[derive(Debug)]
struct Offer {
    id: String,
    /// Gone once it was handed over, and the key with it.
    connect: Option<Connect>,
    result: Option<oneshot::Sender<Option<Trouble>>>,
}

/// Takes the offer back when the one who made it is done, or stops waiting.
#[derive(Debug)]
pub struct Offered<'a> {
    of: &'a Watcher,
    id: String,
}

impl Drop for Offered<'_> {
    fn drop(&mut self) {
        let mut inner = self.of.lock();
        if inner.offer.as_ref().is_some_and(|o| o.id == self.id) {
            inner.offer = None;
        }
    }
}

impl Watcher {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether it asked for work a moment ago.
    #[must_use]
    pub fn is_here(&self) -> bool {
        self.lock().asked_at.is_some_and(|t| t.elapsed() < HERE_FOR)
    }

    /// Hands a service to `kh-watcher`, and waits until it has tried it. Hold on to what this returns until the
    /// connection is in the database: until then `kh-watcher` would be told to forget it.
    ///
    /// # Errors
    ///
    /// Why it didn't work. `kh-watcher` keeps nothing then.
    pub async fn offer(&self, connect: Connect) -> Result<Offered<'_>, Trouble> {
        let id = connect.id.clone();
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.lock();
            // Someone else is at it.
            if inner.offer.is_some() {
                return Err(Trouble::Busy);
            }
            inner.offer = Some(Offer {
                id: id.clone(),
                connect: Some(connect),
                result: Some(tx),
            });
        }
        let offered = Offered { of: self, id };
        match tokio::time::timeout(TRY_WITHIN, rx).await {
            Ok(Ok(None)) => Ok(offered),
            Ok(Ok(Some(t))) => Err(t),
            _ => Err(Trouble::NotDone),
        }
    }

    fn here(&self) {
        self.lock().asked_at = Some(Instant::now());
    }

    fn take_offer(&self) -> Option<Connect> {
        self.lock().offer.as_mut()?.connect.take()
    }

    fn is_offered(&self, id: &str) -> bool {
        self.lock().offer.as_ref().is_some_and(|o| o.id == id)
    }

    fn tried(&self, id: &str, trouble: Option<Trouble>) {
        let result = self
            .lock()
            .offer
            .as_mut()
            .filter(|o| o.id == id)
            .and_then(|o| o.result.take());
        if let Some(r) = result {
            // Whoever asked may have stopped waiting.
            let _ = r.send(trouble);
        }
    }
}

/// Opens the socket, answers `kh-watcher`, and looks after the reviews.
///
/// # Errors
///
/// A socket that can't be made.
pub fn start(app: AppState, cfg: &WatcherConfig) -> anyhow::Result<()> {
    let listener = crate::desk::bind(&cfg.socket)?;
    tracing::info!(socket = %cfg.socket.display(), watcher_uid = cfg.uid, "listening for kh-watcher");
    tokio::spawn(serve(app.clone(), listener, cfg.uid));
    tokio::spawn(async move {
        loop {
            match reviews::tick(&app.store, kh_store::now_ms()).await {
                Ok(tell) => send(&app, tell),
                Err(e) => tracing::warn!(error = %e, "could not look after the reviews"),
            }
            tokio::time::sleep(TICK).await;
        }
    });
    Ok(())
}

fn send(app: &AppState, tell: Vec<Tell>) {
    for t in tell {
        let text = format!("{} See {}{}", t.text, app.origin, t.page);
        crate::alerts::notify_soon(app, t.weight, t.title, text);
    }
}

async fn serve(app: AppState, listener: UnixListener, uid: u32) {
    let open = Arc::new(Semaphore::new(MAX_OPEN));
    loop {
        let Ok(place) = Arc::clone(&open).acquire_owned().await else {
            return;
        };
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                tracing::error!(error = %e, "the watcher's socket failed to accept");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        match stream.peer_cred() {
            Ok(c) if c.uid() == uid => {}
            other => {
                let uid = other.map(|c| c.uid()).ok();
                tracing::warn!(uid, "something other than kh-watcher opened its socket");
                continue;
            }
        }
        let app = app.clone();
        tokio::spawn(async move {
            let _place = place;
            if let Err(e) = exchange(&app, stream).await {
                tracing::warn!(error = %e, "an exchange with kh-watcher failed");
            }
        });
    }
}

async fn exchange(app: &AppState, mut s: UnixStream) -> anyhow::Result<()> {
    let ask = tokio::time::timeout(EXCHANGE_WITHIN, async {
        let mut prefix = [0u8; 4];
        s.read_exact(&mut prefix).await?;
        let mut body = vec![0u8; desk::message_len_up_to(prefix, MAX_MESSAGE)?];
        s.read_exact(&mut body).await?;
        anyhow::Ok(desk::decode::<Ask>(&body)?)
    })
    .await??;
    let answer: Zeroizing<Vec<u8>> = desk::encode_up_to(&answer(app, ask).await?, MAX_MESSAGE)?;
    tokio::time::timeout(EXCHANGE_WITHIN, s.write_all(&answer)).await??;
    Ok(())
}

async fn answer(app: &AppState, ask: Ask) -> AppResult<Answer> {
    let now = kh_store::now_ms();
    match ask {
        Ask::Next {
            connection,
            working_on,
        } => {
            app.watcher.here();
            if let Some(c) = app.watcher.take_offer() {
                return Ok(Answer::Connect(Box::new(c)));
            }
            let service = reviews::service(app.store.pool()).await?;
            let Some(has) = connection else {
                if let Some(s) = service.filter(|s| s.lost_at.is_none()) {
                    lost(app, &s.id, now).await?;
                }
                return Ok(Answer::Nothing);
            };
            if service.is_none_or(|s| s.id != has) {
                // A new one that isn't in the database yet.
                return Ok(if app.watcher.is_offered(&has) {
                    Answer::Nothing
                } else {
                    Answer::Forget
                });
            }
            if working_on.is_some() {
                return Ok(Answer::Nothing);
            }
            send(app, reviews::drop_taken(&app.store, now).await?);
            Ok(reviews::take(&app.store, &has, now)
                .await?
                .map_or(Answer::Nothing, |r| Answer::Review(Box::new(r))))
        }
        Ask::Connected { id, trouble } => {
            app.watcher.tried(&id, trouble);
            Ok(Answer::Nothing)
        }
        Ask::Done { id, outcome } => {
            send(app, reviews::finish(&app.store, id, outcome, now).await?);
            Ok(Answer::Nothing)
        }
    }
}

/// `kh-watcher` runs, but has no key for the connected service: its volume is gone, or someone deleted it.
async fn lost(app: &AppState, id: &str, now: i64) -> AppResult<()> {
    let done = sqlx::query("UPDATE watch_services SET lost_at = ? WHERE id = ? AND ended_at IS NULL AND lost_at IS NULL")
        .bind(now)
        .bind(id)
        .execute(app.store.pool())
        .await?;
    if done.rows_affected() == 1 {
        send(
            app,
            vec![Tell {
                weight: crate::alerts::Weight::Routine,
                title: "Keyholder: the AI review has stopped",
                text: "The watcher has lost the key of the AI service, so nothing is reviewed. Connect it again. The \
                       fixed rules go on."
                    .to_owned(),
                page: "/watcher".to_owned(),
            }],
        );
    }
    Ok(())
}
