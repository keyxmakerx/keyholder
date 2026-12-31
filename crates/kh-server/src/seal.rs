//! The seal watcher: what the vault's seal state means for the rest of Keyholder.
//!
//! [`kh_vault::health::watch_seal`] polls the vault. Each change it publishes becomes an event in the chain, an
//! alert when a person needs to act (unreachable only after [`UNREACHABLE_GRACE`]), and, on every move into [`SealState::Unsealed`], a call to `on_unseal` so the
//! lending core can retry the revocations it queued while the vault was away. The receiver this returns feeds the
//! lending backend and the Now page's banner.

use kh_vault::health::SealState;
#[cfg(doc)]
use kh_vault::health::watch_seal;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

use crate::alerts::Weight;
use crate::events::{Actor, Store, ev};
use crate::sealed::AlertKey;

/// What runs after the vault unseals, such as the lending core's sweep.
pub type OnUnseal = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// What one change of seal state leads to.
#[derive(Debug, PartialEq, Eq)]
pub struct Effects {
    /// The event kind to record.
    pub kind: &'static str,
    /// The alert to send, as weight, title and message, if a person should hear about it.
    pub alert: Option<(Weight, &'static str, &'static str)>,
    /// Whether to run `on_unseal`.
    pub unsealed: bool,
}

/// The effects of moving from `prev` (`None` for the first answer after start) to `next`.
#[must_use]
pub fn effects(prev: Option<SealState>, next: SealState) -> Effects {
    let first = prev.is_none();
    match next {
        SealState::Unsealed => Effects {
            kind: "vault.unsealed",
            // A start that finds the vault ready is not news. A vault coming back is.
            alert: (!first).then_some((
                Weight::Routine,
                "Keyholder: vault unsealed",
                "The vault is unsealed again and Keyholder can lend keys. Any take-backs that were waiting are \
                 being retried now.",
            )),
            unsealed: true,
        },
        SealState::Sealed => Effects {
            kind: "vault.sealed",
            alert: Some((
                Weight::Important,
                "Keyholder: vault sealed",
                "The vault is sealed. Nothing can be lent, read or backed up until someone unseals it. A vault seals \
                 itself whenever it restarts. If it did not restart and nobody here sealed it, find out who did before unsealing.",
            )),
            unsealed: false,
        },
        SealState::Uninitialized => Effects {
            kind: "vault.uninitialized",
            alert: Some((
                Weight::Important,
                "Keyholder: vault not initialised",
                "The vault answers but has never been initialised, so Keyholder cannot lend anything. If it was \
                 initialised before, its storage may have been lost or replaced.",
            )),
            unsealed: false,
        },
        SealState::Unreachable => Effects {
            kind: "vault.unreachable",
            alert: Some((
                Weight::Important,
                "Keyholder: vault unreachable",
                "Keyholder cannot reach the vault, so nothing can be lent or read. Check that the vault is running \
                 and that Keyholder can reach it.",
            )),
            unsealed: false,
        },
    }
}

/// Acts on the changes `rx` publishes, in the background. `rx` comes from [`watch_seal`], which the lending
/// backend shares, so the vault is polled once. Only the server calls this: host commands build the lending core
/// too, and must not record seal events or send alerts.
///
/// # Errors
///
/// The alert HTTP client could not be built.
pub fn start(
    rx: watch::Receiver<SealState>,
    store: Store,
    alert_key: Option<Arc<AlertKey>>,
    on_unseal: OnUnseal,
) -> anyhow::Result<()> {
    let http = crate::alerts::http_client()?;
    tokio::spawn(follow(rx, store, http, alert_key, on_unseal));
    Ok(())
}

/// How long after an alert about a vault that is away a restart of Keyholder stays quiet about the same state.
pub const REMIND_AFTER: Duration = Duration::from_secs(24 * 3600);

/// How soon after the event a delivery must have been to count as that event's own alert. Only the last delivery of
/// each channel is kept, without what it was about: a later alert about something else must not count, and when it
/// has replaced the one that did, the next start alerts once more.
const DELIVERED_WITHIN: Duration = Duration::from_secs(60);

/// Whether a start that finds the vault in the state `kind` names has nothing new to say: that was already the last
/// state recorded, within [`REMIND_AFTER`], and the alert about it got through to some channel. Without this, a server
/// that keeps restarting beside a sealed vault sends the same alert every time.
///
/// # Errors
///
/// A database error.
pub async fn already_told(store: &Store, kind: &str) -> Result<bool, sqlx::Error> {
    let since = kh_store::now_ms()
        .saturating_sub(i64::try_from(REMIND_AFTER.as_millis()).unwrap_or(i64::MAX));
    sqlx::query_scalar(
        "SELECT EXISTS (
           SELECT 1 FROM events e
            WHERE e.kind = ?1 AND e.at_ms >= ?2 AND json_extract(e.data, '$.repeat') IS NULL
              AND NOT EXISTS (
                SELECT 1 FROM events o
                 WHERE o.kind IN ('vault.unsealed', 'vault.sealed', 'vault.uninitialized', 'vault.unreachable')
                   AND o.kind <> ?1 AND o.seq > e.seq)
              AND EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.ok = 1
                                                              AND d.at_ms BETWEEN e.at_ms AND e.at_ms + ?3))",
    )
    .bind(kind)
    .bind(since)
    .bind(i64::try_from(DELIVERED_WITHIN.as_millis()).unwrap_or(0))
    .fetch_one(store.pool())
    .await
}

/// How long the vault may be unreachable before that is news. A network blip shorter than this records nothing
/// and alerts nobody, so the alerts that do come, above all "sealed", are worth reading.
pub const UNREACHABLE_GRACE: Duration = Duration::from_secs(30);

/// Acts on every change `rx` publishes until its sender stops. Public for tests, which drive `rx` by hand.
/// `alert_key` opens the sealed channel URLs; without it no channel can be reached.
pub async fn follow(
    mut rx: watch::Receiver<SealState>,
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<AlertKey>>,
    on_unseal: OnUnseal,
) {
    let mut prev: Option<SealState> = None;
    // The receiver starts at Unreachable before the vault has answered. That value is judged like any other, so a
    // server that starts while the vault is down says so once the grace period is over.
    let mut first = Some(*rx.borrow_and_update());
    while let Some(next) = next_news(&mut rx, prev, UNREACHABLE_GRACE, first.take()).await {
        let mut fx = effects(prev, next);
        let mut data = json!({ "from": prev.map_or("start", state_name) });
        if prev.is_none() && fx.alert.is_some() {
            match already_told(&store, fx.kind).await {
                Ok(true) => {
                    fx.alert = None;
                    data["repeat"] = json!(true);
                }
                Ok(false) => {}
                // When in doubt, alert.
                Err(e) => {
                    tracing::warn!(error = %e, "could not look up the last alert about the vault");
                }
            }
        }
        let from = prev.map_or("start", state_name);
        prev = Some(next);
        tracing::info!(from, to = state_name(next), "vault seal state changed");
        if let Err(e) = store
            .append_event(ev(fx.kind, Actor::System, None, data))
            .await
        {
            tracing::warn!(error = %e, kind = fx.kind, "could not record the vault's seal state");
        }
        // Before the alerts: they wait on outside webhooks, and revocations must not queue behind a slow one.
        if fx.unsealed {
            on_unseal().await;
        }
        if let Some((weight, title, message)) = fx.alert {
            let (_, failed) = crate::alerts::notify_all(
                store.pool(),
                alert_key.as_deref(),
                &http,
                weight,
                title,
                message,
            )
            .await;
            if failed > 0 {
                tracing::warn!(
                    failed,
                    kind = fx.kind,
                    "some alert channels did not take the alert"
                );
            }
        }
    }
}

/// Waits for the next seal state that is news after `prev`, starting from `candidate` if given. Sealed and
/// uninitialised are news at once. Unreachable is news only once it has lasted `grace`; if the vault comes back to
/// `prev` first, that was a blip and is only logged. `None` once the sender has stopped.
pub async fn next_news(
    rx: &mut watch::Receiver<SealState>,
    prev: Option<SealState>,
    grace: Duration,
    mut candidate: Option<SealState>,
) -> Option<SealState> {
    loop {
        let state = match candidate.take() {
            Some(s) => s,
            None => {
                rx.changed().await.ok()?;
                *rx.borrow_and_update()
            }
        };
        if Some(state) == prev {
            continue;
        }
        if state != SealState::Unreachable {
            return Some(state);
        }
        match tokio::time::timeout(grace, rx.changed()).await {
            Err(_) => return Some(SealState::Unreachable),
            Ok(Err(_)) => return None,
            Ok(Ok(())) => {
                let next = *rx.borrow_and_update();
                if Some(next) == prev {
                    tracing::info!(
                        state = state_name(next),
                        "the vault was unreachable for a moment and is back"
                    );
                }
                candidate = Some(next);
            }
        }
    }
}

/// A stable name for logs and events.
#[must_use]
pub fn state_name(s: SealState) -> &'static str {
    match s {
        SealState::Unsealed => "unsealed",
        SealState::Sealed => "sealed",
        SealState::Uninitialized => "uninitialized",
        SealState::Unreachable => "unreachable",
    }
}

/// The Now page's banner for a seal state, or `None` when the vault is ready.
#[must_use]
pub fn banner(s: SealState) -> Option<&'static str> {
    match s {
        SealState::Unsealed => None,
        SealState::Sealed => Some(
            "The vault is sealed. Nothing can be lent or read until someone unseals it. Loans that were \
             taken back while it was sealed are revoked as soon as it opens.",
        ),
        SealState::Uninitialized => Some(
            "The vault has never been initialised, so nothing can be lent. Run the vault setup first.",
        ),
        SealState::Unreachable => Some(
            "Keyholder cannot reach the vault, so nothing can be lent or read. It keeps trying every few seconds.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_is_listed() {
        for s in [
            SealState::Unsealed,
            SealState::Sealed,
            SealState::Uninitialized,
            SealState::Unreachable,
        ] {
            for prev in [None, Some(SealState::Sealed)] {
                assert!(crate::events::KINDS.contains(&effects(prev, s).kind));
            }
        }
    }

    #[test]
    fn a_ready_start_is_quiet_and_a_return_is_not() {
        let start = effects(None, SealState::Unsealed);
        assert!(start.alert.is_none());
        assert!(start.unsealed, "a start drains what an earlier run queued");
        let back = effects(Some(SealState::Sealed), SealState::Unsealed);
        assert!(back.alert.is_some());
        assert!(back.unsealed);
    }

    #[test]
    fn trouble_always_alerts_and_never_drains() {
        for s in [
            SealState::Sealed,
            SealState::Uninitialized,
            SealState::Unreachable,
        ] {
            for prev in [None, Some(SealState::Unsealed)] {
                let fx = effects(prev, s);
                assert!(fx.alert.is_some(), "{s:?}");
                assert!(!fx.unsealed, "{s:?}");
            }
        }
    }

    const GRACE: Duration = UNREACHABLE_GRACE;

    #[tokio::test(start_paused = true)]
    async fn a_start_while_the_vault_is_down_is_news_after_the_grace() {
        let (_tx, mut rx) = watch::channel(SealState::Unreachable);
        let t0 = tokio::time::Instant::now();
        let got = next_news(&mut rx, None, GRACE, Some(SealState::Unreachable)).await;
        assert_eq!(got, Some(SealState::Unreachable));
        assert!(t0.elapsed() >= GRACE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_start_that_reaches_the_vault_within_the_grace_is_a_quiet_start() {
        let (tx, mut rx) = watch::channel(SealState::Unreachable);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            tx.send_replace(SealState::Unsealed);
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let got = next_news(&mut rx, None, GRACE, Some(SealState::Unreachable)).await;
        assert_eq!(got, Some(SealState::Unsealed));
    }

    #[tokio::test(start_paused = true)]
    async fn a_blip_under_the_grace_is_not_news() {
        let (tx, mut rx) = watch::channel(SealState::Unsealed);
        let t0 = tokio::time::Instant::now();
        tokio::spawn(async move {
            tx.send_replace(SealState::Unreachable);
            tokio::time::sleep(Duration::from_secs(10)).await;
            tx.send_replace(SealState::Unsealed);
            tokio::time::sleep(Duration::from_secs(90)).await;
            tx.send_replace(SealState::Sealed);
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        // The blip passes without a word; the next news is the seal 100 s in.
        let got = next_news(&mut rx, Some(SealState::Unsealed), GRACE, None).await;
        assert_eq!(got, Some(SealState::Sealed));
        assert!(t0.elapsed() >= Duration::from_secs(100));
    }

    #[tokio::test(start_paused = true)]
    async fn down_for_longer_than_the_grace_is_news() {
        let (tx, mut rx) = watch::channel(SealState::Unsealed);
        let t0 = tokio::time::Instant::now();
        tokio::spawn(async move {
            tx.send_replace(SealState::Unreachable);
            tokio::time::sleep(Duration::from_secs(3600)).await;
        });
        let got = next_news(&mut rx, Some(SealState::Unsealed), GRACE, None).await;
        assert_eq!(got, Some(SealState::Unreachable));
        let waited = t0.elapsed();
        assert!(
            waited >= GRACE && waited < GRACE + Duration::from_secs(1),
            "{waited:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn sealed_is_news_at_once() {
        let (tx, mut rx) = watch::channel(SealState::Unsealed);
        let t0 = tokio::time::Instant::now();
        tx.send_replace(SealState::Sealed);
        let got = next_news(&mut rx, Some(SealState::Unsealed), GRACE, None).await;
        assert_eq!(got, Some(SealState::Sealed));
        assert!(t0.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn only_a_ready_vault_has_no_banner() {
        assert!(banner(SealState::Unsealed).is_none());
        assert!(banner(SealState::Sealed).is_some());
        assert!(banner(SealState::Uninitialized).is_some());
        assert!(banner(SealState::Unreachable).is_some());
    }
}
