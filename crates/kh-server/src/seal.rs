//! The seal watcher: what the vault's seal state means for the rest of Keyholder.
//!
//! [`kh_vault::health::watch_seal`] polls the vault. Each change it publishes becomes an event in the chain, an
//! alert when a person needs to act, and, on every move into [`SealState::Unsealed`], a call to `on_unseal` so the
//! lending core can retry the revocations it queued while the vault was away. The receiver this returns feeds the
//! lending backend and the Now page's banner.

use kh_vault::health::SealState;
#[cfg(doc)]
use kh_vault::health::watch_seal;
use serde_json::json;
use std::future::Future;
use std::pin::Pin;
use tokio::sync::watch;

use crate::events::{Actor, Store, ev};

/// What runs after the vault unseals, such as the lending core's sweep.
pub type OnUnseal = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// What one change of seal state leads to.
#[derive(Debug, PartialEq, Eq)]
pub struct Effects {
    /// The event kind to record.
    pub kind: &'static str,
    /// The alert to send, as title and message, if a person should hear about it.
    pub alert: Option<(&'static str, &'static str)>,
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
                "Keyholder: vault unsealed",
                "The vault is unsealed again and Keyholder can lend keys. Any take-backs that were waiting are \
                 being retried now.",
            )),
            unsealed: true,
        },
        SealState::Sealed => Effects {
            kind: "vault.sealed",
            alert: Some((
                "Keyholder: vault sealed",
                "The vault is sealed. Nothing can be lent or read until someone unseals it. If nobody here sealed \
                 it, find out who did before unsealing.",
            )),
            unsealed: false,
        },
        SealState::Uninitialized => Effects {
            kind: "vault.uninitialized",
            alert: Some((
                "Keyholder: vault not initialised",
                "The vault answers but has never been initialised, so Keyholder cannot lend anything. If it was \
                 initialised before, its storage may have been lost or replaced.",
            )),
            unsealed: false,
        },
        SealState::Unreachable => Effects {
            kind: "vault.unreachable",
            alert: Some((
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
    on_unseal: OnUnseal,
) -> anyhow::Result<()> {
    let http = crate::alerts::http_client()?;
    tokio::spawn(follow(rx, store, http, on_unseal));
    Ok(())
}

/// Acts on every change `rx` publishes until its sender stops. Public for tests, which drive `rx` by hand.
pub async fn follow(
    mut rx: watch::Receiver<SealState>,
    store: Store,
    http: reqwest::Client,
    on_unseal: OnUnseal,
) {
    let mut prev: Option<SealState> = None;
    // The receiver starts at Unreachable before the vault has answered, so wait for the first real answer. An
    // answer of Unreachable publishes nothing, because the value does not change: the first change after start
    // is the first state that is news.
    while rx.changed().await.is_ok() {
        let next = *rx.borrow_and_update();
        if prev == Some(next) {
            continue;
        }
        let fx = effects(prev, next);
        let from = prev.map_or("start", state_name);
        prev = Some(next);
        tracing::info!(from, to = state_name(next), "vault seal state changed");
        if let Err(e) = store
            .append_event(ev(fx.kind, Actor::System, None, json!({ "from": from })))
            .await
        {
            tracing::warn!(error = %e, kind = fx.kind, "could not record the vault's seal state");
        }
        if let Some((title, message)) = fx.alert {
            let (_, failed) = crate::alerts::notify_all(store.pool(), &http, title, message).await;
            if failed > 0 {
                tracing::warn!(
                    failed,
                    kind = fx.kind,
                    "some alert channels did not take the alert"
                );
            }
        }
        if fx.unsealed {
            on_unseal().await;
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

    #[test]
    fn only_a_ready_vault_has_no_banner() {
        assert!(banner(SealState::Unsealed).is_none());
        assert!(banner(SealState::Sealed).is_some());
        assert!(banner(SealState::Uninitialized).is_some());
        assert!(banner(SealState::Unreachable).is_some());
    }
}
