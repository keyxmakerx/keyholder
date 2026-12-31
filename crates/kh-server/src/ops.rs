//! Vault operations the server runs on a schedule (spec 4.7): the drift check and Raft snapshots.
//!
//! **Drift.** Every hour, and once at start, the read-only observer token compares the vault's policies, role,
//! mounts, audit devices and key entities with the layout decision 0001 defines. Any difference records a
//! `vault.drift` event, alerts, and sets `lending_state.drift_at`, which halts lending and reading until a person
//! acknowledges it with a passkey (`vault.drift_ack`). The next check sets it again if the difference is still
//! there, so an acknowledgement only sticks once the vault is back as it should be. The check waits while the
//! vault is sealed or away: the seal watcher speaks for those, and a check that could not look would halt for the
//! wrong reason.
//!
//! **Snapshots.** With a snapshot-only token, a Raft snapshot is written into the snapshot folder on a schedule
//! and old ones beyond the retention are removed, only after a good one. A failure records an event and alerts. A
//! snapshot that falls due while the vault is sealed or away waits until it is unsealed, for the same reason.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kh_vault::VaultClient;
use kh_vault::drift::DriftReport;
use kh_vault::health::SealState;
use kh_vault::layout::Layout;
use kh_vault::snapshot::SnapshotStore;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::events::{Actor, Store, StoreError, ev};

/// How often the drift check runs.
pub const DRIFT_EVERY: Duration = Duration::from_secs(3600);
/// How often the drift task wakes to see whether a check is due: after an acknowledgement, or when a check was
/// skipped because the vault was not ready.
pub const DRIFT_POLL: Duration = Duration::from_secs(30);
/// The longest summary kept on `lending_state`, in characters.
const SUMMARY_MAX: usize = 2000;
/// The most differences listed in one event.
const EVENT_ITEMS: usize = 20;

/// The halt the drift check set, as the screens show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftHalt {
    pub at_ms: i64,
    pub summary: String,
}

/// The drift halt, if one is set.
///
/// # Errors
///
/// A database error.
pub async fn drift_halt(store: &Store) -> Result<Option<DriftHalt>, sqlx::Error> {
    let row: Option<(Option<i64>, Option<String>)> =
        sqlx::query_as("SELECT drift_at, drift_summary FROM lending_state WHERE id = 1")
            .fetch_optional(store.pool())
            .await?;
    Ok(match row {
        Some((Some(at_ms), summary)) => Some(DriftHalt {
            at_ms,
            summary: summary.unwrap_or_default(),
        }),
        _ => None,
    })
}

/// The report as one line for `lending_state` and the alert: `what: detail; …`, cut at [`SUMMARY_MAX`].
#[must_use]
pub fn summary(report: &DriftReport) -> String {
    let mut s = report
        .drift
        .iter()
        .map(|d| format!("{}: {}", d.what, d.detail))
        .collect::<Vec<_>>()
        .join("; ");
    if s.chars().count() > SUMMARY_MAX {
        s = s.chars().take(SUMMARY_MAX - 1).collect();
        s.push('…');
    }
    if s.is_empty() {
        s.push_str("the layout differs");
    }
    s
}

/// What recording a report did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recorded {
    /// The vault matches. Any halt already set stays until a person acknowledges it.
    Clean,
    /// New drift, or drift that changed: halted, recorded and alerted.
    Halted,
    /// The same drift as the halt already set: nothing new.
    Unchanged,
}

/// Records a report: halts lending, writes `vault.drift` and returns [`Recorded::Halted`] when it shows drift
/// that is not already the standing halt. The caller alerts.
///
/// # Errors
///
/// A database error.
pub async fn record_drift(store: &Store, report: &DriftReport) -> Result<Recorded, StoreError> {
    if report.is_clean() {
        return Ok(Recorded::Clean);
    }
    let line = summary(report);
    let mut tx = store.begin_write().await?;
    let standing: Option<String> = sqlx::query_scalar(
        "SELECT drift_summary FROM lending_state WHERE id = 1 AND drift_at IS NOT NULL",
    )
    .fetch_optional(tx.conn())
    .await?
    .flatten();
    if standing.as_deref() == Some(line.as_str()) {
        return Ok(Recorded::Unchanged);
    }
    sqlx::query(
        "UPDATE lending_state SET drift_at = coalesce(drift_at, ?), drift_summary = ? WHERE id = 1",
    )
    .bind(kh_store::now_ms())
    .bind(&line)
    .execute(tx.conn())
    .await?;
    let items: Vec<Value> = report
        .drift
        .iter()
        .take(EVENT_ITEMS)
        .map(|d| json!({ "what": d.what, "detail": d.detail }))
        .collect();
    tx.append_event(ev(
        "vault.drift",
        Actor::System,
        None,
        json!({ "count": report.drift.len(), "drift": items, "already_halted": standing.is_some() }),
    ))
    .await?;
    tx.commit().await?;
    Ok(Recorded::Halted)
}

/// The drift check's moving parts.
#[derive(Debug)]
pub struct DriftCheck {
    pub observer: Arc<VaultClient>,
    pub store: Store,
    pub http: reqwest::Client,
    /// Opens the sealed alert channel URLs. `None` sends no alerts.
    pub alert_key: Option<Arc<crate::sealed::AlertKey>>,
    pub seal: watch::Receiver<SealState>,
    pub allow_weak_vault: bool,
    /// Where the vault writes its audit file, as the vault itself sees it.
    pub audit_file_in_vault: String,
}

impl DriftCheck {
    /// The expected layout, with the token mount's accessor as the vault reports it now.
    async fn layout(&self) -> Result<Layout, kh_vault::VaultError> {
        Ok(Layout {
            token_auth_accessor: self.observer.token_auth_accessor().await?,
            audit_devices: Layout::audit_devices_with(&self.audit_file_in_vault),
            allow_weak_vault: self.allow_weak_vault,
        })
    }

    /// One check, if the vault is unsealed. `None` when it was skipped.
    pub async fn run_once(&self) -> Option<Recorded> {
        if *self.seal.borrow() != SealState::Unsealed {
            return None;
        }
        // The accessor is read fresh: the loan policy names it, so a check against a stale one would cry wolf.
        // If it cannot be read, check_layout reports that same failure as drift.
        let layout = match self.layout().await {
            Ok(l) => l,
            Err(e) => Layout {
                token_auth_accessor: format!("(unreadable: {e})"),
                audit_devices: Layout::audit_devices_with(&self.audit_file_in_vault),
                allow_weak_vault: self.allow_weak_vault,
            },
        };
        let report = self.observer.check_layout(&layout).await;
        let recorded = match record_drift(&self.store, &report).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "could not record the drift check");
                return None;
            }
        };
        match recorded {
            Recorded::Clean => tracing::info!("drift check: the vault matches the expected layout"),
            Recorded::Unchanged => {
                tracing::warn!(
                    differences = report.drift.len(),
                    "drift check: the same drift is still there"
                );
            }
            Recorded::Halted => {
                tracing::warn!(
                    differences = report.drift.len(),
                    "drift check: the vault's layout changed; lending halted"
                );
                let message = format!(
                    "The vault no longer matches the layout Keyholder expects, so lending and reading are halted \
                     until you check the vault and acknowledge this on the Now page. What differs: {}",
                    summary(&report)
                );
                let (_, failed) = crate::alerts::notify_all(
                    self.store.pool(),
                    self.alert_key.as_deref(),
                    &self.http,
                    crate::alerts::Weight::Important,
                    "Keyholder: vault drift, lending halted",
                    &message,
                )
                .await;
                if failed > 0 {
                    tracing::warn!(failed, "some alert channels did not take the drift alert");
                }
            }
        }
        Some(recorded)
    }

    /// Runs a check at start (once the vault is unsealed), then every [`DRIFT_EVERY`], and again soon after a
    /// person acknowledges a halt, so an acknowledgement of drift that is still there does not stick for an hour.
    pub async fn run(self) {
        let mut last: Option<Instant> = None;
        let mut halted = false;
        loop {
            let due = last.is_none_or(|t| t.elapsed() >= DRIFT_EVERY);
            let acknowledged = halted && matches!(drift_halt(&self.store).await, Ok(None));
            if (due || acknowledged)
                && let Some(r) = self.run_once().await
            {
                last = Some(Instant::now());
                halted =
                    r != Recorded::Clean || matches!(drift_halt(&self.store).await, Ok(Some(_)));
            }
            tokio::time::sleep(DRIFT_POLL).await;
        }
    }
}

/// Starts the drift check in the background.
pub fn start_drift(check: DriftCheck) {
    tokio::spawn(check.run());
}

/// How often tokens are checked for expiring soon.
const TOKENS_EVERY: Duration = Duration::from_secs(3600);

/// Tells the owner about AI tokens that expire within a week, once each.
///
/// # Errors
///
/// A database error.
pub async fn warn_expiring_tokens(
    store: &Store,
    http: &reqwest::Client,
    alert_key: Option<&crate::sealed::AlertKey>,
    utc_offset_minutes: i32,
) -> Result<usize, kh_lend::LendError> {
    let soon = kh_lend::tokens::take_expiring(store, kh_store::now_ms()).await?;
    if !soon.is_empty() {
        let list = soon
            .iter()
            .map(|t| {
                let on = crate::screens::fmt::date(t.expires_ms, utc_offset_minutes);
                format!("{} on {on}", t.name)
            })
            .collect::<Vec<_>>()
            .join(", ");
        crate::alerts::notify_all(
            store.pool(),
            alert_key,
            http,
            crate::alerts::Weight::Routine,
            "Keyholder: an AI's token expires soon",
            &format!(
                "These AI identities stop working when their token expires: {list}. Replace the token on the \
                 identity's page if you still need it."
            ),
        )
        .await;
    }
    Ok(soon.len())
}

/// Starts the token expiry check in the background.
pub fn start_token_warnings(
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<crate::sealed::AlertKey>>,
    utc_offset_minutes: i32,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(TOKENS_EVERY);
        loop {
            tick.tick().await;
            if let Err(e) =
                warn_expiring_tokens(&store, &http, alert_key.as_deref(), utc_offset_minutes).await
            {
                tracing::warn!(error = %e, "could not check for tokens that expire soon");
            }
        }
    });
}

/// Starts scheduled snapshots in the background: each run records `vault.snapshot_taken` or, with an alert,
/// `vault.snapshot_failed`.
///
/// # Errors
///
/// The snapshot folder could not be opened.
pub fn start_snapshots(
    client: Arc<VaultClient>,
    cfg: &crate::config::Snapshots,
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<crate::sealed::AlertKey>>,
    seal: watch::Receiver<SealState>,
) -> anyhow::Result<()> {
    let folder = SnapshotStore::open(&cfg.dir, cfg.keep)?;
    let mut runs = kh_vault::snapshot::schedule_snapshots(client, folder, cfg.every, seal);
    tokio::spawn(async move {
        while let Some(run) = runs.recv().await {
            let (kind, data, alert) = match &run.result {
                Ok(f) => (
                    "vault.snapshot_taken",
                    json!({ "file": f.name, "bytes": f.bytes, "pruned": run.pruned.len() }),
                    None,
                ),
                Err(e) => (
                    "vault.snapshot_failed",
                    json!({ "error": e.to_string() }),
                    Some(format!(
                        "Keyholder could not take the scheduled vault snapshot, so the newest backup is older than \
                         planned. Older snapshots were kept. The error: {e}"
                    )),
                ),
            };
            if let Err(e) = store
                .append_event(ev(kind, Actor::System, None, data))
                .await
            {
                tracing::warn!(error = %e, kind, "could not record the snapshot");
            }
            match alert {
                None => tracing::info!(pruned = run.pruned.len(), "vault snapshot taken"),
                Some(message) => {
                    tracing::warn!(reason = %message, "vault snapshot failed");
                    let _ = crate::alerts::notify_all(
                        store.pool(),
                        alert_key.as_deref(),
                        &http,
                        crate::alerts::Weight::Important,
                        "Keyholder: vault snapshot failed",
                        &message,
                    )
                    .await;
                }
            }
        }
    });
    Ok(())
}
