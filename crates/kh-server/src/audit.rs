//! The audit match's background task: follows the vault's audit file, hands what is new to the lending core
//! ([`kh_lend::audit`]) and alerts on what it finds.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kh_lend::{AuditFinding, AuditReport, LendError};
use kh_vault::auditlog::{Batch, Follower};

use crate::events::Store;
use crate::lending::Lending;

/// How often the audit file is looked at.
pub const POLL: Duration = Duration::from_secs(2);
/// How often the match runs when nothing new was read: it saves its place, and looks for loans the log lacks.
const IDLE: Duration = Duration::from_secs(10);
/// The most findings named at once on the page, in an alert and in what a passkey signs.
const NAMED: usize = 5;

/// Findings that wait for a person.
///
/// # Errors
///
/// A database error.
pub async fn open_findings(store: &Store) -> Result<Vec<AuditFinding>, sqlx::Error> {
    kh_lend::audit::open_findings(&mut *store.pool().acquire().await?).await
}

/// Findings in words, with their times: the newest [`NAMED`], and how many came before.
#[must_use]
pub fn describe(open: &[AuditFinding], utc_offset_minutes: i32) -> String {
    let skip = open.len().saturating_sub(NAMED);
    let mut parts: Vec<String> = open[skip..]
        .iter()
        .map(|f| {
            format!(
                "{} {}: {}",
                crate::screens::fmt::date(f.at_ms, utc_offset_minutes),
                crate::screens::fmt::clock(f.at_ms, utc_offset_minutes),
                f.what
            )
        })
        .collect();
    if skip > 0 {
        parts.insert(0, format!("{skip} earlier, in the event log."));
    }
    parts.join(" ")
}

/// The task's moving parts.
#[derive(Debug)]
pub struct AuditMatch {
    path: PathBuf,
    lending: Arc<dyn Lending>,
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<crate::sealed::AlertKey>>,
    /// `None` until the saved place is loaded, and after a failure, to go back to it.
    follower: Option<Follower>,
    matched: Option<Instant>,
    unreadable: bool,
}

impl AuditMatch {
    /// A match over the audit file at `path`.
    #[must_use]
    pub fn new(
        path: PathBuf,
        lending: Arc<dyn Lending>,
        store: Store,
        http: reqwest::Client,
        alert_key: Option<Arc<crate::sealed::AlertKey>>,
    ) -> Self {
        Self {
            path,
            lending,
            store,
            http,
            alert_key,
            follower: None,
            matched: None,
            unreadable: false,
        }
    }

    /// Reads what is new, matches it, and alerts on what does not match. Returns the report when the match ran.
    ///
    /// # Errors
    ///
    /// A database error. The next step reads again from the last saved place.
    pub async fn step(&mut self) -> Result<Option<AuditReport>, LendError> {
        let mut follower = match self.follower.take() {
            Some(f) => f,
            None => Follower::new(self.path.clone(), self.lending.audit_cursor().await?),
        };
        let polled = tokio::task::spawn_blocking(move || {
            let r = follower.poll();
            (follower, r)
        })
        .await;
        // A failure from here on leaves `follower` unset, so nothing read but not matched is skipped.
        let report = match polled {
            Ok((follower, Ok(batch))) => {
                if !self.due(&batch) {
                    self.follower = Some(follower);
                    return Ok(None);
                }
                let report = self.lending.match_audit(&batch).await?;
                self.follower = Some(follower);
                self.matched = Some(Instant::now());
                self.unreadable = false;
                report
            }
            Ok((_, Err(e))) => {
                if !self.unreadable {
                    tracing::warn!(error = %e, "could not read the vault's audit file");
                }
                self.unreadable = true;
                self.lending.audit_unreadable(&e.to_string()).await?
            }
            Err(e) => self.lending.audit_unreadable(&e.to_string()).await?,
        };
        self.alert(&report).await;
        Ok(Some(report))
    }

    fn due(&self, b: &Batch) -> bool {
        b.started
            || b.gap.is_some()
            || !b.entries.is_empty()
            // What shows that the vault's log can be checked at all may come only once on a quiet vault.
            || b.plain
            || b.hidden
            || self.unreadable
            || self.matched.is_none_or(|t| t.elapsed() >= IDLE)
    }

    async fn alert(&self, report: &AuditReport) {
        if let Some(why) = &report.gap {
            tracing::warn!(reason = %why, "part of the vault's audit log was not matched");
            self.send(
                "Keyholder: part of the vault's log was missed",
                &format!(
                    "Keyholder checks every read in the vault's audit log, and some of the log was gone before it \
                     was checked: {why}. Lending goes on. If nobody rotated or removed that file, look at the \
                     vault's host. deploy/README.md says how to rotate it."
                ),
            )
            .await;
        }
        if !report.findings.is_empty() {
            tracing::warn!(
                findings = report.findings.len(),
                "the vault's audit log does not match what was approved; lending halted"
            );
            let mut what: Vec<&str> = report
                .findings
                .iter()
                .take(NAMED)
                .map(String::as_str)
                .collect();
            let more = report.findings.len().saturating_sub(NAMED);
            let rest = format!("And {more} more.");
            if more > 0 {
                what.push(&rest);
            }
            self.send(
                "Keyholder: the vault did something you did not approve, lending halted",
                &format!(
                    "{} Lending is halted until you look into this and acknowledge it on the Now page. If you can't \
                     explain it, press \"Shut it all down\" and make a new vault token.",
                    what.join(" ")
                ),
            )
            .await;
        }
    }

    async fn send(&self, title: &str, message: &str) {
        let (_, failed) = crate::alerts::notify_all(
            self.store.pool(),
            self.alert_key.as_deref(),
            &self.http,
            crate::alerts::Weight::Important,
            title,
            message,
        )
        .await;
        if failed > 0 {
            tracing::warn!(failed, "some alert channels did not take the audit alert");
        }
    }
}

/// Starts the match in the background.
pub fn start(mut m: AuditMatch) {
    tokio::spawn(async move {
        loop {
            if let Err(e) = m.step().await {
                tracing::warn!(error = %e, "the audit match failed; it goes back to where it was");
            }
            tokio::time::sleep(POLL).await;
        }
    });
}
