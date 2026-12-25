//! Root requests: asking to run something as root on a machine, deciding, starting and recording the result.
//! Decision 0003.
//!
//! The helper on the machine writes the run document. Keyholder checks it against the newest policy before a person
//! sees it, stores it unchanged, and never runs anything itself. The helper checks everything again, including the
//! owner's signature, so a mistake here can hide or delay a run but not start one.
//!
//! No vault is involved: a sealed vault doesn't stop root requests, "Shut it all down" does.

use kh_core::event::Actor;
use kh_core::id::{HostId, IdentityId, PersonId, RootRunId};
use kh_core::root::policy::{Section, is_account, is_slug};
use kh_core::root::run::{RunDoc, RunError};
use kh_core::root::shown::check_file;
use kh_core::text::{AiText, TextField};
use kh_store::{StoreError, WriteTx};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use std::collections::BTreeMap;
use std::time::Duration;

use crate::delivery::recall_deliveries;
use crate::error::{Halt, LendError};
use crate::folder::{Whose, recall};
use crate::requests::{decline_brake, flooded};
use crate::visit::recall_visits;
use crate::{Backend, FLOOD_PAUSE, Lender, event, identity_row, pause_identity_in};

/// The step-up that approves one run.
pub const ROOT_APPROVE_ACTION: &str = "root.approve";
/// How long a root request waits for a person, and an approval for its run, counted from the request.
pub const ROOT_TTL_MS: i64 = 15 * 60 * 1000;
/// How long after its timeout a run may stay silent before its result counts as unknown.
const SILENCE_MS: i64 = 10 * 60 * 1000;

/// What a helper sends when an agent asks for something.
#[derive(Debug, Clone)]
pub struct RootAsk {
    /// The run document, byte for byte as the helper wrote it.
    pub run_doc: String,
    /// Why, in the agent's words.
    pub reason: String,
    /// The contents of the input files, by name.
    pub files: BTreeMap<String, String>,
}

/// What a helper sends when it refused an agent itself.
#[derive(Debug, Clone)]
pub struct RootRefusal {
    /// The run's id.
    pub id: RootRunId,
    /// The calling account.
    pub account: String,
    /// The task, or `one-off`.
    pub task: String,
    /// Why the agent asked, in its words.
    pub reason: String,
    /// The rule it broke, such as `path_ai_can_change`.
    pub rule: String,
}

/// Where a root request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootState {
    /// Waiting for a person.
    Pending,
    /// A person approved it.
    Approved,
    /// A person said no.
    Declined,
    /// The policy said no.
    Refused,
    /// The agent took it back.
    Cancelled,
    /// Nobody answered in time, or everything was stopped.
    Expired,
}

impl RootState {
    /// Its stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Declined => "declined",
            Self::Refused => "refused",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Approved,
            Self::Declined,
            Self::Refused,
            Self::Cancelled,
            Self::Expired,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

/// A root request. It holds no file contents.
#[derive(Debug, Clone)]
pub struct RootView {
    /// Its id.
    pub id: RootRunId,
    /// The machine.
    pub host: HostId,
    /// Whose request.
    pub identity: IdentityId,
    /// The run document, unless the helper refused before writing one.
    pub run_doc: Option<String>,
    /// Why, in the agent's words.
    pub reason: String,
    /// Where it stands.
    pub state: RootState,
    /// When it was made, in Unix milliseconds.
    pub created_ms: i64,
    /// The signed proof, once approved.
    pub proof_id: Option<String>,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootOutcome {
    /// It ended by itself with this code.
    Exited(u8),
    /// Something killed it.
    Killed,
    /// It ran out of time and was ended.
    TimedOut,
    /// The helper found something changed and didn't start it.
    NotStarted,
}

impl RootOutcome {
    const fn parts(self) -> (&'static str, Option<u8>) {
        match self {
            Self::Exited(c) => ("exited", Some(c)),
            Self::Killed => ("killed", None),
            Self::TimedOut => ("timed_out", None),
            Self::NotStarted => ("not_started", None),
        }
    }
}

/// A finished run. The output itself stays on the machine.
#[derive(Debug, Clone, Copy)]
pub struct RootResult {
    /// How it ended.
    pub outcome: RootOutcome,
    /// How long it ran.
    pub duration_ms: u32,
    /// How many bytes it printed.
    pub output_bytes: u32,
    /// SHA-256 of what it printed.
    pub output_sha256: [u8; 32],
}

pub(crate) fn corrupt(what: &'static str) -> LendError {
    LendError::Store(StoreError::Corrupt(what))
}

/// The newest signed section for a machine. A machine the owner never gave one allows nothing.
///
/// # Errors
///
/// A database error, or a stored section that no longer reads.
pub async fn newest_section(
    conn: &mut SqliteConnection,
    host: HostId,
) -> Result<Section, LendError> {
    let text: Option<String> = sqlx::query_scalar(
        "SELECT section FROM root_policy_sections WHERE host_id = ? AND serial = (SELECT max(serial) FROM root_policies)",
    )
    .bind(host.to_string())
    .fetch_optional(conn)
    .await?;
    match text {
        None => Ok(Section::empty(host)),
        Some(t) => Section::parse(&t).map_err(|_| corrupt("root policy section")),
    }
}

/// One root request.
///
/// # Errors
///
/// A database error.
pub async fn root_request(
    conn: &mut SqliteConnection,
    id: RootRunId,
) -> Result<Option<RootView>, LendError> {
    let row = sqlx::query(
        "SELECT host_id, identity_id, run_doc, reason, state, created_at, proof_id FROM root_requests WHERE id = ?",
    )
    .bind(id.to_string())
    .fetch_optional(conn)
    .await?;
    let Some(r) = row else { return Ok(None) };
    Ok(Some(RootView {
        id,
        host: HostId::parse(&r.try_get::<String, _>("host_id")?).map_err(|_| corrupt("host id"))?,
        identity: IdentityId::parse(&r.try_get::<String, _>("identity_id")?)
            .map_err(|_| corrupt("identity id"))?,
        run_doc: r.try_get("run_doc")?,
        reason: r.try_get("reason")?,
        state: RootState::parse(&r.try_get::<String, _>("state")?)
            .ok_or_else(|| corrupt("root request state"))?,
        created_ms: r.try_get("created_at")?,
        proof_id: r.try_get("proof_id")?,
    }))
}

/// Ends every waiting root request of one identity, or of all, with an event for each, and asks for its folders back
/// its visits to end, and the values delivered for it to be removed.
/// Returns how many root requests.
///
/// # Errors
///
/// A database error.
pub async fn end_root_requests(
    tx: &mut WriteTx,
    identity: Option<IdentityId>,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<u32, LendError> {
    let who = identity.map(|i| i.to_string());
    let ids: Vec<String> = sqlx::query_scalar(
        "UPDATE root_requests SET state = 'expired', decided_at = max(created_at, ?)
         WHERE state = 'pending' AND (? IS NULL OR identity_id = ?) RETURNING id",
    )
    .bind(now)
    .bind(&who)
    .bind(&who)
    .fetch_all(tx.conn())
    .await?;
    for id in &ids {
        tx.append_event(event("root.expired", by).subject(id).with("why", why))
            .await?;
    }
    let whose = Whose {
        identity,
        ..Whose::default()
    };
    recall(tx, whose, by, why, now).await?;
    recall_visits(tx, whose, by, why, now).await?;
    recall_deliveries(tx, whose, by, why, now).await?;
    Ok(u32::try_from(ids.len()).unwrap_or(u32::MAX))
}

/// Ends every waiting root request of a machine that was removed, asks for the folders there back,
/// ends the visits, and asks for the delivered values to be removed.
///
/// # Errors
///
/// A database error.
pub async fn end_host_requests(
    tx: &mut WriteTx,
    host: HostId,
    by: Actor,
    now: i64,
) -> Result<(), LendError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "UPDATE root_requests SET state = 'expired', decided_at = max(created_at, ?)
         WHERE state = 'pending' AND host_id = ? RETURNING id",
    )
    .bind(now)
    .bind(host.to_string())
    .fetch_all(tx.conn())
    .await?;
    for id in &ids {
        tx.append_event(
            event("root.expired", by)
                .subject(id)
                .with("why", "the machine was removed"),
        )
        .await?;
    }
    let whose = Whose {
        host: Some(host),
        ..Whose::default()
    };
    let why = "the machine was removed";
    recall(tx, whose, by, why, now).await?;
    recall_visits(tx, whose, by, why, now).await?;
    recall_deliveries(tx, whose, by, why, now).await
}

/// Refuses while everything is shut down, or while the vault's log shows a use of Keyholder's keys that nobody
/// approved: then someone may be inside Keyholder. A sealed vault matters only after a start, until Keyholder could
/// compare its database with the vault's note: an older copy may still trust what was taken away since.
pub(crate) async fn not_stopped(conn: &mut SqliteConnection) -> Result<(), LendError> {
    let store = crate::store_state(&mut *conn).await?;
    if store.behind {
        return Err(LendError::Halted(Halt::StoreBehind));
    }
    let shut: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM lending_state WHERE shut_down_at IS NOT NULL)",
    )
    .fetch_one(&mut *conn)
    .await?;
    if shut {
        return Err(LendError::Halted(Halt::ShutDown));
    }
    // Without a log that can be trusted, nobody can say what was run.
    let log: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM anchor_state WHERE halted_at IS NOT NULL)",
    )
    .fetch_one(&mut *conn)
    .await?;
    if log {
        return Err(LendError::Halted(Halt::LogMismatch));
    }
    if crate::audit::halted_by_finding(conn).await? {
        return Err(LendError::Halted(Halt::AuditMismatch));
    }
    if store.waiting {
        return Err(LendError::Halted(Halt::StoreUnchecked));
    }
    Ok(())
}

/// Checks that the files that came along are the ones the document names.
fn check_files(doc: &RunDoc, files: &BTreeMap<String, String>) -> Result<(), LendError> {
    const BAD: LendError = LendError::BadInput("the input files don't match the run document");
    if doc.files.len() != files.len() {
        return Err(BAD);
    }
    for (name, contents) in files {
        let fact = doc.files.get(name).ok_or(BAD)?;
        let sha = Sha256::digest(contents.as_bytes());
        if fact.size != contents.len() as u64 || fact.sha256 != hex(&sha) {
            return Err(BAD);
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A new row, waiting or refused.
struct NewRoot<'a> {
    id: RootRunId,
    host: HostId,
    identity: IdentityId,
    account: &'a str,
    task: &'a str,
    run_doc: Option<&'a str>,
    reason: AiText,
    /// The rule it broke and the words for the agent.
    refused: Option<(String, String)>,
}

impl<B: Backend> Lender<B> {
    /// Takes a request from a machine's helper. The caller has checked the machine's token, so `host` is certain;
    /// everything else is only as true as that machine is.
    ///
    /// # Errors
    ///
    /// [`LendError::RootRefused`] when the policy refuses it; [`LendError::IdentityPaused`];
    /// [`LendError::Halted`] after "Shut it all down"; text and input errors.
    pub async fn root_ask(&self, host: HostId, ask: RootAsk) -> Result<RootView, LendError> {
        let doc = RunDoc::parse(&ask.run_doc)
            .map_err(|_| LendError::BadInput("the run document is not in the expected form"))?;
        if doc.host != host {
            return Err(LendError::BadInput(
                "the run document is for another machine",
            ));
        }
        let reason = AiText::new(TextField::Reason, &ask.reason)?;
        check_files(&doc, &ask.files)?;

        let mut tx = self.store().begin_write().await?;
        let section = newest_section(tx.conn(), host).await?;
        // An older or newer policy at the machine may mean something else by the same task.
        let mut verdict = if doc.serial == section.serial {
            doc.check(&section)
        } else {
            Err(RunError::Mismatch)
        };
        if verdict.is_ok() {
            verdict = ask.files.values().try_for_each(|c| {
                check_file(c.as_bytes())
                    .map(|_| ())
                    .map_err(RunError::Shown)
            });
        }
        let row = NewRoot {
            id: doc.id,
            host,
            identity: doc.identity,
            account: &doc.account,
            task: &doc.task,
            run_doc: Some(&ask.run_doc),
            reason,
            refused: verdict.err().map(|e| (e.rule().to_owned(), e.to_string())),
        };
        self.store_root(tx, &section, row, &ask.files).await
    }

    /// Records a request that the helper refused before it could write a document, so the owner sees it and the
    /// brakes count it. Always answers with an error, for the agent.
    ///
    /// # Errors
    ///
    /// As [`Lender::root_ask`].
    pub async fn root_refused(&self, host: HostId, r: RootRefusal) -> Result<RootView, LendError> {
        let known = (1..=64).contains(&r.rule.len())
            && r.rule
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
        if !known {
            return Err(LendError::BadInput("that is not a rule"));
        }
        let reason = AiText::new(TextField::Reason, &r.reason)?;
        let mut tx = self.store().begin_write().await?;
        let section = newest_section(tx.conn(), host).await?;
        let identity = section
            .accounts
            .get(&r.account)
            .map(|g| g.identity)
            .ok_or(LendError::NotFound)?;
        let row = NewRoot {
            id: r.id,
            host,
            identity,
            account: &r.account,
            task: &r.task,
            run_doc: None,
            reason,
            refused: Some((r.rule.clone(), "the machine's helper refused this".into())),
        };
        self.store_root(tx, &section, row, &BTreeMap::new()).await
    }

    async fn store_root(
        &self,
        mut tx: WriteTx,
        section: &Section,
        row: NewRoot<'_>,
        files: &BTreeMap<String, String>,
    ) -> Result<RootView, LendError> {
        let now = self.now();
        if !is_account(row.account) || !is_slug(row.task) {
            return Err(LendError::BadInput("the account or task name is not valid"));
        }
        // A machine speaks only for the identities the owner gave it. Otherwise one hacked machine could get any
        // identity paused. Nothing is stored, so nothing is counted.
        let theirs = section
            .accounts
            .get(row.account)
            .is_some_and(|g| g.identity == row.identity);
        if !theirs {
            return Err(LendError::RootRefused {
                rule: RunError::Account.rule().to_owned(),
                why: RunError::Account.to_string(),
                request: None,
            });
        }
        let who = identity_row(tx.conn(), row.identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(tx.conn()).await?;
        if root_request(tx.conn(), row.id).await?.is_some() {
            return Err(LendError::BadInput("that run was already asked for"));
        }

        let flood = flooded(tx.conn(), row.identity, who.brake_from, self.config(), now).await?;
        let refused = row.refused.or_else(|| {
            flood.then(|| {
                (
                    "flood_brake".to_owned(),
                    "too many requests in a short time".to_owned(),
                )
            })
        });
        let rule = refused.as_ref().map(|(r, _)| r.as_str());
        let alarm = rule == Some("alarm");
        sqlx::query(
            "INSERT INTO root_requests
               (id, host_id, identity_id, account, task, run_doc, reason, state, created_at, decided_at, refusal_rule)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(row.id.to_string())
        .bind(row.host.to_string())
        .bind(row.identity.to_string())
        .bind(row.account)
        .bind(row.task)
        .bind(row.run_doc)
        .bind(row.reason.as_str())
        .bind(if rule.is_some() { "refused" } else { "pending" })
        .bind(now)
        .bind(rule.map(|_| now))
        .bind(rule)
        .execute(tx.conn())
        .await?;
        if rule.is_none() {
            for (name, contents) in files {
                sqlx::query("INSERT INTO root_request_files (request_id, name, contents, sha256) VALUES (?, ?, ?, ?)")
                    .bind(row.id.to_string())
                    .bind(name)
                    .bind(contents)
                    .bind(hex(&Sha256::digest(contents.as_bytes())))
                    .execute(tx.conn())
                    .await?;
            }
        }
        let mut ev = event(
            match rule {
                None => "root.requested",
                Some(_) if alarm => "root.alarm",
                Some(_) => "root.refused",
            },
            Actor::Identity(row.identity),
        )
        .subject(row.id)
        .with("host", row.host.to_string())
        .with("account", row.account)
        .with("task", row.task);
        if let Some(doc) = row.run_doc {
            ev = ev.with("run_sha256", hex(&Sha256::digest(doc.as_bytes())));
        }
        if let Some(r) = rule {
            ev = ev.with("rule", r);
        }
        tx.append_event(ev).await?;

        let mut paused = None;
        if flood {
            paused = Some(FLOOD_PAUSE);
        } else if alarm
            && decline_brake(tx.conn(), row.identity, who.brake_from, self.config()).await?
        {
            paused = Some(crate::DECLINE_PAUSE);
        }
        if let Some(why) = paused {
            pause_identity_in(&mut tx, row.identity, Actor::System, why, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        if let Some(why) = paused {
            return Err(LendError::IdentityPaused {
                at_ms: now,
                reason: why.into(),
            });
        }
        if let Some((rule, why)) = refused {
            return Err(LendError::RootRefused {
                rule,
                why,
                request: Some(row.id),
            });
        }
        self.root_get(row.host, row.id).await
    }

    /// A root request, if `host` made it.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another machine's request or none.
    pub async fn root_get(&self, host: HostId, id: RootRunId) -> Result<RootView, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        root_request(&mut conn, id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)
    }

    /// Waits up to `wait`, 30 seconds at most, for a request to be decided.
    ///
    /// # Errors
    ///
    /// As [`Lender::root_get`].
    pub async fn root_wait(
        &self,
        host: HostId,
        id: RootRunId,
        wait: Duration,
    ) -> Result<RootView, LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.root_get(host, id).await?;
            if r.state != RootState::Pending
                || tokio::time::timeout_at(deadline, notified).await.is_err()
            {
                return if r.state == RootState::Pending {
                    self.root_get(host, id).await
                } else {
                    Ok(r)
                };
            }
        }
    }

    /// The agent gave up waiting. Works while paused or shut down.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn root_cancel(&self, host: HostId, id: RootRunId) -> Result<RootView, LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        if r.host != host {
            return Err(LendError::NotFound);
        }
        decide(&mut tx, id, "cancelled", None, None, self.now()).await?;
        tx.append_event(event("root.cancelled", Actor::Identity(r.identity)).subject(id))
            .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        self.root_get(host, id).await
    }

    /// A person says no. Needs no step-up. Counts towards the decline brake, together with key requests.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn root_decline(&self, id: RootRunId, by: PersonId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        decide(&mut tx, id, "declined", Some(by), None, now).await?;
        tx.append_event(
            event("root.declined", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string()),
        )
        .await?;
        let who = identity_row(tx.conn(), r.identity).await?;
        if decline_brake(tx.conn(), r.identity, who.brake_from, self.config()).await? {
            pause_identity_in(
                &mut tx,
                r.identity,
                Actor::System,
                crate::DECLINE_PAUSE,
                now,
            )
            .await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// What a person is about to approve: the request, if it can be approved now. The step-up builds its terms from
    /// this, and checks it again when the signature arrives.
    ///
    /// # Errors
    ///
    /// [`LendError::RequestDecided`] when it was decided or is over 15 minutes old; [`LendError::IdentityPaused`];
    /// [`LendError::Halted`]; [`LendError::TermsChanged`] when a newer policy was signed since.
    pub async fn root_approvable(
        &self,
        conn: &mut SqliteConnection,
        id: RootRunId,
    ) -> Result<(RootView, RunDoc), LendError> {
        let r = pending(conn, id).await?;
        if self.now() - r.created_ms >= ROOT_TTL_MS {
            return Err(LendError::RequestDecided);
        }
        if let Some(p) = identity_row(conn, r.identity).await?.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(conn).await?;
        let doc = r
            .run_doc
            .as_deref()
            .and_then(|t| RunDoc::parse(t).ok())
            .ok_or_else(|| corrupt("run document"))?;
        let section = newest_section(conn, r.host).await?;
        if section.serial != doc.serial || doc.check(&section).is_err() {
            return Err(LendError::TermsChanged);
        }
        Ok((r, doc))
    }

    /// Approves a run inside the step-up's transaction. Call [`Lender::root_decided`] once it is committed.
    ///
    /// # Errors
    ///
    /// As [`Lender::root_approvable`], and [`LendError::TermsChanged`] if the proof is not for this request.
    pub async fn root_approve_in(
        &self,
        tx: &mut WriteTx,
        id: RootRunId,
        by: PersonId,
        proof_id: &str,
    ) -> Result<(), LendError> {
        let (r, _) = self.root_approvable(tx.conn(), id).await?;
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM step_up_proofs WHERE id = ? AND action = ? AND subject = ? AND person_id = ?)",
        )
        .bind(proof_id)
        .bind(ROOT_APPROVE_ACTION)
        .bind(id.to_string())
        .bind(by.to_string())
        .fetch_one(tx.conn())
        .await?;
        if !proven {
            return Err(LendError::TermsChanged);
        }
        decide(tx, id, "approved", Some(by), Some(proof_id), self.now()).await?;
        tx.append_event(
            event("root.approved", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string())
                .with("proof", proof_id),
        )
        .await?;
        Ok(())
    }

    /// Wakes the helpers that wait for a decision.
    pub fn root_decided(&self) {
        self.inner.decided.notify_waiters();
    }

    /// Records that a run is about to start. The helper starts nothing unless this succeeds.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::IdentityPaused`]; [`LendError::Halted`];
    /// [`LendError::RequestDecided`] when it isn't approved, is over 15 minutes old or has already started;
    /// [`LendError::NotRecorded`]. Only the last one may pass by itself.
    pub async fn root_start(&self, host: HostId, id: RootRunId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = root_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        if let Some(p) = identity_row(tx.conn(), r.identity).await?.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(tx.conn()).await?;
        let started: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM root_runs WHERE request_id = ?)")
                .bind(id.to_string())
                .fetch_one(tx.conn())
                .await?;
        if started || r.state != RootState::Approved || now - r.created_ms > ROOT_TTL_MS {
            return Err(LendError::RequestDecided);
        }
        if !matches!(
            crate::recorded(tx.conn(), host, now).await?,
            crate::Recorded::Yes { .. }
        ) {
            return Err(LendError::NotRecorded);
        }
        sqlx::query("INSERT INTO root_runs (request_id, started_at) VALUES (?, ?)")
            .bind(id.to_string())
            .bind(now)
            .execute(tx.conn())
            .await?;
        tx.append_event(
            event("root.started", Actor::Identity(r.identity))
                .subject(id)
                .with("host", host.to_string()),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records how a run ended. Works while paused or shut down. Sending the same report twice is fine.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when `host` started no such run; [`LendError::RequestDecided`] when it already has
    /// another result.
    pub async fn root_finish(
        &self,
        host: HostId,
        id: RootRunId,
        result: RootResult,
    ) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = root_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        let row = sqlx::query(
            "SELECT outcome, exit_code, output_sha256, started_at FROM root_runs WHERE request_id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(tx.conn())
        .await?
        .ok_or(LendError::NotFound)?;
        let (outcome, code) = result.outcome.parts();
        let before: Option<String> = row.try_get("outcome")?;
        if let Some(b) = before.filter(|b| b != "unknown") {
            let same = b == outcome
                && row.try_get::<Option<i64>, _>("exit_code")? == code.map(i64::from)
                && row
                    .try_get::<Option<Vec<u8>>, _>("output_sha256")?
                    .as_deref()
                    == Some(&result.output_sha256[..]);
            return if same {
                Ok(())
            } else {
                Err(LendError::RequestDecided)
            };
        }
        let started: i64 = row.try_get("started_at")?;
        sqlx::query(
            "UPDATE root_runs SET finished_at = ?, outcome = ?, exit_code = ?, duration_ms = ?, output_bytes = ?,
                output_sha256 = ? WHERE request_id = ?",
        )
        .bind(self.now().max(started))
        .bind(outcome)
        .bind(code)
        .bind(result.duration_ms)
        .bind(result.output_bytes)
        .bind(&result.output_sha256[..])
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
        let mut ev = event("root.ran", Actor::Identity(r.identity))
            .subject(id)
            .with("host", host.to_string())
            .with("outcome", outcome)
            .with("duration_ms", result.duration_ms)
            .with("output_bytes", result.output_bytes)
            .with("output_sha256", hex(&result.output_sha256));
        if let Some(c) = code {
            ev = ev.with("exit_code", c);
        }
        tx.append_event(ev).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Expires root requests nobody answered in 15 minutes, and marks runs that never reported as unknown.
    pub(crate) async fn sweep_root(&self, now: i64) -> Result<(), LendError> {
        // Looked at first without a write lock, since there is almost never anything to do.
        let late: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM root_requests WHERE state = 'pending' AND created_at <= ?)
                 OR EXISTS (SELECT 1 FROM root_runs WHERE finished_at IS NULL)",
        )
        .bind(now - ROOT_TTL_MS)
        .fetch_one(self.store().pool())
        .await?;
        if !late {
            return Ok(());
        }
        let mut tx = self.store().begin_write().await?;
        let expired: Vec<String> = sqlx::query_scalar(
            "UPDATE root_requests SET state = 'expired', decided_at = ?
             WHERE state = 'pending' AND created_at <= ? RETURNING id",
        )
        .bind(now)
        .bind(now - ROOT_TTL_MS)
        .fetch_all(tx.conn())
        .await?;
        for id in &expired {
            tx.append_event(
                event("root.expired", Actor::System)
                    .subject(id)
                    .with("why", "nobody answered in time"),
            )
            .await?;
        }
        let silent: Vec<String> = sqlx::query_scalar(
            "UPDATE root_runs SET finished_at = ?1, outcome = 'unknown'
             WHERE finished_at IS NULL AND ?1 >= started_at + ?2 + 1000 *
               (SELECT json_extract(r.run_doc, '$.timeout_secs') FROM root_requests r WHERE r.id = request_id)
             RETURNING request_id",
        )
        .bind(now)
        .bind(SILENCE_MS)
        .fetch_all(tx.conn())
        .await?;
        for id in &silent {
            tx.append_event(
                event("root.ran", Actor::System)
                    .subject(id)
                    .with("outcome", "unknown"),
            )
            .await?;
        }
        tx.commit().await?;
        if !expired.is_empty() {
            self.inner.decided.notify_waiters();
        }
        Ok(())
    }
}

async fn pending(conn: &mut SqliteConnection, id: RootRunId) -> Result<RootView, LendError> {
    let r = root_request(conn, id).await?.ok_or(LendError::NotFound)?;
    if r.state != RootState::Pending {
        return Err(LendError::RequestDecided);
    }
    Ok(r)
}

async fn decide(
    tx: &mut WriteTx,
    id: RootRunId,
    state: &str,
    by: Option<PersonId>,
    proof_id: Option<&str>,
    now: i64,
) -> Result<(), LendError> {
    let done = sqlx::query(
        "UPDATE root_requests SET state = ?, decided_at = max(created_at, ?), decided_by = ?, proof_id = ?
         WHERE id = ? AND state = 'pending'",
    )
    .bind(state)
    .bind(now)
    .bind(by.map(|p| p.to_string()))
    .bind(proof_id)
    .bind(id.to_string())
    .execute(tx.conn())
    .await?;
    if done.rows_affected() != 1 {
        return Err(LendError::RequestDecided);
    }
    Ok(())
}
