//! Folder loans: asking for a folder on a machine, deciding, and following what the machine does with it. Decision
//! 0004.
//!
//! As with root requests, the machine's helper writes the document, checks the owner's signature and does the work.
//! Keyholder shows the request, keeps the record, and says when a loan must end. It never says that a folder is taken
//! back before the machine does.

use kh_core::event::Actor;
use kh_core::id::{FolderLoanId, HostId, IdentityId, PersonId};
use kh_core::root::folder::{FolderDoc, FolderError};
use kh_core::root::policy::is_account;
use kh_core::root::shown::shown;
use kh_core::text::{AiText, TextField};
use kh_store::WriteTx;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use std::time::Duration;

use crate::error::LendError;
use crate::requests::{decline_brake, flooded};
use crate::root::{ROOT_TTL_MS, RootState, corrupt, newest_section, not_stopped};
use crate::{Backend, FLOOD_PAUSE, Lender, event, hex, identity_row, pause_identity_in};

/// The step-up that approves one loan.
pub const FOLDER_APPROVE_ACTION: &str = "grant.approve";
/// How many folders one identity may have, or be waiting for, on one machine.
pub const FOLDERS_PER_MACHINE: i64 = 3;
/// How long after a loan should be over a machine may stay silent before the owner is told.
const SILENCE_MS: i64 = 5 * 60 * 1000;
/// How often a waiting call looks again by itself, for what wakes nobody.
const LOOK_AGAIN: Duration = Duration::from_secs(3);

/// What a helper sends when an agent asks for a folder.
#[derive(Debug, Clone)]
pub struct FolderAsk {
    /// The folder document, byte for byte as the helper wrote it.
    pub folder_doc: String,
    /// Why, in the agent's words.
    pub reason: String,
}

/// What a helper sends when it refused an agent itself.
#[derive(Debug, Clone)]
pub struct FolderRefusal {
    /// The loan's id.
    pub id: FolderLoanId,
    /// The calling account.
    pub account: String,
    /// The folder, as the agent wrote it.
    pub path: String,
    /// Whether it asked to write.
    pub write: bool,
    /// Why the agent asked, in its words.
    pub reason: String,
    /// The rule it broke, such as `belongs_to_root`.
    pub rule: String,
}

/// Where a loan stands on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderLoanState {
    /// The machine is about to open it.
    Opening,
    /// The agent can use it.
    Open,
    /// Shut for now. It may open again.
    Closed,
    /// Taken back.
    Ended,
}

impl FolderLoanState {
    const ALL: [Self; 4] = [Self::Opening, Self::Open, Self::Closed, Self::Ended];

    /// Its stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Open => "open",
            Self::Closed => "closed",
            Self::Ended => "ended",
        }
    }
}

/// A loan as the machine reported it.
#[derive(Debug, Clone)]
pub struct FolderLoan {
    /// Where it stands.
    pub state: FolderLoanState,
    /// When its time is over, in Unix milliseconds, once it was open.
    pub ends_ms: Option<i64>,
    /// Someone wants it back.
    pub recalled: bool,
    /// The machine couldn't take all of it back, or didn't say that it did.
    pub stuck: bool,
}

/// A folder request, and its loan once the machine started one.
#[derive(Debug, Clone)]
pub struct FolderView {
    /// Its id.
    pub id: FolderLoanId,
    /// The machine.
    pub host: HostId,
    /// Whose request.
    pub identity: IdentityId,
    /// The folder document, unless the helper refused before writing one.
    pub folder_doc: Option<String>,
    /// Why, in the agent's words.
    pub reason: String,
    /// Where the request stands.
    pub state: RootState,
    /// When it was made, in Unix milliseconds.
    pub created_ms: i64,
    /// The signed proof, once approved.
    pub proof_id: Option<String>,
    /// The time the owner gave, once approved.
    pub minutes: Option<u32>,
    /// The loan.
    pub loan: Option<FolderLoan>,
}

/// What a machine has to do about a request or loan now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderOrder {
    /// Wait: nobody decided yet.
    Wait,
    /// Lend it, or go on lending it.
    Lend,
    /// Close it, and wait for a better answer: everything is halted.
    Close,
    /// Take it back.
    End,
}

impl FolderOrder {
    /// Its stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Lend => "lend",
            Self::Close => "close",
            Self::End => "end",
        }
    }
}

/// What a machine did with a loan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderReport {
    /// It is open, for the first time or again.
    Opened,
    /// It is closed for now.
    Closed {
        /// Why, as a rule's name.
        why: String,
    },
    /// Something couldn't be taken back yet. The machine goes on trying.
    Stuck,
    /// All of it is taken back.
    Ended {
        /// Why, as a rule's name.
        why: String,
        /// How many of the AI's files went to the folder's owner.
        handed_over: u32,
        /// How many programs were ended because they held a file open.
        programs_ended: u32,
        /// How many of the AI's files have another name outside the folder.
        linked_outside: u32,
        /// How many files from the start weren't found at the end. They may still be open to the AI.
        not_found: u32,
    },
}

/// One folder request.
///
/// # Errors
///
/// A database error.
pub async fn folder_request(
    conn: &mut SqliteConnection,
    id: FolderLoanId,
) -> Result<Option<FolderView>, LendError> {
    let row = sqlx::query(
        "SELECT r.host_id, r.identity_id, r.folder_doc, r.reason, r.state, r.created_at, r.proof_id, r.minutes,
                l.state AS loan, l.ends_at, l.recalled_at, l.stuck_at
           FROM folder_requests r LEFT JOIN folder_loans l ON l.request_id = r.id WHERE r.id = ?",
    )
    .bind(id.to_string())
    .fetch_optional(conn)
    .await?;
    let Some(r) = row else { return Ok(None) };
    let loan = match r.try_get::<Option<String>, _>("loan")? {
        None => None,
        Some(s) => Some(FolderLoan {
            state: FolderLoanState::ALL
                .into_iter()
                .find(|v| v.as_str() == s)
                .ok_or_else(|| corrupt("folder loan state"))?,
            ends_ms: r.try_get("ends_at")?,
            recalled: r.try_get::<Option<i64>, _>("recalled_at")?.is_some(),
            stuck: r.try_get::<Option<i64>, _>("stuck_at")?.is_some(),
        }),
    };
    Ok(Some(FolderView {
        id,
        host: HostId::parse(&r.try_get::<String, _>("host_id")?).map_err(|_| corrupt("host id"))?,
        identity: IdentityId::parse(&r.try_get::<String, _>("identity_id")?)
            .map_err(|_| corrupt("identity id"))?,
        folder_doc: r.try_get("folder_doc")?,
        reason: r.try_get("reason")?,
        state: RootState::parse(&r.try_get::<String, _>("state")?)
            .ok_or_else(|| corrupt("folder request state"))?,
        created_ms: r.try_get("created_at")?,
        proof_id: r.try_get("proof_id")?,
        minutes: r.try_get("minutes")?,
        loan,
    }))
}

/// Which folders to end. With neither, all of them.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Whose {
    pub(crate) identity: Option<IdentityId>,
    pub(crate) host: Option<HostId>,
}

/// Ends every waiting folder request, and asks for every loan back. The machine hears of it on its waiting call.
pub(crate) async fn recall(
    tx: &mut WriteTx,
    whose: Whose,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    let identity = whose.identity.map(|i| i.to_string());
    let host = whose.host.map(|h| h.to_string());
    let waiting: Vec<String> = sqlx::query_scalar(
        "UPDATE folder_requests SET state = 'expired', decided_at = max(created_at, ?1)
          WHERE state = 'pending' AND (?2 IS NULL OR identity_id = ?2) AND (?3 IS NULL OR host_id = ?3) RETURNING id",
    )
    .bind(now)
    .bind(&identity)
    .bind(&host)
    .fetch_all(tx.conn())
    .await?;
    let lent: Vec<String> = sqlx::query_scalar(
        "UPDATE folder_loans SET recalled_at = ?1, recalled_why = ?4
          WHERE state <> 'ended' AND recalled_at IS NULL AND request_id IN (
            SELECT id FROM folder_requests WHERE (?2 IS NULL OR identity_id = ?2) AND (?3 IS NULL OR host_id = ?3))
         RETURNING request_id",
    )
    .bind(now)
    .bind(&identity)
    .bind(&host)
    .bind(why)
    .fetch_all(tx.conn())
    .await?;
    for (kind, ids) in [("grant.expired", waiting), ("grant.recalled", lent)] {
        for id in ids {
            tx.append_event(event(kind, by).subject(id).with("why", why))
                .await?;
        }
    }
    Ok(())
}

async fn pending(conn: &mut SqliteConnection, id: FolderLoanId) -> Result<FolderView, LendError> {
    let r = folder_request(conn, id).await?.ok_or(LendError::NotFound)?;
    if r.state != RootState::Pending {
        return Err(LendError::RequestDecided);
    }
    Ok(r)
}

/// A name that a helper made up, such as a rule or a reason: it goes into events and onto pages.
pub(crate) fn is_rule(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

struct NewFolder<'a> {
    id: FolderLoanId,
    host: HostId,
    identity: IdentityId,
    account: &'a str,
    path: String,
    write: bool,
    folder_doc: Option<&'a str>,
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
    /// [`LendError::RootRefused`] when the policy refuses it; [`LendError::IdentityPaused`]; [`LendError::Halted`];
    /// text and input errors.
    pub async fn folder_ask(&self, host: HostId, ask: FolderAsk) -> Result<FolderView, LendError> {
        let doc = FolderDoc::parse(&ask.folder_doc)
            .map_err(|_| LendError::BadInput("the folder document is not in the expected form"))?;
        if doc.host != host {
            return Err(LendError::BadInput(
                "the folder document is for another machine",
            ));
        }
        let reason = AiText::new(TextField::Reason, &ask.reason)?;
        let mut tx = self.store().begin_write().await?;
        let section = newest_section(tx.conn(), host).await?;
        let verdict = if doc.serial == section.serial {
            doc.check(&section)
        } else {
            Err(FolderError::Mismatch)
        };
        if verdict == Err(FolderError::Form) {
            return Err(LendError::BadInput(
                "the folder document is not in the expected form",
            ));
        }
        let mut refused = verdict.err().map(|e| (e.rule().to_owned(), e.to_string()));
        if refused.is_none() && busy(tx.conn(), host, doc.identity).await? >= FOLDERS_PER_MACHINE {
            refused = Some((
                "too_many_folders".to_owned(),
                format!("at most {FOLDERS_PER_MACHINE} folders at a time on one machine"),
            ));
        }
        let row = NewFolder {
            id: doc.id,
            host,
            identity: doc.identity,
            account: &doc.account,
            path: doc.path.clone(),
            write: doc.write,
            folder_doc: Some(&ask.folder_doc),
            reason,
            refused,
        };
        self.store_folder(tx, row).await
    }

    /// Records a request that the helper refused before it could write a document, so the owner sees it and the
    /// brakes count it. Always answers with an error, for the agent.
    ///
    /// # Errors
    ///
    /// As [`Lender::folder_ask`].
    pub async fn folder_refused(
        &self,
        host: HostId,
        r: FolderRefusal,
    ) -> Result<FolderView, LendError> {
        if !is_rule(&r.rule) {
            return Err(LendError::BadInput("that is not a rule"));
        }
        let path: String = shown(&r.path).chars().take(1024).collect();
        if path.is_empty() || !is_account(&r.account) {
            return Err(LendError::BadInput("the account or path is not valid"));
        }
        let reason = AiText::new(TextField::Reason, &r.reason)?;
        let mut tx = self.store().begin_write().await?;
        let identity = newest_section(tx.conn(), host)
            .await?
            .accounts
            .get(&r.account)
            .map(|g| g.identity)
            .ok_or(LendError::NotFound)?;
        let row = NewFolder {
            id: r.id,
            host,
            identity,
            account: &r.account,
            path,
            write: r.write,
            folder_doc: None,
            reason,
            refused: Some((r.rule, "the machine's helper refused this".into())),
        };
        self.store_folder(tx, row).await
    }

    async fn store_folder(
        &self,
        mut tx: WriteTx,
        row: NewFolder<'_>,
    ) -> Result<FolderView, LendError> {
        let now = self.now();
        // A machine speaks only for the identities the owner gave it. Otherwise one hacked machine could get any
        // identity paused. Nothing is stored, so nothing is counted.
        let theirs = newest_section(tx.conn(), row.host)
            .await?
            .accounts
            .get(row.account)
            .is_some_and(|g| g.identity == row.identity);
        if !theirs {
            return Err(LendError::RootRefused {
                rule: FolderError::Account.rule().to_owned(),
                why: FolderError::Account.to_string(),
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
        if folder_request(tx.conn(), row.id).await?.is_some() {
            return Err(LendError::BadInput(
                "that folder loan was already asked for",
            ));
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
        sqlx::query(
            "INSERT INTO folder_requests
               (id, host_id, identity_id, account, path, may_write, folder_doc, reason, state, created_at, decided_at,
                refusal_rule)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(row.id.to_string())
        .bind(row.host.to_string())
        .bind(row.identity.to_string())
        .bind(row.account)
        .bind(&row.path)
        .bind(row.write)
        .bind(row.folder_doc)
        .bind(row.reason.as_str())
        .bind(if rule.is_some() { "refused" } else { "pending" })
        .bind(now)
        .bind(rule.map(|_| now))
        .bind(rule)
        .execute(tx.conn())
        .await?;
        let kind = if rule.is_some() {
            "grant.refused"
        } else {
            "grant.requested"
        };
        let mut ev = event(kind, Actor::Identity(row.identity))
            .subject(row.id)
            .with("host", row.host.to_string())
            .with("account", row.account)
            .with("path", row.path.as_str())
            .with("write", row.write);
        if let Some(doc) = row.folder_doc {
            ev = ev.with("folder_sha256", hex(&Sha256::digest(doc.as_bytes())));
        }
        if let Some(r) = rule {
            ev = ev.with("rule", r);
        }
        tx.append_event(ev).await?;
        if flood {
            pause_identity_in(&mut tx, row.identity, Actor::System, FLOOD_PAUSE, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        if flood {
            return Err(LendError::IdentityPaused {
                at_ms: now,
                reason: FLOOD_PAUSE.into(),
            });
        }
        if let Some((rule, why)) = refused {
            return Err(LendError::RootRefused {
                rule,
                why,
                request: None,
            });
        }
        self.folder_get(row.host, row.id).await
    }

    /// A folder request, if `host` made it.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another machine's request or none.
    pub async fn folder_get(
        &self,
        host: HostId,
        id: FolderLoanId,
    ) -> Result<FolderView, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        folder_request(&mut conn, id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)
    }

    /// What the machine has to do now.
    ///
    /// # Errors
    ///
    /// As [`Lender::folder_get`].
    pub async fn folder_order(
        &self,
        host: HostId,
        id: FolderLoanId,
    ) -> Result<(FolderView, FolderOrder), LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let r = folder_request(&mut conn, id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        let order = match (&r.loan, r.state) {
            (None, RootState::Pending) => FolderOrder::Wait,
            (Some(l), _) if l.recalled || l.state == FolderLoanState::Ended => FolderOrder::End,
            // The machine never started it, and now it no longer may.
            (None, RootState::Approved) if self.now() - r.created_ms > ROOT_TTL_MS => {
                FolderOrder::End
            }
            (_, RootState::Approved) => match not_stopped(&mut conn).await {
                Ok(()) => FolderOrder::Lend,
                Err(LendError::Halted(_)) => FolderOrder::Close,
                Err(e) => return Err(e),
            },
            _ => FolderOrder::End,
        };
        Ok((r, order))
    }

    /// Waits up to `wait`, 30 seconds at most, for an order that isn't `known`.
    ///
    /// # Errors
    ///
    /// As [`Lender::folder_get`].
    pub async fn folder_wait(
        &self,
        host: HostId,
        id: FolderLoanId,
        known: FolderOrder,
        wait: Duration,
    ) -> Result<(FolderView, FolderOrder), LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.folder_order(host, id).await?;
            let now = tokio::time::Instant::now();
            if r.1 != known || now >= deadline {
                return Ok(r);
            }
            // A halt wakes nobody, so look again now and then.
            let _ = tokio::time::timeout_at(deadline.min(now + LOOK_AGAIN), notified).await;
        }
    }

    /// The agent gave up waiting. Works while paused or shut down.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn folder_cancel(&self, host: HostId, id: FolderLoanId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        if r.host != host {
            return Err(LendError::NotFound);
        }
        decide(&mut tx, id, "cancelled", None, None, self.now()).await?;
        tx.append_event(event("grant.cancelled", Actor::Identity(r.identity)).subject(id))
            .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// A person says no. Needs no step-up. Counts towards the decline brake, together with other requests.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn folder_decline(&self, id: FolderLoanId, by: PersonId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        decide(&mut tx, id, "declined", Some(by), None, now).await?;
        tx.append_event(
            event("grant.declined", Actor::Person(by))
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

    /// What a person is about to approve: the request, if it can be approved now for this long. The step-up builds its
    /// terms from this, and checks it again when the signature arrives.
    ///
    /// # Errors
    ///
    /// [`LendError::RequestDecided`] when it was decided or is over 15 minutes old; [`LendError::IdentityPaused`];
    /// [`LendError::Halted`]; [`LendError::TermsChanged`] when a newer policy was signed since;
    /// [`LendError::BadInput`] for no time, or more than was asked for.
    pub async fn folder_approvable(
        &self,
        conn: &mut SqliteConnection,
        id: FolderLoanId,
        minutes: u32,
    ) -> Result<(FolderView, FolderDoc), LendError> {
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
            .folder_doc
            .as_deref()
            .and_then(|t| FolderDoc::parse(t).ok())
            .ok_or_else(|| corrupt("folder document"))?;
        let section = newest_section(conn, r.host).await?;
        if section.serial != doc.serial || doc.check(&section).is_err() {
            return Err(LendError::TermsChanged);
        }
        if !(1..=doc.minutes).contains(&minutes) {
            return Err(LendError::BadInput(
                "the time is from 1 minute up to what was asked for",
            ));
        }
        Ok((r, doc))
    }

    /// Approves a loan inside the step-up's transaction. Call [`Lender::root_decided`] once it is committed.
    ///
    /// # Errors
    ///
    /// As [`Lender::folder_approvable`], and [`LendError::TermsChanged`] if the proof is not for this request.
    pub async fn folder_approve_in(
        &self,
        tx: &mut WriteTx,
        id: FolderLoanId,
        minutes: u32,
        by: PersonId,
        proof_id: &str,
    ) -> Result<(), LendError> {
        let (r, _) = self.folder_approvable(tx.conn(), id, minutes).await?;
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM step_up_proofs WHERE id = ? AND action = ? AND subject = ? AND person_id = ?)",
        )
        .bind(proof_id)
        .bind(FOLDER_APPROVE_ACTION)
        .bind(id.to_string())
        .bind(by.to_string())
        .fetch_one(tx.conn())
        .await?;
        if !proven {
            return Err(LendError::TermsChanged);
        }
        let given = Some((proof_id, minutes));
        decide(tx, id, "approved", Some(by), given, self.now()).await?;
        tx.append_event(
            event("grant.approved", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string())
                .with("minutes", minutes)
                .with("proof", proof_id),
        )
        .await?;
        Ok(())
    }

    /// Records that a machine is about to open a folder. The helper opens nothing unless this succeeds.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::IdentityPaused`]; [`LendError::Halted`]; [`LendError::RequestDecided`]
    /// when it isn't approved, is over 15 minutes old or was started before; [`LendError::NotRecorded`]. Only the last
    /// one may pass by itself.
    pub async fn folder_start(&self, host: HostId, id: FolderLoanId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = folder_request(tx.conn(), id)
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
        if r.loan.is_some() || r.state != RootState::Approved || now - r.created_ms > ROOT_TTL_MS {
            return Err(LendError::RequestDecided);
        }
        if !matches!(
            crate::recorded(tx.conn(), host, now).await?,
            crate::Recorded::Yes { .. }
        ) {
            return Err(LendError::NotRecorded);
        }
        sqlx::query("INSERT INTO folder_loans (request_id, started_at) VALUES (?, ?)")
            .bind(id.to_string())
            .bind(now)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records what a machine did with a loan. Works while paused or shut down. Sending the same report twice is fine.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when `host` started no such loan; [`LendError::RequestDecided`] when it has ended.
    pub async fn folder_report(
        &self,
        host: HostId,
        id: FolderLoanId,
        report: FolderReport,
    ) -> Result<(), LendError> {
        if let FolderReport::Closed { why } | FolderReport::Ended { why, .. } = &report
            && !is_rule(why)
        {
            return Err(LendError::BadInput("that is not a reason"));
        }
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = folder_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        let loan = r.loan.ok_or(LendError::NotFound)?;
        let ended = matches!(report, FolderReport::Ended { .. });
        if loan.state == FolderLoanState::Ended {
            return if ended {
                Ok(())
            } else {
                Err(LendError::RequestDecided)
            };
        }
        let ev = |kind| {
            event(kind, Actor::System)
                .subject(id)
                .with("host", host.to_string())
        };
        let (sql, news) = match &report {
            FolderReport::Opened if loan.state == FolderLoanState::Open => return Ok(()),
            FolderReport::Opened if loan.state == FolderLoanState::Closed => (
                "UPDATE folder_loans SET state = 'open' WHERE request_id = ?1",
                ev("grant.reopened"),
            ),
            FolderReport::Opened => (
                "UPDATE folder_loans SET state = 'open', opened_at = max(?2, started_at), ends_at = max(?2, started_at)
                     + 60000 * (SELECT minutes FROM folder_requests WHERE id = ?1) WHERE request_id = ?1",
                ev("grant.opened"),
            ),
            FolderReport::Closed { .. } if loan.state != FolderLoanState::Open => return Ok(()),
            FolderReport::Closed { why } => (
                "UPDATE folder_loans SET state = 'closed' WHERE request_id = ?1",
                ev("grant.closed").with("why", why.as_str()),
            ),
            FolderReport::Stuck if loan.stuck => return Ok(()),
            FolderReport::Stuck => (
                "UPDATE folder_loans SET stuck_at = ?2 WHERE request_id = ?1",
                ev("grant.stuck").with("why", "the machine could not take all of it back"),
            ),
            FolderReport::Ended {
                why,
                handed_over,
                programs_ended,
                linked_outside,
                not_found,
            } => (
                "UPDATE folder_loans SET state = 'ended', stuck_at = NULL, ended_at = ?2, ended_why = ?3
                  WHERE request_id = ?1",
                ev("grant.ended")
                    .with("why", why.as_str())
                    .with("handed_over", *handed_over)
                    .with("programs_ended", *programs_ended)
                    .with("linked_outside", *linked_outside)
                    .with("not_found", *not_found),
            ),
        };
        let why = match &report {
            FolderReport::Ended { why, .. } => Some(why.as_str()),
            _ => None,
        };
        sqlx::query(sql)
            .bind(id.to_string())
            .bind(now)
            .bind(why)
            .execute(tx.conn())
            .await?;
        tx.append_event(news).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// A person wants a folder back. Needs no step-up, since it only takes access away.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when there is no such loan, or it has ended or was asked back before.
    pub async fn folder_take_back(&self, id: FolderLoanId, by: PersonId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let done = sqlx::query(
            "UPDATE folder_loans SET recalled_at = ?, recalled_why = 'taken back'
              WHERE request_id = ? AND state <> 'ended' AND recalled_at IS NULL",
        )
        .bind(now)
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
        if done.rows_affected() == 0 {
            return Err(LendError::NotFound);
        }
        tx.append_event(
            event("grant.recalled", Actor::Person(by))
                .subject(id)
                .with("why", "taken back"),
        )
        .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// Expires folder requests nobody answered in 15 minutes. Notes the loans that should be over and whose machine
    /// didn't say so. Returns how many of those are new.
    pub(crate) async fn sweep_folders(&self, now: i64) -> Result<u32, LendError> {
        // Looked at first without a write lock, since there is almost never anything to do.
        let any: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM folder_requests WHERE state = 'pending' AND created_at <= ?)
                 OR EXISTS (SELECT 1 FROM folder_loans WHERE state <> 'ended' AND stuck_at IS NULL AND due_at <= ?)",
        )
        .bind(now - ROOT_TTL_MS)
        .bind(now - SILENCE_MS)
        .fetch_one(self.store().pool())
        .await?;
        if !any {
            return Ok(0);
        }
        let mut tx = self.store().begin_write().await?;
        let expired: Vec<String> = sqlx::query_scalar(
            "UPDATE folder_requests SET state = 'expired', decided_at = ?
             WHERE state = 'pending' AND created_at <= ? RETURNING id",
        )
        .bind(now)
        .bind(now - ROOT_TTL_MS)
        .fetch_all(tx.conn())
        .await?;
        for id in &expired {
            tx.append_event(
                event("grant.expired", Actor::System)
                    .subject(id)
                    .with("why", "nobody answered in time"),
            )
            .await?;
        }
        let silent: Vec<String> = sqlx::query_scalar(
            "UPDATE folder_loans SET stuck_at = ? WHERE state <> 'ended' AND stuck_at IS NULL AND due_at <= ?
             RETURNING request_id",
        )
        .bind(now)
        .bind(now - SILENCE_MS)
        .fetch_all(tx.conn())
        .await?;
        for id in &silent {
            tx.append_event(event("grant.stuck", Actor::System).subject(id).with(
                "why",
                "the machine did not say that it took the folder back",
            ))
            .await?;
        }
        tx.commit().await?;
        if !expired.is_empty() {
            self.inner.decided.notify_waiters();
        }
        Ok(u32::try_from(silent.len()).unwrap_or(u32::MAX))
    }
}

/// How many folders an identity has on a machine, or may still get there.
async fn busy(
    conn: &mut SqliteConnection,
    host: HostId,
    identity: IdentityId,
) -> Result<i64, LendError> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM folder_requests r LEFT JOIN folder_loans l ON l.request_id = r.id
          WHERE r.host_id = ? AND r.identity_id = ? AND (r.state = 'pending' OR (l.state IS NOT NULL AND l.state <> 'ended'))",
    )
    .bind(host.to_string())
    .bind(identity.to_string())
    .fetch_one(conn)
    .await?)
}

async fn decide(
    tx: &mut WriteTx,
    id: FolderLoanId,
    state: &str,
    by: Option<PersonId>,
    given: Option<(&str, u32)>,
    now: i64,
) -> Result<(), LendError> {
    let done = sqlx::query(
        "UPDATE folder_requests SET state = ?, decided_at = max(created_at, ?), decided_by = ?, proof_id = ?, minutes = ?
         WHERE id = ? AND state = 'pending'",
    )
    .bind(state)
    .bind(now)
    .bind(by.map(|p| p.to_string()))
    .bind(given.map(|(p, _)| p))
    .bind(given.map(|(_, m)| m))
    .bind(id.to_string())
    .execute(tx.conn())
    .await?;
    if done.rows_affected() == 0 {
        return Err(LendError::RequestDecided);
    }
    Ok(())
}
