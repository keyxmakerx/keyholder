//! Visits over SSH: asking to get into another machine, deciding, and following what that machine does. Decision 0006.
//!
//! The AI asks Keyholder, because it isn't on that machine yet. The machine's helper hears of it on its waiting call and
//! writes the document. It checks the owner's signature and lets the AI in by itself. Keyholder shows the request, keeps
//! the record, and says when a visit must end. It never says that one is over before the machine does.

use kh_core::event::Actor;
use kh_core::id::{HostId, IdentityId, PersonId, SshVisitId};
use kh_core::root::policy::is_account;
use kh_core::root::ssh::{MAX_MINUTES, VisitDoc, VisitError};
use kh_core::text::{AiText, TextField};
use kh_store::WriteTx;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use std::time::Duration;

use crate::error::LendError;
use crate::folder::{Whose, is_rule};
use crate::requests::{decline_brake, flooded};
use crate::root::{ROOT_TTL_MS, RootState, corrupt, newest_section, not_stopped};
use crate::ssh::current_key;
use crate::{Backend, FLOOD_PAUSE, Lender, Recorded, event, hex, identity_row, pause_identity_in};

/// The step-up that approves one visit.
pub const SSH_APPROVE_ACTION: &str = "ssh.approve";
/// How long after a visit should be over a machine may stay silent before the owner is told.
const SILENCE_MS: i64 = 5 * 60 * 1000;
/// How often a waiting call looks again by itself, for what wakes nobody.
const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// How often the owner hears of programs outside a visit on one machine.
const STRAY_ALERT_MS: i64 = 60 * 60 * 1000;
/// How many host keys a machine may name.
const MAX_HOST_KEYS: usize = 8;

/// What an AI asks for.
#[derive(Debug, Clone)]
pub struct VisitAsk {
    /// The machine's name.
    pub machine: String,
    /// The account there. It can be left out if the rules let this AI into one only.
    pub account: Option<String>,
    /// For how long.
    pub minutes: u32,
    /// Why, in its words.
    pub reason: String,
}

/// Where a visit stands on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisitState {
    /// The machine is about to let the AI in.
    Opening,
    /// It can log in.
    Open,
    /// Over.
    Ended,
}

impl VisitState {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "opening" => Self::Opening,
            "open" => Self::Open,
            "ended" => Self::Ended,
            _ => return None,
        })
    }
}

/// A visit as the machine reported it.
#[derive(Debug, Clone)]
pub struct Visit {
    /// Where it stands.
    pub state: VisitState,
    /// When its time is over, in Unix milliseconds, once it was open.
    pub ends_ms: Option<i64>,
    /// Someone wants it over.
    pub recalled: bool,
    /// The machine couldn't end all of it, or didn't say that it did.
    pub stuck: bool,
    /// The SSH server's public host keys, once it was open.
    pub host_keys: Vec<String>,
    /// Its port.
    pub port: Option<u16>,
    /// Why it ended, as a rule's name.
    pub ended_why: Option<String>,
}

/// A request to get in, and the visit once the machine started one.
#[derive(Debug, Clone)]
pub struct VisitView {
    /// Its id.
    pub id: SshVisitId,
    /// The machine.
    pub host: HostId,
    /// Its name.
    pub machine: String,
    /// Whose request.
    pub identity: IdentityId,
    /// The account there.
    pub account: String,
    /// The minutes asked for.
    pub asked_minutes: u32,
    /// Why, in the agent's words.
    pub reason: String,
    /// The visit document, once the machine wrote it.
    pub visit_doc: Option<String>,
    /// Where the request stands.
    pub state: RootState,
    /// When it was made, in Unix milliseconds.
    pub created_ms: i64,
    /// The rule that refused it.
    pub refusal_rule: Option<String>,
    /// The signed proof, once approved.
    pub proof_id: Option<String>,
    /// The time the owner gave, once approved.
    pub minutes: Option<u32>,
    /// Why the machine never opened it, though it was approved.
    pub failed_why: Option<String>,
    /// The visit.
    pub visit: Option<Visit>,
}

impl VisitView {
    /// Where the whole of it stands, in one word for the AI.
    #[must_use]
    pub fn phase(&self) -> &'static str {
        match (self.state, &self.visit) {
            (RootState::Pending, _) => "waiting",
            (RootState::Approved, _) if self.failed_why.is_some() => "ended",
            (RootState::Approved, None) => "opening",
            (RootState::Approved, Some(v)) => match v.state {
                VisitState::Ended => "ended",
                _ if v.recalled => "ending",
                VisitState::Opening => "opening",
                VisitState::Open => "open",
            },
            (s, _) => s.as_str(),
        }
    }

    /// Whether the AI has to wait for something to happen.
    #[must_use]
    pub fn is_waiting(&self) -> bool {
        matches!(self.phase(), "waiting" | "opening")
    }
}

/// What a machine has to do about one visit now.
#[derive(Debug, Clone)]
pub enum VisitWork {
    /// Check the request, and write the document.
    Look(VisitView),
    /// Check the owner's signature, and let the AI in.
    Open(VisitView),
    /// Nothing: it goes on.
    Keep(SshVisitId),
    /// End it.
    End(SshVisitId),
}

/// What a machine did with a visit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisitReport {
    /// The AI can log in.
    Opened {
        /// The SSH server's public host keys.
        host_keys: Vec<String>,
        /// Its port.
        port: u16,
    },
    /// Something couldn't be ended yet. The machine goes on trying.
    Stuck,
    /// It is over, or never opened.
    Ended {
        /// Why, as a rule's name.
        why: String,
        /// How many programs were ended.
        programs_ended: u32,
    },
}

const SELECT: &str = "SELECT r.id, r.host_id, h.name AS machine, r.identity_id, r.account, r.asked_minutes, r.reason,
        r.visit_doc, r.state, r.created_at, r.refusal_rule, r.proof_id, r.minutes, r.failed_why,
        v.state AS visit, v.ends_at, v.recalled_at, v.stuck_at, v.host_keys, v.port, v.ended_why
   FROM ssh_requests r JOIN hosts h ON h.id = r.host_id LEFT JOIN ssh_visits v ON v.request_id = r.id";
/// Neither decided against nor over.
const LIVE: &str = "(r.state = 'pending' OR (r.state = 'approved' AND r.failed_at IS NULL))
    AND (v.state IS NULL OR v.state <> 'ended')";

fn view(r: &SqliteRow) -> Result<VisitView, LendError> {
    let text = |c: &str| r.try_get::<String, _>(c);
    let visit = match r.try_get::<Option<String>, _>("visit")? {
        None => None,
        Some(s) => {
            let keys: Option<String> = r.try_get("host_keys")?;
            Some(Visit {
                state: VisitState::parse(&s).ok_or_else(|| corrupt("visit state"))?,
                ends_ms: r.try_get("ends_at")?,
                recalled: r.try_get::<Option<i64>, _>("recalled_at")?.is_some(),
                stuck: r.try_get::<Option<i64>, _>("stuck_at")?.is_some(),
                host_keys: serde_json::from_str(keys.as_deref().unwrap_or("[]"))
                    .map_err(|_| corrupt("host keys"))?,
                port: r.try_get("port")?,
                ended_why: r.try_get("ended_why")?,
            })
        }
    };
    Ok(VisitView {
        id: SshVisitId::parse(&text("id")?).map_err(|_| corrupt("visit id"))?,
        host: HostId::parse(&text("host_id")?).map_err(|_| corrupt("host id"))?,
        machine: text("machine")?,
        identity: IdentityId::parse(&text("identity_id")?).map_err(|_| corrupt("identity id"))?,
        account: text("account")?,
        asked_minutes: r.try_get("asked_minutes")?,
        reason: text("reason")?,
        visit_doc: r.try_get("visit_doc")?,
        state: RootState::parse(&text("state")?).ok_or_else(|| corrupt("visit request state"))?,
        created_ms: r.try_get("created_at")?,
        refusal_rule: r.try_get("refusal_rule")?,
        proof_id: r.try_get("proof_id")?,
        minutes: r.try_get("minutes")?,
        failed_why: r.try_get("failed_why")?,
        visit,
    })
}

/// One request to get in.
///
/// # Errors
///
/// A database error.
pub async fn visit_request(
    conn: &mut SqliteConnection,
    id: SshVisitId,
) -> Result<Option<VisitView>, LendError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE r.id = ?")))
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(view).transpose()
}

/// Every request that waits or whose visit isn't over, the oldest first. With neither, all of them.
///
/// # Errors
///
/// A database error.
pub async fn live_visits(
    conn: &mut SqliteConnection,
    identity: Option<IdentityId>,
    host: Option<HostId>,
) -> Result<Vec<VisitView>, LendError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE {LIVE} AND (?1 IS NULL OR r.identity_id = ?1) AND (?2 IS NULL OR r.host_id = ?2)
          ORDER BY r.created_at, r.id"
    )))
    .bind(identity.map(|i| i.to_string()))
    .bind(host.map(|h| h.to_string()))
    .fetch_all(conn)
    .await?;
    rows.iter().map(view).collect()
}

/// Makes sure that one that isn't over ends: what waits is given up, what was approved never opens, and the machine is
/// told to end the rest.
async fn stop(
    tx: &mut WriteTx,
    r: &VisitView,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    let id = r.id.to_string();
    let (sql, kind) = match (r.state, &r.visit) {
        (RootState::Pending, _) => (
            "UPDATE ssh_requests SET state = 'expired', decided_at = max(created_at, ?2) WHERE id = ?1 AND ?3 <> ''",
            "ssh.expired",
        ),
        (RootState::Approved, None) if r.failed_why.is_none() => (
            "UPDATE ssh_requests SET failed_at = ?2, failed_why = ?3 WHERE id = ?1",
            "ssh.recalled",
        ),
        (_, Some(v)) if v.state != VisitState::Ended && !v.recalled => (
            "UPDATE ssh_visits SET recalled_at = ?2, recalled_why = ?3 WHERE request_id = ?1",
            "ssh.recalled",
        ),
        _ => return Ok(()),
    };
    sqlx::query(sql)
        .bind(&id)
        .bind(now)
        .bind(why)
        .execute(tx.conn())
        .await?;
    tx.append_event(event(kind, by).subject(&id).with("why", why))
        .await?;
    Ok(())
}

/// The same for everyone it is about. The machines hear of it on their waiting call.
pub(crate) async fn recall_visits(
    tx: &mut WriteTx,
    whose: Whose,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    for r in live_visits(tx.conn(), whose.identity, whose.host).await? {
        stop(tx, &r, by, why, now).await?;
    }
    Ok(())
}

/// What the AI is told about a rule that refused it. The machine's own words stay in its log.
#[must_use]
pub fn refusal_words(rule: &str) -> &'static str {
    match rule {
        "key_not_pinned" => {
            "the machine's rules don't have this identity's current key; the owner has to add what kh ssh key shows"
        }
        "time_too_long" => "the rules allow less time",
        "flood_brake" => "too many requests in a short time",
        "recording_stopped" => "the machine doesn't record what AIs do now, so it lets none in",
        "beside_keyholder" => {
            "Keyholder or a vault is on that same machine, so it lets none in; the owner has to look"
        }
        "account_not_ready" => {
            "the account on the machine doesn't pass the machine's checks; the owner has to look"
        }
        "server_not_ready" => {
            "the machine's SSH server isn't set up for this; the owner has to look"
        }
        "already_open" => "the account has a visit already",
        _ => "the machine refused this",
    }
}

fn refused(rule: &str, why: impl Into<String>) -> LendError {
    LendError::RootRefused {
        rule: rule.to_owned(),
        why: why.into(),
        request: None,
    }
}

/// A public host key as a helper writes it: its kind and the key.
fn is_host_key(s: &str) -> bool {
    let Some((kind, key)) = s.split_once(' ') else {
        return false;
    };
    let known = kind == "ssh-ed25519" || kind == "ssh-rsa" || kind.starts_with("ecdsa-sha2-nistp");
    known
        && s.len() <= 2100
        && !key.is_empty()
        && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

impl<B: Backend> Lender<B> {
    /// Takes a request from an AI.
    ///
    /// # Errors
    ///
    /// [`LendError::RootRefused`] when the rules or the machine don't allow it; [`LendError::IdentityPaused`];
    /// [`LendError::Halted`]; [`LendError::NotRecorded`]; text and input errors.
    pub async fn visit_ask(
        &self,
        identity: IdentityId,
        ask: VisitAsk,
    ) -> Result<VisitView, LendError> {
        let now = self.now();
        let reason = AiText::new(TextField::Reason, &ask.reason)?;
        if !(1..=MAX_MINUTES).contains(&ask.minutes) {
            return Err(LendError::BadInput("the time is 1 minute to 24 hours"));
        }
        let mut tx = self.store().begin_write().await?;
        let who = identity_row(tx.conn(), identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(tx.conn()).await?;
        // One answer for a machine that isn't there and for one that isn't this AI's business.
        let not_listed = || {
            refused(
                "machine_not_listed",
                "the owner's rules let this identity into no such machine or account",
            )
        };
        let host: Option<String> = sqlx::query_scalar(
            "SELECT id FROM hosts WHERE name = ? AND enrolled_at IS NOT NULL AND removed_at IS NULL",
        )
        .bind(&ask.machine)
        .fetch_optional(tx.conn())
        .await?;
        let host = HostId::parse(&host.ok_or_else(not_listed)?).map_err(|_| corrupt("host id"))?;
        let section = newest_section(tx.conn(), host).await?;
        let mut theirs = section.accounts.iter().filter_map(|(name, g)| {
            let wanted = ask.account.as_ref().is_none_or(|a| a == name);
            let rule = g
                .ssh
                .as_ref()
                .filter(|_| g.identity == identity && wanted)?;
            Some((name, rule))
        });
        let (account, rule) = theirs.next().ok_or_else(not_listed)?;
        if theirs.next().is_some() {
            return Err(LendError::BadInput(
                "the rules name several accounts there; say which one",
            ));
        }
        match crate::recorded(tx.conn(), host, now).await? {
            Recorded::Yes { .. } => {}
            Recorded::No { .. } => return Err(LendError::NotRecorded),
            Recorded::Unknown { .. } => {
                return Err(refused(
                    "machine_away",
                    "Keyholder hasn't heard from that machine for a while; try again later",
                ));
            }
        }
        let busy = live_visits(tx.conn(), None, Some(host)).await?;
        if let Some(b) = busy.iter().find(|b| b.account == *account) {
            // Another AI's id isn't this one's business.
            let which = if b.identity == identity {
                b.id.to_string()
            } else {
                "one".to_owned()
            };
            return Err(refused(
                "already_open",
                format!("an account has one visit at a time, and {which} isn't over"),
            ));
        }
        let flood = flooded(tx.conn(), identity, who.brake_from, self.config(), now).await?;
        let current = current_key(tx.conn(), identity).await?.map(|k| k.key);
        let no = if flood {
            Some((
                "flood_brake",
                "too many requests in a short time".to_owned(),
            ))
        } else if current.is_none() || current != rule.key() {
            Some(("key_not_pinned", refusal_words("key_not_pinned").to_owned()))
        } else if ask.minutes > rule.max_minutes {
            let e = VisitError::TooLong(rule.max_minutes);
            Some((e.rule(), e.to_string()))
        } else {
            None
        };
        let id = SshVisitId::from_ulid(crate::ulid(now));
        let rule = no.as_ref().map(|(r, _)| *r);
        sqlx::query(
            "INSERT INTO ssh_requests
               (id, host_id, identity_id, account, asked_minutes, reason, state, created_at, decided_at, refusal_rule)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(host.to_string())
        .bind(identity.to_string())
        .bind(account)
        .bind(ask.minutes)
        .bind(reason.as_str())
        .bind(if rule.is_some() { "refused" } else { "pending" })
        .bind(now)
        .bind(rule.map(|_| now))
        .bind(rule)
        .execute(tx.conn())
        .await?;
        let kind = if rule.is_some() {
            "ssh.refused"
        } else {
            "ssh.requested"
        };
        let mut ev = event(kind, Actor::Identity(identity))
            .subject(id)
            .with("host", host.to_string())
            .with("account", account.as_str())
            .with("minutes", ask.minutes);
        if let Some(r) = rule {
            ev = ev.with("rule", r);
        }
        tx.append_event(ev).await?;
        if flood {
            pause_identity_in(&mut tx, identity, Actor::System, FLOOD_PAUSE, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        if flood {
            return Err(LendError::IdentityPaused {
                at_ms: now,
                reason: FLOOD_PAUSE.into(),
            });
        }
        if let Some((rule, why)) = no {
            return Err(refused(rule, why));
        }
        self.visit_get(identity, id).await
    }

    /// A request of this AI's.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another's or none.
    pub async fn visit_get(
        &self,
        identity: IdentityId,
        id: SshVisitId,
    ) -> Result<VisitView, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        visit_request(&mut conn, id)
            .await?
            .filter(|r| r.identity == identity)
            .ok_or(LendError::NotFound)
    }

    /// Waits up to `wait`, 30 seconds at most, until there is something for the AI to do.
    ///
    /// # Errors
    ///
    /// As [`Lender::visit_get`].
    pub async fn visit_wait(
        &self,
        identity: IdentityId,
        id: SshVisitId,
        wait: Duration,
    ) -> Result<VisitView, LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.visit_get(identity, id).await?;
            if !r.is_waiting() || tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Ok(r);
            }
        }
    }

    /// This AI's requests and visits that aren't over.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn visits(&self, identity: IdentityId) -> Result<Vec<VisitView>, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        live_visits(&mut conn, Some(identity), None).await
    }

    /// The AI is done, or gave up waiting. Works while paused or shut down. Once it is over, this changes nothing.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn visit_done(
        &self,
        identity: IdentityId,
        id: SshVisitId,
    ) -> Result<VisitView, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = visit_request(tx.conn(), id)
            .await?
            .filter(|r| r.identity == identity)
            .ok_or(LendError::NotFound)?;
        let by = Actor::Identity(identity);
        if r.state == RootState::Pending {
            decide(&mut tx, id, "cancelled", None, None, now).await?;
            tx.append_event(event("ssh.cancelled", by).subject(id))
                .await?;
        } else {
            stop(&mut tx, &r, by, "given back", now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        self.visit_get(identity, id).await
    }

    /// A person says no. Needs no step-up. Counts towards the decline brake, together with other requests.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn visit_decline(&self, id: SshVisitId, by: PersonId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        decide(&mut tx, id, "declined", Some(by), None, now).await?;
        tx.append_event(
            event("ssh.declined", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string()),
        )
        .await?;
        let who = identity_row(tx.conn(), r.identity).await?;
        if decline_brake(tx.conn(), r.identity, who.brake_from, self.config()).await? {
            let why = crate::DECLINE_PAUSE;
            pause_identity_in(&mut tx, r.identity, Actor::System, why, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// A person wants a visit over. Needs no step-up.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when there is nothing to end.
    pub async fn visit_take_back(&self, id: SshVisitId, by: PersonId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = visit_request(tx.conn(), id)
            .await?
            .filter(|r| matches!(r.phase(), "opening" | "open"))
            .ok_or(LendError::NotFound)?;
        stop(&mut tx, &r, Actor::Person(by), "taken back", self.now()).await?;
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
    /// [`LendError::BadInput`] while the machine hasn't looked, for no time, or for more than was asked for.
    pub async fn visit_approvable(
        &self,
        conn: &mut SqliteConnection,
        id: SshVisitId,
        minutes: u32,
    ) -> Result<(VisitView, VisitDoc), LendError> {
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
        let doc = r.visit_doc.as_deref().ok_or(LendError::BadInput(
            "the machine hasn't looked at the request yet",
        ))?;
        let doc = VisitDoc::parse(doc).map_err(|_| corrupt("visit document"))?;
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

    /// Approves a visit inside the step-up's transaction. Call [`Lender::root_decided`] once it is committed.
    ///
    /// # Errors
    ///
    /// As [`Lender::visit_approvable`], and [`LendError::TermsChanged`] if the proof is not for this request.
    pub async fn visit_approve_in(
        &self,
        tx: &mut WriteTx,
        id: SshVisitId,
        minutes: u32,
        by: PersonId,
        proof_id: &str,
    ) -> Result<(), LendError> {
        let (r, _) = self.visit_approvable(tx.conn(), id, minutes).await?;
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM step_up_proofs WHERE id = ? AND action = ? AND subject = ? AND person_id = ?)",
        )
        .bind(proof_id)
        .bind(SSH_APPROVE_ACTION)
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
            event("ssh.approved", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string())
                .with("minutes", minutes)
                .with("proof", proof_id),
        )
        .await?;
        Ok(())
    }

    /// Everything this machine has to do about visits now. What isn't in it is over.
    async fn visit_work_now(&self, host: HostId) -> Result<Vec<VisitWork>, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let stopped = match not_stopped(&mut conn).await {
            Ok(()) => false,
            Err(LendError::Halted(_)) => true,
            Err(e) => return Err(e),
        };
        let fresh = |r: &VisitView| self.now() - r.created_ms <= ROOT_TTL_MS;
        let live = live_visits(&mut conn, None, Some(host)).await?;
        let one = |r: VisitView| match &r.visit {
            Some(v) if v.recalled || stopped => Some(VisitWork::End(r.id)),
            Some(_) => Some(VisitWork::Keep(r.id)),
            None if stopped || !fresh(&r) => None,
            None if r.state == RootState::Approved => Some(VisitWork::Open(r)),
            None => r.visit_doc.is_none().then_some(VisitWork::Look(r)),
        };
        Ok(live.into_iter().filter_map(one).collect())
    }

    /// Waits up to `wait`, 30 seconds at most, until there is something to do for the machine, or a visit that was
    /// open isn't any more.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn visit_work(
        &self,
        host: HostId,
        wait: Duration,
    ) -> Result<Vec<VisitWork>, LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        let mut before = None;
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let work = self.visit_work_now(host).await?;
            let quiet = work.iter().all(|w| matches!(w, VisitWork::Keep(_)));
            let now = tokio::time::Instant::now();
            if !quiet || before.is_some_and(|n| n != work.len()) || now >= deadline {
                return Ok(work);
            }
            before = Some(work.len());
            // A halt wakes nobody, so look again now and then.
            let _ = tokio::time::timeout_at(deadline.min(now + LOOK_AGAIN), notified).await;
        }
    }

    /// Takes the document that a machine's helper wrote for a request. The same one again changes nothing.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`]; [`LendError::BadInput`] when it isn't about this request;
    /// [`LendError::TermsChanged`] when the machine goes by other rules. The request is refused then.
    pub async fn visit_written(
        &self,
        host: HostId,
        id: SshVisitId,
        text: String,
    ) -> Result<(), LendError> {
        let doc = VisitDoc::parse(&text)
            .map_err(|_| LendError::BadInput("the visit document is not in the expected form"))?;
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        if r.host != host {
            return Err(LendError::NotFound);
        }
        if r.visit_doc.as_ref() == Some(&text) {
            return Ok(());
        }
        if r.visit_doc.is_some()
            || doc.id != id
            || doc.host != host
            || doc.identity != r.identity
            || doc.account != r.account
            || doc.minutes != r.asked_minutes
        {
            return Err(LendError::BadInput(
                "the visit document is not for this request",
            ));
        }
        let section = newest_section(tx.conn(), host).await?;
        let verdict = if doc.serial == section.serial {
            doc.check(&section)
        } else {
            Err(VisitError::Mismatch)
        };
        if let Err(e) = verdict {
            refuse(&mut tx, &r, e.rule(), self.now()).await?;
            tx.commit().await?;
            self.inner.decided.notify_waiters();
            return Err(LendError::TermsChanged);
        }
        sqlx::query("UPDATE ssh_requests SET visit_doc = ? WHERE id = ?")
            .bind(&text)
            .bind(id.to_string())
            .execute(tx.conn())
            .await?;
        // What the owner will see and sign.
        tx.append_event(
            event("ssh.checked", Actor::System)
                .subject(id)
                .with("host", host.to_string())
                .with("visit_sha256", hex(&Sha256::digest(text.as_bytes()))),
        )
        .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// Records that the machine refused a request.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`]; [`LendError::BadInput`] for what isn't a rule.
    pub async fn visit_refused(
        &self,
        host: HostId,
        id: SshVisitId,
        rule: String,
    ) -> Result<(), LendError> {
        if !is_rule(&rule) {
            return Err(LendError::BadInput("that is not a rule"));
        }
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        if r.host != host {
            return Err(LendError::NotFound);
        }
        refuse(&mut tx, &r, &rule, self.now()).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// Records that a machine is about to let an AI in. The helper lets nobody in unless this succeeds.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::IdentityPaused`]; [`LendError::Halted`]; [`LendError::RequestDecided`]
    /// when it isn't approved, is over 15 minutes old or was started before; [`LendError::NotRecorded`].
    pub async fn visit_start(&self, host: HostId, id: SshVisitId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = visit_request(tx.conn(), id)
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
        if r.visit.is_some()
            || r.failed_why.is_some()
            || r.state != RootState::Approved
            || now - r.created_ms > ROOT_TTL_MS
        {
            return Err(LendError::RequestDecided);
        }
        if !matches!(
            crate::recorded(tx.conn(), host, now).await?,
            Recorded::Yes { .. }
        ) {
            return Err(LendError::NotRecorded);
        }
        sqlx::query("INSERT INTO ssh_visits (request_id, started_at) VALUES (?, ?)")
            .bind(id.to_string())
            .bind(now)
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Records what a machine did with a visit. Works while paused or shut down. Sending the same report twice is fine.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when `host` has no such approved request; [`LendError::RequestDecided`] when it is over;
    /// [`LendError::BadInput`].
    pub async fn visit_report(
        &self,
        host: HostId,
        id: SshVisitId,
        report: VisitReport,
    ) -> Result<(), LendError> {
        match &report {
            VisitReport::Ended { why, .. } if !is_rule(why) => {
                return Err(LendError::BadInput("that is not a reason"));
            }
            VisitReport::Opened { host_keys, port }
                if *port == 0
                    || !(1..=MAX_HOST_KEYS).contains(&host_keys.len())
                    || !host_keys.iter().all(|k| is_host_key(k)) =>
            {
                return Err(LendError::BadInput(
                    "the host keys or the port are not valid",
                ));
            }
            _ => {}
        }
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = visit_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host && r.state == RootState::Approved)
            .ok_or(LendError::NotFound)?;
        let ended = matches!(report, VisitReport::Ended { .. });
        if r.phase() == "ended" {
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
        let key = id.to_string();
        let (sql, news) = match (&report, &r.visit) {
            // It was approved, and never let anyone in.
            (VisitReport::Ended { why, .. }, None) => (
                sqlx::query("UPDATE ssh_requests SET failed_at = ?2, failed_why = ?3 WHERE id = ?1")
                    .bind(key)
                    .bind(now)
                    .bind(why),
                ev("ssh.ended").with("why", why.as_str()),
            ),
            (_, None) => return Err(LendError::NotFound),
            (VisitReport::Ended { why, programs_ended }, Some(_)) => (
                sqlx::query(
                    "UPDATE ssh_visits SET state = 'ended', stuck_at = NULL, ended_at = ?2, ended_why = ?3,
                            programs_ended = ?4 WHERE request_id = ?1",
                )
                .bind(key)
                .bind(now)
                .bind(why)
                .bind(programs_ended),
                ev("ssh.ended")
                    .with("why", why.as_str())
                    .with("programs_ended", *programs_ended),
            ),
            (VisitReport::Opened { .. }, Some(v)) if v.state == VisitState::Open => return Ok(()),
            (VisitReport::Opened { host_keys, port }, Some(_)) => (
                sqlx::query(
                    "UPDATE ssh_visits SET state = 'open', opened_at = max(?2, started_at), host_keys = ?3, port = ?4,
                            ends_at = max(?2, started_at) + 60000 * (SELECT minutes FROM ssh_requests WHERE id = ?1)
                      WHERE request_id = ?1",
                )
                .bind(key)
                .bind(now)
                .bind(serde_json::to_string(host_keys).unwrap_or_default())
                .bind(port),
                ev("ssh.opened"),
            ),
            (VisitReport::Stuck, Some(v)) if v.stuck => return Ok(()),
            (VisitReport::Stuck, Some(_)) => (
                sqlx::query("UPDATE ssh_visits SET stuck_at = ?2 WHERE request_id = ?1")
                    .bind(key)
                    .bind(now),
                ev("ssh.stuck").with("why", "the machine could not end all of it"),
            ),
        };
        sql.execute(tx.conn()).await?;
        tx.append_event(news).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// Records that programs ran under an account for visits while it had none, and were ended.
    /// Returns whether the owner should hear of it, which is once an hour for a machine.
    ///
    /// # Errors
    ///
    /// [`LendError::BadInput`] when the account isn't one of the machine's in the rules.
    pub async fn visit_stray(
        &self,
        host: HostId,
        account: String,
        programs_ended: u32,
    ) -> Result<bool, LendError> {
        let mut tx = self.store().begin_write().await?;
        let section = newest_section(tx.conn(), host).await?;
        let grant = section
            .accounts
            .get(&account)
            .filter(|_| is_account(&account));
        let grant = grant.ok_or(LendError::BadInput("the rules name no such account"))?;
        let lately: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM events WHERE kind = 'ssh.stray' AND subject = ? AND at_ms > ?)",
        )
        .bind(host.to_string())
        .bind(self.now() - STRAY_ALERT_MS)
        .fetch_one(tx.conn())
        .await?;
        tx.append_event(
            event("ssh.stray", Actor::System)
                .subject(host)
                .with("account", account)
                .with("identity", grant.identity.to_string())
                .with("programs_ended", programs_ended),
        )
        .await?;
        tx.commit().await?;
        Ok(!lately)
    }

    /// Expires requests that nobody answered in 15 minutes, and approvals that no machine used in that time. Notes the
    /// visits that should be over and whose machine didn't say so.
    pub(crate) async fn sweep_visits(&self, now: i64) -> Result<(), LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let live = live_visits(&mut conn, None, None).await?;
        let silent: Vec<String> = sqlx::query_scalar(
            "SELECT request_id FROM ssh_visits WHERE state <> 'ended' AND stuck_at IS NULL AND due_at <= ?",
        )
        .bind(now - SILENCE_MS)
        .fetch_all(&mut *conn)
        .await?;
        drop(conn);
        let old: Vec<_> = live
            .iter()
            .filter(|r| r.visit.is_none() && now - r.created_ms > ROOT_TTL_MS)
            .collect();
        if old.is_empty() && silent.is_empty() {
            return Ok(());
        }
        let mut tx = self.store().begin_write().await?;
        for r in old {
            // It may have moved on since it was read above.
            let Some(r) = visit_request(tx.conn(), r.id).await? else {
                continue;
            };
            if r.visit.is_none() {
                let why = if r.state == RootState::Pending {
                    "nobody answered in time"
                } else {
                    "the machine did not open it in time"
                };
                stop(&mut tx, &r, Actor::System, why, now).await?;
            }
        }
        for id in silent {
            let done = sqlx::query(
                "UPDATE ssh_visits SET stuck_at = ? WHERE request_id = ? AND state <> 'ended' AND stuck_at IS NULL",
            )
            .bind(now)
            .bind(&id)
            .execute(tx.conn())
            .await?;
            if done.rows_affected() > 0 {
                tx.append_event(
                    event("ssh.stuck", Actor::System)
                        .subject(&id)
                        .with("why", "the machine did not say that the visit is over"),
                )
                .await?;
            }
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }
}

async fn pending(conn: &mut SqliteConnection, id: SshVisitId) -> Result<VisitView, LendError> {
    let r = visit_request(conn, id).await?.ok_or(LendError::NotFound)?;
    if r.state != RootState::Pending {
        return Err(LendError::RequestDecided);
    }
    Ok(r)
}

async fn refuse(tx: &mut WriteTx, r: &VisitView, rule: &str, now: i64) -> Result<(), LendError> {
    sqlx::query(
        "UPDATE ssh_requests SET state = 'refused', decided_at = max(created_at, ?), refusal_rule = ? WHERE id = ?",
    )
    .bind(now)
    .bind(rule)
    .bind(r.id.to_string())
    .execute(tx.conn())
    .await?;
    tx.append_event(
        event("ssh.refused", Actor::Identity(r.identity))
            .subject(r.id)
            .with("host", r.host.to_string())
            .with("account", r.account.as_str())
            .with("rule", rule),
    )
    .await?;
    Ok(())
}

async fn decide(
    tx: &mut WriteTx,
    id: SshVisitId,
    state: &str,
    by: Option<PersonId>,
    given: Option<(&str, u32)>,
    now: i64,
) -> Result<(), LendError> {
    let done = sqlx::query(
        "UPDATE ssh_requests SET state = ?, decided_at = max(created_at, ?), decided_by = ?, proof_id = ?, minutes = ?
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
