//! The audit match: what the vault's own log says happened, against what was approved.
//!
//! Every use is recorded before the vault is asked, and every loan before its token is minted. So
//! each read in the vault's log must be a use recorded here within the last minute, by the loan's
//! own token and for the loan's own key, and each loan token minted must belong to a loan. The
//! match does not trust the use id that Keyholder sends along: whoever holds a loan token could
//! send one too.
//!
//! What does not match is a finding. Lending halts while a finding waits for a person, the token
//! behind it is revoked if it is a loan's, and the server sends an alert. This finds a stolen
//! vault token or loan token; halting does not take a stolen vault token away.
//!
//! The other way round is not a finding: a use may have no read, because the vault refused it or
//! never got it. But a loan whose mint never shows up means Keyholder is not seeing the vault's
//! log, and that halts too.

use kh_core::event::Actor;
use kh_core::id::{KeyId, LoanId, PersonId};
use kh_core::model::LoanEnd;
use kh_store::{StoreError, WriteTx};
use kh_vault::auditlog::{Batch, Cursor, Entry, What};
use sqlx::sqlite::SqliteConnection;

use crate::backend::Backend;
use crate::takeback::end_in;
use crate::{LendError, Lender, event};

/// How long after its use was recorded a read may reach the vault. A read is given up after 30
/// seconds at most.
pub const USE_WINDOW_MS: i64 = 60_000;
/// How far the vault's clock may be from Keyholder's.
pub const CLOCK_SKEW_MS: i64 = 5_000;
/// How long a mint waits for its loan: from the loan's row to the mint, and from the mint to the
/// loan storing the accessor.
pub const MINT_WINDOW_MS: i64 = 120_000;
/// How long a loan's mint may take to show up in the log, and how long the log may be unreadable.
pub const BLIND_AFTER_MS: i64 = 120_000;
/// The longest finding, in characters.
const FINDING_MAX: usize = 500;

/// What one step of the match found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditReport {
    /// New findings, in words. Lending is halted if there are any.
    pub findings: Vec<String>,
    /// Some of the vault's log was lost to the match, and why.
    pub gap: Option<String>,
}

/// A finding that waits for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditFinding {
    /// Its number.
    pub id: i64,
    /// When, in Unix milliseconds.
    pub at_ms: i64,
    /// What did not match.
    pub what: String,
}

/// How the match is doing, for the Now page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditWatch {
    /// Since when reads are matched. `None` until the vault's log shows an accessor.
    pub running_since: Option<i64>,
    /// Why the log can't be followed now.
    pub problem: Option<String>,
}

/// How the match is doing.
///
/// # Errors
///
/// A database error.
pub async fn watch(conn: &mut SqliteConnection) -> Result<AuditWatch, sqlx::Error> {
    let (running_since, problem) =
        sqlx::query_as("SELECT running_since, problem FROM audit_watch WHERE id = 1")
            .fetch_one(conn)
            .await?;
    Ok(AuditWatch {
        running_since,
        problem,
    })
}

/// Findings that wait for a person, oldest first.
///
/// # Errors
///
/// A database error.
pub async fn open_findings(conn: &mut SqliteConnection) -> Result<Vec<AuditFinding>, sqlx::Error> {
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT id, at, what FROM audit_findings WHERE acked_at IS NULL ORDER BY id",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at_ms, what)| AuditFinding { id, at_ms, what })
        .collect())
}

pub(crate) async fn halted_by_finding(conn: &mut SqliteConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_findings WHERE acked_at IS NULL)")
        .fetch_one(conn)
        .await
}

/// Parts of the vault's log that were missed and that no person has seen yet, oldest first. The number is the event's.
///
/// # Errors
///
/// A database error.
pub async fn unseen_gaps(conn: &mut SqliteConnection) -> Result<Vec<AuditFinding>, sqlx::Error> {
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT seq, at_ms, json_extract(data, '$.why') FROM events
         WHERE kind = 'audit.gap'
           AND seq > coalesce((SELECT max(seq) FROM events WHERE kind = 'audit.gap_seen'), 0)
         ORDER BY seq",
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, at_ms, what)| AuditFinding { id, at_ms, what })
        .collect())
}

/// A person has seen every gap there is. The server asks for a passkey first. Returns how many there were.
///
/// # Errors
///
/// A database error.
pub async fn gaps_seen_in(tx: &mut WriteTx, by: PersonId, proof: &str) -> Result<usize, LendError> {
    let gaps = unseen_gaps(tx.conn()).await?;
    if let Some(last) = gaps.last() {
        tx.append_event(
            event("audit.gap_seen", Actor::Person(by))
                .with("gaps", gaps.len())
                .with("last", last.id)
                .with("proof", proof),
        )
        .await?;
    }
    Ok(gaps.len())
}

/// A person has looked at every open finding. The server asks for a passkey first. Returns how
/// many there were.
///
/// # Errors
///
/// A database error.
pub async fn acknowledge_in(
    tx: &mut WriteTx,
    by: PersonId,
    proof: &str,
    now: i64,
) -> Result<u64, LendError> {
    let by = Actor::Person(by);
    let n =
        sqlx::query("UPDATE audit_findings SET acked_at = ?, acked_by = ? WHERE acked_at IS NULL")
            .bind(now)
            .bind(by.to_string())
            .execute(tx.conn())
            .await?
            .rows_affected();
    if n > 0 {
        // Loans from before are settled; the next one must show up again.
        expect_from(tx, now).await?;
        tx.append_event(
            event("audit.acknowledged", by)
                .with("findings", n)
                .with("proof", proof),
        )
        .await?;
    }
    Ok(n)
}

async fn expect_from(tx: &mut WriteTx, now: i64) -> Result<(), LendError> {
    sqlx::query(
        "UPDATE audit_watch SET expect_from = ? WHERE id = 1 AND running_since IS NOT NULL",
    )
    .bind(now)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// The loan a token accessor belongs to.
struct Owner {
    loan: LoanId,
    key: String,
    identity: String,
}

impl<B: Backend> Lender<B> {
    /// Where the audit file was read up to, to go on after a restart.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn audit_cursor(&self) -> Result<Option<Cursor>, LendError> {
        let row: (Option<i64>, Option<i64>, Option<Vec<u8>>) =
            sqlx::query_as("SELECT inode, pos, head FROM audit_watch WHERE id = 1")
                .fetch_one(self.store().pool())
                .await?;
        let (Some(inode), Some(pos), head) = row else {
            return Ok(None);
        };
        let corrupt = || LendError::Store(StoreError::Corrupt("audit cursor"));
        Ok(Some(Cursor {
            inode: inode.cast_unsigned(),
            pos: u64::try_from(pos).map_err(|_| corrupt())?,
            head: head
                .map(|h| <[u8; 32]>::try_from(h).map_err(|_| corrupt()))
                .transpose()?,
        }))
    }

    /// Matches what the follower read, in one transaction with its new place in the file. An
    /// entry seen before is skipped, so a batch can be read again after a failure.
    ///
    /// # Errors
    ///
    /// A database error. The batch must then be read again from [`Lender::audit_cursor`].
    pub async fn match_audit(&self, batch: &Batch) -> Result<AuditReport, LendError> {
        let now = self.now();
        let mut report = AuditReport {
            gap: batch.gap.clone(),
            ..AuditReport::default()
        };
        let mut ended = Vec::new();
        let mut tx = self.store().begin_write().await?;
        let had_problem = sqlx::query(
            "UPDATE audit_watch SET problem = NULL, problem_since = NULL
             WHERE id = 1 AND problem IS NOT NULL",
        )
        .execute(tx.conn())
        .await?
        .rows_affected()
            > 0;
        if had_problem {
            tx.append_event(event("audit.readable", Actor::System))
                .await?;
        }
        if batch.started {
            sqlx::query("UPDATE audit_watch SET started_at = ? WHERE id = 1")
                .bind(now)
                .execute(tx.conn())
                .await?;
        }
        let (started, mut running): (Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT started_at, running_since FROM audit_watch WHERE id = 1")
                .fetch_one(tx.conn())
                .await?;
        if running.is_none() && batch.plain {
            running = Some(now);
            sqlx::query("UPDATE audit_watch SET running_since = ?, expect_from = ? WHERE id = 1")
                .bind(now)
                .bind(now)
                .execute(tx.conn())
                .await?;
            tx.append_event(event("audit.started", Actor::System))
                .await?;
        }
        if let Some(why) = &batch.gap {
            tx.append_event(event("audit.gap", Actor::System).with("why", why.as_str()))
                .await?;
            // A mint may have been in the part that is gone.
            expect_from(&mut tx, now).await?;
        }
        if running.is_some() {
            for e in &batch.entries {
                // An older file can be read again after a gap.
                if e.at_ms < started.unwrap_or(0) - CLOCK_SKEW_MS || seen(&mut tx, e).await? {
                    continue;
                }
                match &e.what {
                    What::Read { key } => {
                        if let Some(loan) = match_read(&mut tx, e, key, now, &mut report).await? {
                            ended.push(loan);
                        }
                    }
                    What::Mint => match_mint(&mut tx, e, now, &mut report).await?,
                }
            }
        }
        settle_waiting(&mut tx, now, &mut report).await?;
        if batch.caught_up {
            find_unseen_loans(&mut tx, now, &mut report).await?;
        }
        if let Some(c) = &batch.cursor {
            sqlx::query("UPDATE audit_watch SET inode = ?, pos = ?, head = ? WHERE id = 1")
                .bind(c.inode.cast_signed())
                .bind(i64::try_from(c.pos).unwrap_or(i64::MAX))
                .bind(c.head.map(|h| h.to_vec()))
                .execute(tx.conn())
                .await?;
        }
        tx.commit().await?;
        for loan in ended {
            self.after_end(loan, true).await?;
        }
        self.revoke_unasked().await?;
        Ok(report)
    }

    /// The audit file could not be read. Halts once that has lasted, if the match was running.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn audit_unreadable(&self, why: &str) -> Result<AuditReport, LendError> {
        let now = self.now();
        let why: String = why.chars().take(300).collect();
        let mut report = AuditReport::default();
        let mut tx = self.store().begin_write().await?;
        let (running, since): (Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT running_since, problem_since FROM audit_watch WHERE id = 1")
                .fetch_one(tx.conn())
                .await?;
        match since {
            None => {
                sqlx::query("UPDATE audit_watch SET problem = ?, problem_since = ? WHERE id = 1")
                    .bind(&why)
                    .bind(now)
                    .execute(tx.conn())
                    .await?;
                tx.append_event(event("audit.unreadable", Actor::System).with("why", why.as_str()))
                    .await?;
            }
            Some(t)
                if running.is_some()
                    && now - t >= BLIND_AFTER_MS
                    && !halted_by_finding(tx.conn()).await? =>
            {
                let what = format!("Keyholder can't read the vault's log: {why}.");
                add_finding(&mut tx, "blind", now, None, what, &mut report).await?;
            }
            Some(_) => return Ok(report),
        }
        tx.commit().await?;
        Ok(report)
    }

    /// Revokes loan tokens nobody asked Keyholder for. Tried again on every step until it works.
    async fn revoke_unasked(&self) -> Result<(), LendError> {
        let left: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT audit_id, accessor FROM audit_entries
             WHERE kind = 'mint' AND state IN ('orphan', 'mismatch') AND revoked_at IS NULL",
        )
        .fetch_all(self.store().pool())
        .await?;
        for (id, accessor) in left {
            let Some(accessor) = accessor else { continue };
            if self.backend().revoke(&accessor).await.is_err() {
                continue;
            }
            let mut tx = self.store().begin_write().await?;
            sqlx::query("UPDATE audit_entries SET revoked_at = ? WHERE audit_id = ?")
                .bind(self.now())
                .bind(&id)
                .execute(tx.conn())
                .await?;
            tx.append_event(event("audit.token_revoked", Actor::System).with("audit_id", id))
                .await?;
            tx.commit().await?;
        }
        Ok(())
    }
}

async fn seen(tx: &mut WriteTx, e: &Entry) -> Result<bool, LendError> {
    Ok(
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM audit_entries WHERE audit_id = ?)")
            .bind(&e.audit_id)
            .fetch_one(tx.conn())
            .await?,
    )
}

async fn add_entry(
    tx: &mut WriteTx,
    e: &Entry,
    state: &str,
    loan: Option<LoanId>,
    use_id: Option<&str>,
) -> Result<(), LendError> {
    let kind = match e.what {
        What::Read { .. } => "read",
        What::Mint => "mint",
    };
    sqlx::query(
        "INSERT INTO audit_entries (audit_id, kind, at, accessor, state, loan_id, use_id)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&e.audit_id)
    .bind(kind)
    .bind(e.at_ms)
    .bind(e.accessor.as_ref().filter(|a| a.len() <= 128))
    .bind(state)
    .bind(loan.map(|l| l.to_string()))
    .bind(use_id)
    .execute(tx.conn())
    .await?;
    Ok(())
}

async fn add_finding(
    tx: &mut WriteTx,
    kind: &str,
    at: i64,
    audit_id: Option<&str>,
    what: String,
    report: &mut AuditReport,
) -> Result<(), LendError> {
    let what: String = what.chars().take(FINDING_MAX).collect();
    sqlx::query("INSERT INTO audit_findings (at, kind, what, audit_id) VALUES (?, ?, ?, ?)")
        .bind(at)
        .bind(kind)
        .bind(&what)
        .bind(audit_id)
        .execute(tx.conn())
        .await?;
    let mut ev = event("audit.mismatch", Actor::System)
        .with("kind", kind)
        .with("at_ms", at)
        .with("what", what.as_str());
    if let Some(id) = audit_id {
        ev = ev.with("audit_id", id);
    }
    tx.append_event(ev).await?;
    report.findings.push(what);
    Ok(())
}

/// The key as a person knows it.
async fn key_name(tx: &mut WriteTx, key: &str) -> Result<String, LendError> {
    let row: Option<(String, bool)> = match KeyId::parse(key) {
        Ok(id) => {
            sqlx::query_as("SELECT name, canary FROM keys WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(tx.conn())
                .await?
        }
        Err(_) => None,
    };
    Ok(match row {
        Some((name, false)) => format!("The key {name}"),
        Some((name, true)) => format!("The decoy key {name}"),
        None => "A key Keyholder does not know".to_owned(),
    })
}

fn from(e: &Entry) -> String {
    match e.remote.parse::<std::net::IpAddr>() {
        Ok(ip) => format!("from {ip}"),
        Err(_) => "from an unknown address".to_owned(),
    }
}

/// Matches one read. Returns the loan it took back, if the read was made with a loan's token and
/// that loan was still open.
async fn match_read(
    tx: &mut WriteTx,
    e: &Entry,
    key: &str,
    now: i64,
    report: &mut AuditReport,
) -> Result<Option<LoanId>, LendError> {
    let owner = match &e.accessor {
        None => None,
        Some(a) => {
            let row: Option<(String, String, String)> = sqlx::query_as(
                "SELECT l.id, l.key_id, i.name FROM loans l JOIN identities i ON i.id = l.identity_id
                 WHERE l.token_accessor = ?",
            )
            .bind(a)
            .fetch_optional(tx.conn())
            .await?;
            row.map(|(loan, key, identity)| {
                Ok::<_, LendError>(Owner {
                    loan: LoanId::parse(&loan)
                        .map_err(|_| LendError::Store(StoreError::Corrupt("loan id")))?,
                    key,
                    identity,
                })
            })
            .transpose()?
        }
    };
    if let Some(o) = &owner
        && o.key == key
    {
        // The oldest use that no read has yet: each use covers one read.
        let use_id: Option<String> = sqlx::query_scalar(
            "SELECT u.id FROM uses u
             WHERE u.loan_id = ? AND u.at BETWEEN ? AND ?
               AND NOT EXISTS (SELECT 1 FROM audit_entries a WHERE a.use_id = u.id)
             ORDER BY u.n LIMIT 1",
        )
        .bind(o.loan.to_string())
        .bind(e.at_ms - USE_WINDOW_MS - CLOCK_SKEW_MS)
        .bind(e.at_ms + CLOCK_SKEW_MS)
        .fetch_optional(tx.conn())
        .await?;
        if let Some(u) = use_id {
            add_entry(tx, e, "matched", Some(o.loan), Some(&u)).await?;
            return Ok(None);
        }
    }
    add_entry(tx, e, "mismatch", owner.as_ref().map(|o| o.loan), None).await?;
    let name = key_name(tx, key).await?;
    let from = from(e);
    let mut what = match (&owner, &e.accessor) {
        (None, None) => format!("{name} was read {from}, and the vault hid which token did it."),
        (None, Some(_)) => {
            format!("{name} was read {from} with a token Keyholder did not lend.")
        }
        (Some(o), _) if o.key != key => format!(
            "{name} was read {from} with a token that was lent to {} for another key.",
            o.identity
        ),
        (Some(o), _) => format!(
            "{name} was read {from} with the token of a loan to {}, but Keyholder made no such read.",
            o.identity
        ),
    };
    let mut ended = None;
    if let Some(o) = owner
        && end_in(tx, o.loan, LoanEnd::TakenBack, Actor::System, now).await?
    {
        what.push_str(" That loan was taken back.");
        ended = Some(o.loan);
    }
    add_finding(tx, "read", e.at_ms, Some(&e.audit_id), what, report).await?;
    Ok(ended)
}

/// What a mint with this accessor and time is.
enum Mint {
    /// This loan's own.
    Matched(LoanId),
    /// A loan is still issuing, so the accessor may be stored in a moment.
    Waiting,
    /// This loan ended as lost before Keyholder learned the accessor.
    Orphan(LoanId),
    /// Nobody asked for it.
    Unasked,
}

async fn whose_mint(
    tx: &mut WriteTx,
    accessor: Option<&str>,
    at: i64,
    now: i64,
) -> Result<Mint, LendError> {
    let parse = |id: String| {
        LoanId::parse(&id).map_err(|_| LendError::Store(StoreError::Corrupt("loan id")))
    };
    let Some(accessor) = accessor else {
        return Ok(Mint::Unasked);
    };
    let own: Option<String> = sqlx::query_scalar("SELECT id FROM loans WHERE token_accessor = ?")
        .bind(accessor)
        .fetch_optional(tx.conn())
        .await?;
    if let Some(id) = own {
        return Ok(Mint::Matched(parse(id)?));
    }
    // A loan's row is written before its token is minted. If the vault's answer was lost, by a
    // restart of either side, a loan is left without an accessor. It explains one mint.
    let without: Vec<(String, String)> = sqlx::query_as(
        "SELECT l.id, l.state FROM loans l
         WHERE l.token_accessor IS NULL AND l.created_at BETWEEN ? AND ?
           AND NOT EXISTS (SELECT 1 FROM audit_entries a WHERE a.loan_id = l.id AND a.kind = 'mint')
         ORDER BY l.created_at",
    )
    .bind(at - MINT_WINDOW_MS)
    .bind(at + CLOCK_SKEW_MS)
    .fetch_all(tx.conn())
    .await?;
    if now - at < MINT_WINDOW_MS && without.iter().any(|(_, s)| s == "issuing") {
        return Ok(Mint::Waiting);
    }
    match without.into_iter().find(|(_, s)| s == "ended") {
        Some((id, _)) => Ok(Mint::Orphan(parse(id)?)),
        None => Ok(Mint::Unasked),
    }
}

async fn match_mint(
    tx: &mut WriteTx,
    e: &Entry,
    now: i64,
    report: &mut AuditReport,
) -> Result<(), LendError> {
    match whose_mint(tx, e.accessor.as_deref(), e.at_ms, now).await? {
        Mint::Matched(l) => add_entry(tx, e, "matched", Some(l), None).await,
        Mint::Waiting => add_entry(tx, e, "waiting", None, None).await,
        Mint::Orphan(l) => {
            add_entry(tx, e, "orphan", Some(l), None).await?;
            orphan_event(tx, l).await
        }
        Mint::Unasked => {
            add_entry(tx, e, "mismatch", None, None).await?;
            let mut what = unasked(&from(e));
            if e.accessor.is_none() {
                what = format!(
                    "A loan token was made at the vault {}, and the vault hid which one.",
                    from(e)
                );
            }
            add_finding(tx, "mint", e.at_ms, Some(&e.audit_id), what, report).await
        }
    }
}

fn unasked(from: &str) -> String {
    format!("A loan token was made at the vault {from} that Keyholder did not ask for.")
}

async fn orphan_event(tx: &mut WriteTx, loan: LoanId) -> Result<(), LendError> {
    tx.append_event(event("audit.orphan_mint", Actor::System).subject(loan))
        .await?;
    Ok(())
}

/// Looks again at mints whose loan had not stored its accessor yet.
async fn settle_waiting(
    tx: &mut WriteTx,
    now: i64,
    report: &mut AuditReport,
) -> Result<(), LendError> {
    let waiting: Vec<(String, i64, Option<String>)> = sqlx::query_as(
        "SELECT audit_id, at, accessor FROM audit_entries WHERE state = 'waiting' ORDER BY at",
    )
    .fetch_all(tx.conn())
    .await?;
    for (id, at, accessor) in waiting {
        let (state, loan) = match whose_mint(tx, accessor.as_deref(), at, now).await? {
            Mint::Waiting => continue,
            Mint::Matched(l) => ("matched", Some(l)),
            Mint::Orphan(l) => ("orphan", Some(l)),
            Mint::Unasked => ("mismatch", None),
        };
        sqlx::query("UPDATE audit_entries SET state = ?, loan_id = ? WHERE audit_id = ?")
            .bind(state)
            .bind(loan.map(|l| l.to_string()))
            .bind(&id)
            .execute(tx.conn())
            .await?;
        match (state, loan) {
            ("orphan", Some(l)) => orphan_event(tx, l).await?,
            ("mismatch", _) => {
                let what = unasked("while another was being made");
                add_finding(tx, "mint", at, Some(&id), what, report).await?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// A loan whose mint is not in the log: Keyholder is not reading what the vault writes.
async fn find_unseen_loans(
    tx: &mut WriteTx,
    now: i64,
    report: &mut AuditReport,
) -> Result<(), LendError> {
    let unseen: Option<String> = sqlx::query_scalar(
        "SELECT k.name FROM loans l JOIN keys k ON k.id = l.key_id, audit_watch w
         WHERE w.id = 1 AND l.token_accessor IS NOT NULL
           AND l.created_at > w.expect_from AND l.created_at <= ?
           AND NOT EXISTS (SELECT 1 FROM audit_entries a
                           WHERE a.kind = 'mint' AND a.accessor = l.token_accessor)
         ORDER BY l.created_at LIMIT 1",
    )
    .bind(now - BLIND_AFTER_MS)
    .fetch_optional(tx.conn())
    .await?;
    if let Some(key) = unseen {
        // Once for all of them: a person looks, and loans after this count again.
        expect_from(tx, now).await?;
        let what = format!(
            "The loan of {key} is not in the vault's log, so Keyholder is not seeing what the vault does."
        );
        add_finding(tx, "blind", now, None, what, report).await?;
    }
    Ok(())
}
