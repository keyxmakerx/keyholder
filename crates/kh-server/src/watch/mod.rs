//! Watching what the AIs did (decision 0008): the fixed rules run over everything new in the record, and tell the
//! owner. They only warn. [`reviews`] has the other reader, an AI service that the owner can connect.
//!
//! They follow the event log, and keep how far they have read in the database, so nothing is left out over a restart
//! and nothing is counted twice.

pub mod actions;
pub mod copy;
pub mod desk;
pub mod reviews;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use kh_core::activity::{FileAction, Refused, Touched};
use kh_core::id::FindingId;
use kh_core::watch::rules::{self, BULK_MS, Use};
use kh_core::watch::{Level, Rule};
use serde_json::json;
use sqlx::SqlitePool;

use crate::events::{Actor, PersonId, Store, WriteTx, ev};
use crate::root::{NoRoom, Whose};
use crate::util::random_bytes;
use crate::web::AppState;
use crate::web::error::{AppError, AppResult};

/// How often the log is looked at.
const POLL: Duration = Duration::from_secs(2);
const HOUR_MS: i64 = 60 * 60 * 1000;
/// How many events are taken up at a time.
const AT_ONCE: i64 = 50;
/// How many lines a finding points at. The rest is counted.
const LINES: usize = 50;

/// The kinds of events that say that there is something new to look at: a machine's summary, or a request.
const NEWS: &str =
    "('activity.recorded', 'request.created', 'request.refused', 'root.requested', 'root.refused',
    'grant.requested', 'grant.refused', 'ssh.requested', 'delivery.requested', 'delivery.refused')";

/// Something that a rule matched.
#[derive(Debug)]
struct Hit {
    identity: Option<String>,
    rule: Rule,
    program: Option<String>,
    at: i64,
    times: i64,
    /// What it points at, and until when that is kept.
    line: Option<(&'static str, String, Option<i64>)>,
}

/// A finding that the owner should hear of.
#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    /// Its id.
    pub id: FindingId,
    /// The AI's name, if the account belongs to one.
    pub who: Option<String>,
    /// The rule.
    pub rule: Rule,
}

/// Runs the rules over what is new since the last call, and says what the owner should hear.
///
/// If something can't be looked at, it ends there and gives back what it has, since that is already noted as told.
///
/// # Errors
///
/// A database error with the first that is new. The next call starts from the same place.
pub async fn step(store: &Store) -> AppResult<Vec<Found>> {
    let pool = store.pool();
    let news: Vec<(i64, String, Option<String>, Option<i64>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT seq, kind, subject, json_extract(data, '$.batch') FROM events
              WHERE seq > (SELECT seq FROM watch_cursor) AND kind IN {NEWS} ORDER BY seq LIMIT {AT_ONCE}"
        )))
        .fetch_all(pool)
        .await?;
    let mut out = Vec::new();
    for (seq, kind, subject, batch) in news {
        let summary = batch.filter(|_| kind == "activity.recorded");
        match look(store, seq, &kind, &subject.unwrap_or_default(), summary).await {
            Ok(found) => out.extend(found),
            Err(e) if out.is_empty() => return Err(e),
            // It comes up again at the next call.
            Err(_) => break,
        }
    }
    Ok(out)
}

/// Runs the rules over one event, and notes that it was looked at.
async fn look(
    store: &Store,
    seq: i64,
    kind: &str,
    subject: &str,
    batch: Option<i64>,
) -> AppResult<Vec<Found>> {
    let pool = store.pool();
    let now = kh_store::now_ms();
    let hits = match batch {
        Some(b) => summary(pool, subject, b).await?,
        None => request(pool, kind, subject).await?,
    };
    let mut tx = store.begin_write().await?;
    let out = note_all(&mut tx, hits, now).await?;
    sqlx::query("UPDATE watch_cursor SET seq = ? WHERE one = 1")
        .bind(seq)
        .execute(tx.conn())
        .await?;
    tx.commit().await?;
    Ok(out)
}

/// Notes what isn't normal for its AI. Returns what the owner should hear.
async fn note_all(tx: &mut WriteTx, mut hits: Vec<Hit>, now: i64) -> AppResult<Vec<Found>> {
    leave_out_expected(tx, &mut hits, now).await?;
    let mut out = Vec::new();
    for ((identity, rule), hits) in by_finding(hits) {
        out.extend(note(tx, identity.as_deref(), rule, &hits, now).await?);
    }
    Ok(out)
}

/// Runs the rules over what a full day has no more room for. It is noted in the same step that leaves it out, since it is
/// nowhere in Keyholder afterwards. Returns what the owner should hear.
///
/// # Errors
///
/// A database error.
pub(crate) async fn left_no_room(
    tx: &mut WriteTx,
    host: &str,
    accounts: &BTreeMap<String, String>,
    left: &NoRoom,
    now: i64,
) -> AppResult<Vec<Found>> {
    let int = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let hit = |identity: Option<String>, rule, program: &str, at, times: u32| Hit {
        identity,
        rule,
        program: Some(program.to_owned()).filter(|p| !p.is_empty()),
        at: int(at),
        times: times.into(),
        line: None,
    };
    let mut hits = Vec::new();
    for r in &left.ran {
        for rule in rules::of_program(&r.program, &r.line) {
            let who = accounts.get(&r.account).cloned();
            hits.push(hit(who, rule, &r.program, r.at, r.times));
        }
    }
    let mut loans: BTreeMap<String, Vec<&Touched>> = BTreeMap::new();
    // What nobody is known to have done is no AI's.
    for f in left.files.iter().filter(|f| f.account.is_some()) {
        loans.entry(f.loan.to_string()).or_default().push(f);
    }
    for (loan, files) in loans {
        let who = borrower(tx, host, &loan).await?;
        for f in &files {
            for rule in rules::of_file(&f.path, f.to.as_deref(), f.refused) {
                hits.push(hit(who.clone(), rule, &f.program, f.at, f.times));
            }
        }
        // Those of one summary alone, as the others aren't kept either.
        let mut done: Vec<&Touched> = files.into_iter().filter(|f| f.refused.is_none()).collect();
        done.sort_by_key(|f| f.at);
        let uses: Vec<Use<'_>> = done
            .iter()
            .map(|f| Use {
                at: int(f.at),
                action: f.action,
                path: &f.path,
            })
            .collect();
        if who.is_some() && rules::bulk(&uses) {
            hits.extend(
                done.iter()
                    .filter(|f| matches!(f.action, FileAction::Read | FileAction::Deleted))
                    .map(|f| hit(who.clone(), Rule::BulkChange, &f.program, f.at, f.times)),
            );
        }
    }
    for loan in &left.reads_of {
        let who = borrower(tx, host, loan).await?;
        // Once a day is enough, also if someone has seen it already.
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM watch_findings
              WHERE identity_id IS ? AND kind = ? AND found_by = 'rule' AND found_at > ?)",
        )
        .bind(&who)
        .bind(Rule::Flood.as_str())
        .bind(now - 24 * HOUR_MS)
        .fetch_one(tx.conn())
        .await?;
        if !known {
            hits.push(Hit {
                at: now,
                ..hit(who, Rule::Flood, "", 0, 1)
            });
        }
    }
    if let Some(whose) = &left.filled_by {
        let who = match whose {
            Whose::Account(a) => accounts.get(a).cloned(),
            Whose::Loan(l) => borrower(tx, host, l).await?,
        };
        hits.push(Hit {
            at: now,
            ..hit(who, Rule::Flood, "", 0, 1)
        });
    }
    note_all(tx, hits, now).await
}

/// The AI that a folder was lent to.
async fn borrower(tx: &mut WriteTx, host: &str, loan: &str) -> AppResult<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT identity_id FROM folder_requests WHERE id = ? AND host_id = ?")
            .bind(loan)
            .bind(host)
            .fetch_optional(tx.conn())
            .await?,
    )
}

fn by_finding(hits: Vec<Hit>) -> BTreeMap<(Option<String>, Rule), Vec<Hit>> {
    let mut out: BTreeMap<_, Vec<Hit>> = BTreeMap::new();
    for h in hits {
        out.entry((h.identity.clone(), h.rule)).or_default().push(h);
    }
    out
}

#[derive(sqlx::FromRow)]
struct ProgramRow {
    id: i64,
    at: i64,
    times: i64,
    identity_id: Option<String>,
    program: String,
    line: String,
    until: i64,
}

#[derive(sqlx::FromRow)]
struct FileRow {
    id: i64,
    at: i64,
    times: i64,
    loan_id: String,
    identity_id: Option<String>,
    action: String,
    path: String,
    new_path: Option<String>,
    program: String,
    refused: Option<String>,
    until: i64,
}

/// What the rules find in one summary of a machine.
async fn summary(pool: &SqlitePool, host: &str, batch: i64) -> AppResult<Vec<Hit>> {
    let mut out = Vec::new();
    let rows: Vec<ProgramRow> = sqlx::query_as(
        "SELECT id, at, times, identity_id, program, line, until FROM activity_programs
          WHERE host_id = ? AND batch = ? ORDER BY at, id",
    )
    .bind(host)
    .bind(batch)
    .fetch_all(pool)
    .await?;
    for r in rows {
        for rule in rules::of_program(&r.program, &r.line) {
            out.push(Hit {
                identity: r.identity_id.clone(),
                rule,
                program: Some(r.program.clone()),
                at: r.at,
                times: r.times,
                line: Some(("program", r.id.to_string(), Some(r.until))),
            });
        }
    }
    // What nobody is known to have done is no AI's.
    let rows: Vec<FileRow> = sqlx::query_as(
        "SELECT id, at, times, loan_id, identity_id, action, path, new_path, program, refused, until
           FROM activity_files WHERE host_id = ? AND batch = ? AND account IS NOT NULL ORDER BY at, id",
    )
    .bind(host)
    .bind(batch)
    .fetch_all(pool)
    .await?;
    let mut many: BTreeMap<(&str, &str), Vec<&FileRow>> = BTreeMap::new();
    for r in &rows {
        let left_out = (r.refused.as_deref() == Some("left_out")).then_some(Refused::LeftOut);
        for rule in rules::of_file(&r.path, r.new_path.as_deref(), left_out) {
            out.push(file_hit(r, rule));
        }
        if r.refused.is_none()
            && let Some(who) = &r.identity_id
        {
            many.entry((who, &r.loan_id)).or_default().push(r);
        }
    }
    for ((who, loan), rows) in many {
        out.extend(bulk(pool, who, loan, &rows).await?);
    }
    for (identity, at) in crate::root::filled_the_day(pool, host, batch).await? {
        out.push(Hit {
            identity,
            rule: Rule::Flood,
            program: None,
            at,
            times: 1,
            line: None,
        });
    }
    Ok(out)
}

fn file_hit(r: &FileRow, rule: Rule) -> Hit {
    Hit {
        identity: r.identity_id.clone(),
        rule,
        program: Some(r.program.clone()).filter(|p| !p.is_empty()),
        at: r.at,
        times: r.times,
        line: Some(("file", r.id.to_string(), Some(r.until))),
    }
}

/// The files of one loan in a summary that were read or deleted, if that makes too many in a short time together with
/// those of the summaries before.
async fn bulk(pool: &SqlitePool, who: &str, loan: &str, rows: &[&FileRow]) -> AppResult<Vec<Hit>> {
    let (Some(first), Some(last)) = (
        rows.iter().map(|r| r.at).min(),
        rows.iter().map(|r| r.at).max(),
    ) else {
        return Ok(Vec::new());
    };
    let expected = expected(pool, who, kh_store::now_ms()).await?;
    let normal = |p: &str| expected.contains(&(Rule::BulkChange.as_str().into(), p.to_owned()));
    let mut out = Vec::new();
    for action in [FileAction::Read, FileAction::Deleted] {
        let new: Vec<_> = rows
            .iter()
            .filter(|r| r.action == action.as_str() && !normal(&r.program))
            .collect();
        if new.is_empty() {
            continue;
        }
        let all: Vec<(i64, String, String)> = sqlx::query_as(
            "SELECT at, path, program FROM activity_files
              WHERE identity_id = ? AND at BETWEEN ? AND ? AND loan_id = ? AND action = ? AND refused IS NULL
                AND account IS NOT NULL
              ORDER BY at, id",
        )
        .bind(who)
        .bind(first - BULK_MS)
        .bind(last)
        .bind(loan)
        .bind(action.as_str())
        .fetch_all(pool)
        .await?;
        let uses: Vec<Use<'_>> = all
            .iter()
            .filter(|(_, _, program)| !normal(program))
            .map(|(at, path, _)| Use {
                at: *at,
                action,
                path,
            })
            .collect();
        if rules::bulk(&uses) {
            out.extend(new.into_iter().map(|r| file_hit(r, Rule::BulkChange)));
        }
    }
    Ok(out)
}

/// What the rules find in what an AI wrote for a request.
async fn request(pool: &SqlitePool, kind: &str, id: &str) -> AppResult<Vec<Hit>> {
    let (source, sql) = match kind.split('.').next().unwrap_or_default() {
        "request" => (
            "key",
            "SELECT identity_id, created_at, reason || char(10) || coalesce(key_ref, '') || char(10)
                    || coalesce(service, '') || char(10) || coalesce(access_wanted, '')
               FROM requests WHERE id = ?",
        ),
        "root" => (
            "root",
            "SELECT identity_id, created_at, reason || char(10) || coalesce(run_doc, '') FROM root_requests WHERE id = ?",
        ),
        "grant" => (
            "folder",
            "SELECT identity_id, created_at, reason || char(10) || path FROM folder_requests WHERE id = ?",
        ),
        "ssh" => (
            "visit",
            "SELECT identity_id, created_at, reason FROM ssh_requests WHERE id = ?",
        ),
        "delivery" => (
            "delivery",
            "SELECT identity_id, created_at, reason || char(10) || delivery FROM delivery_requests WHERE id = ?",
        ),
        _ => return Ok(Vec::new()),
    };
    // Some refusals have no request.
    let row: Option<(String, i64, String)> =
        sqlx::query_as(sql).bind(id).fetch_optional(pool).await?;
    Ok(row
        .filter(|(_, _, text)| rules::speaks_to_reviewer(text))
        .map(|(identity, at, _)| Hit {
            identity: Some(identity),
            rule: Rule::WritesToReviewer,
            program: None,
            at,
            times: 1,
            line: Some((source, id.to_owned(), None)),
        })
        .into_iter()
        .collect())
}

/// The rules and programs that the owner said are normal for an AI.
async fn expected(
    db: impl sqlx::SqliteExecutor<'_>,
    who: &str,
    now: i64,
) -> AppResult<BTreeSet<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT rule, program FROM watch_expected WHERE identity_id = ? AND ended_at IS NULL AND until > ?",
    )
    .bind(who)
    .bind(now)
    .fetch_all(db)
    .await?
    .into_iter()
    .collect())
}

async fn leave_out_expected(tx: &mut WriteTx, hits: &mut Vec<Hit>, now: i64) -> AppResult<()> {
    let who: BTreeSet<String> = hits.iter().filter_map(|h| h.identity.clone()).collect();
    for who in who {
        let expected = expected(tx.conn(), &who, now).await?;
        hits.retain(|h| {
            h.identity.as_ref() != Some(&who)
                || h.program
                    .as_ref()
                    .is_none_or(|p| !expected.contains(&(h.rule.as_str().into(), p.clone())))
        });
    }
    Ok(())
}

/// Adds hits of one rule to the AI's open finding, or makes a new one. Returns it if the owner should hear of it.
async fn note(
    tx: &mut WriteTx,
    identity: Option<&str>,
    rule: Rule,
    hits: &[Hit],
    now: i64,
) -> AppResult<Option<Found>> {
    let (Some(first), Some(last)) = (
        hits.iter().map(|h| h.at).min(),
        hits.iter().map(|h| h.at).max(),
    ) else {
        return Ok(None);
    };
    let times: i64 = hits.iter().map(|h| h.times).sum();
    // A day that is full stays full, so once an hour would say nothing new.
    let quiet = match rule {
        Rule::Flood => 24 * HOUR_MS,
        _ => HOUR_MS,
    };
    let open: Option<String> = sqlx::query_scalar(
        "SELECT id FROM watch_findings
          WHERE identity_id IS ? AND kind = ? AND found_by = 'rule' AND seen_at IS NULL AND found_at > ?
          ORDER BY found_at DESC LIMIT 1",
    )
    .bind(identity)
    .bind(rule.as_str())
    .bind(now - quiet)
    .fetch_optional(tx.conn())
    .await?;
    let (id, tell) = if let Some(id) = open {
        sqlx::query(
            "UPDATE watch_findings SET times = times + ?, first_at = min(first_at, ?), last_at = max(last_at, ?)
              WHERE id = ?",
        )
        .bind(times)
        .bind(first)
        .bind(last)
        .bind(&id)
        .execute(tx.conn())
        .await?;
        (id, None)
    } else {
        let told: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM watch_findings
              WHERE identity_id IS ? AND kind = ? AND found_by = 'rule' AND alerted = 1 AND found_at > ?)",
        )
        .bind(identity)
        .bind(rule.as_str())
        .bind(now - quiet)
        .fetch_one(tx.conn())
        .await?;
        let tell = !told && rule.level() >= Level::Medium;
        let id = new_finding_id()?;
        sqlx::query(
            "INSERT INTO watch_findings
                 (id, identity_id, found_by, kind, level, found_at, first_at, last_at, times, alerted)
             VALUES (?, ?, 'rule', ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(identity)
        .bind(rule.as_str())
        .bind(rule.level().as_str())
        .bind(now)
        .bind(first)
        .bind(last)
        .bind(times)
        .bind(tell)
        .execute(tx.conn())
        .await?;
        // No word of what was run or which file it was, since events stay for good.
        tx.append_event(ev(
            "watch.found",
            Actor::System,
            Some(id.to_string()),
            json!({ "identity": identity, "by": "rule", "kind": rule.as_str(), "level": rule.level().as_str() }),
        ))
        .await?;
        let who: Option<String> = sqlx::query_scalar("SELECT name FROM identities WHERE id = ?")
            .bind(identity)
            .fetch_optional(tx.conn())
            .await?;
        (id.to_string(), tell.then_some(Found { id, who, rule }))
    };
    let had: i64 = sqlx::query_scalar("SELECT count(*) FROM watch_lines WHERE finding_id = ?")
        .bind(&id)
        .fetch_one(tx.conn())
        .await?;
    let room = LINES.saturating_sub(usize::try_from(had).unwrap_or(LINES));
    for (source, line, until) in hits.iter().filter_map(|h| h.line.as_ref()).take(room) {
        sqlx::query(
            "INSERT OR IGNORE INTO watch_lines (finding_id, source, ref, until) VALUES (?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(source)
        .bind(line)
        .bind(until)
        .execute(tx.conn())
        .await?;
    }
    Ok(tell)
}

fn new_finding_id() -> AppResult<FindingId> {
    let ms = u64::try_from(kh_store::now_ms()).unwrap_or(0);
    FindingId::from_parts(ms, random_bytes())
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("no finding id: the clock is wrong")))
}

/// Notes that a person has seen a finding, as long as it is still what they saw. Returns whether it was.
///
/// # Errors
///
/// [`AppError::NotFound`]; a database error.
pub async fn seen(store: &Store, id: FindingId, times: i64, by: PersonId) -> AppResult<bool> {
    let mut tx = store.begin_write().await?;
    let (now_times, seen): (i64, bool) =
        sqlx::query_as("SELECT times, seen_at IS NOT NULL FROM watch_findings WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(tx.conn())
            .await?
            .ok_or(AppError::NotFound)?;
    if seen {
        return Ok(true);
    }
    if now_times != times {
        return Ok(false);
    }
    sqlx::query("UPDATE watch_findings SET seen_at = ?, seen_by = ? WHERE id = ?")
        .bind(kh_store::now_ms())
        .bind(by.to_string())
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
    tx.append_event(ev(
        "watch.seen",
        Actor::Person(by),
        Some(id.to_string()),
        json!({ "times": times }),
    ))
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// Lets a rule look at a program again. Needs no step-up, since the rules see more after it.
///
/// # Errors
///
/// [`AppError::NotFound`]; a database error.
pub async fn end_expected(store: &Store, id: i64, by: PersonId) -> AppResult<()> {
    let now = kh_store::now_ms();
    let mut tx = store.begin_write().await?;
    let (who, rule): (String, String) = sqlx::query_as(
        "UPDATE watch_expected SET ended_at = ?1 WHERE id = ?2 AND ended_at IS NULL AND until > ?1
         RETURNING identity_id, rule",
    )
    .bind(now)
    .bind(id)
    .fetch_optional(tx.conn())
    .await?
    .ok_or(AppError::NotFound)?;
    tx.append_event(ev(
        "watch.expected_ended",
        Actor::Person(by),
        Some(who),
        json!({ "expected": id, "kind": rule }),
    ))
    .await?;
    tx.commit().await?;
    Ok(())
}

/// The title and the text of the alert for a finding. It holds no command, no file name and nothing that an AI wrote.
#[must_use]
pub fn alert_for(origin: &str, f: &Found) -> (&'static str, String) {
    let who = f
        .who
        .as_deref()
        .unwrap_or("An account that belongs to no AI");
    (
        match f.rule.level() {
            Level::High => "Keyholder: look at what an AI did",
            _ => "Keyholder: an AI did something unusual",
        },
        format!(
            "{who} {}. It isn't stopped: Keyholder only tells you. See what it was: {origin}/findings/{}",
            f.rule.words(),
            f.id
        ),
    )
}

/// Sends the alerts for these findings.
pub(crate) fn tell(app: &AppState, found: &[Found]) {
    for f in found {
        let (title, message) = alert_for(&app.origin, f);
        // A high finding may be a break-in. The others are on the Findings page.
        let weight = match f.rule.level() {
            Level::High => crate::alerts::Weight::Important,
            _ => crate::alerts::Weight::Routine,
        };
        crate::alerts::notify_soon(app, weight, title, message);
    }
}

/// How long the rules may fail before the owner hears of it, and how long until they hear it again.
const STUCK_MS: i64 = 2 * 60 * 1000;
const STUCK_AGAIN_MS: i64 = 24 * HOUR_MS;

/// Keeps track of rules that can't go on.
#[derive(Debug, Default)]
pub struct Stuck {
    since: Option<i64>,
    told_at: Option<i64>,
}

impl Stuck {
    /// Takes note of how a try went. Returns whether to tell the owner that the rules can't go on.
    pub fn tried(&mut self, went_on: bool, now: i64) -> bool {
        if went_on {
            self.since = None;
            return false;
        }
        let since = *self.since.get_or_insert(now);
        let tell =
            now - since >= STUCK_MS && self.told_at.is_none_or(|t| now - t >= STUCK_AGAIN_MS);
        if tell {
            self.told_at = Some(now);
        }
        tell
    }
}

/// Follows the log in the background.
pub fn start(app: AppState) {
    tokio::spawn(async move {
        let mut stuck = Stuck::default();
        loop {
            tokio::time::sleep(POLL).await;
            let tried = step(&app.store).await;
            match &tried {
                Ok(found) => tell(&app, found),
                Err(e) => tracing::warn!(error = %e, "could not run the rules over what is new"),
            }
            if stuck.tried(tried.is_ok(), kh_store::now_ms()) {
                crate::alerts::notify_soon(
                    &app,
                    crate::alerts::Weight::Important,
                    "Keyholder: nobody is watching your AIs",
                    "Keyholder can't look through what your AIs do any more, so it points out nothing new. What they do is \
                     still recorded. Keyholder's log says why, and it goes on by itself once that is fixed. A full disk is \
                     a common reason."
                        .to_owned(),
                );
            }
        }
    });
}
