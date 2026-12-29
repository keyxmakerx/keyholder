//! What machines say about their recording, and the summaries they send. Decision 0005.

use kh_core::activity::{Batch, FileAction, Ran, Recording, Refused, Touched};
use kh_core::id::HostId;
use kh_core::root::policy::Section;
use kh_core::watch::rules;
use kh_store::{Store, WriteTx};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

use super::alert;
use crate::events::{Actor, ev};
use crate::watch;
use crate::web::AppState;
use crate::web::error::AppResult;

/// How long the rows stay. Their batch and its event stay for good.
const KEEP_MS: i64 = 90 * 24 * 60 * 60 * 1000;
/// How many rows one account's programs may take in a day, and one lent folder's files. What comes after that is only
/// counted, so that no AI can fill the disk with what may not be deleted, or use up the room of another one. Reading a file
/// leaves half of the room to what changes one.
const MOST_A_DAY: i64 = 10_000;
/// How many more rows may be taken by what one of the watcher's rules matches, such as tries to open left-out files, so
/// that nothing else can crowd it out. What comes after these too is still told, without its line.
const FOR_RULES: i64 = 1000;
/// The least time between two alerts of one kind about one loan.
const LOAN_QUIET_MS: i64 = 60 * 60 * 1000;
/// How many rows a whole machine may take in a day.
const MOST_OF_A_MACHINE: i64 = 100_000;
/// And how many more by what a rule matches.
const FOR_RULES_OF_A_MACHINE: i64 = 10_000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// The least time between two alerts of one kind about one machine.
const QUIET_MS: i64 = 15 * 60 * 1000;

/// What a machine's state means for the owner.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    On,
    /// It records, but nothing may start there.
    Beside,
    Off,
}

/// Notes how recording stands on a machine. Returns whether the owner should hear of it.
///
/// # Errors
///
/// A database error.
pub(super) async fn note(
    tx: &mut WriteTx,
    host: HostId,
    (state, lost_at): (Recording, Option<i64>),
    now: i64,
) -> AppResult<bool> {
    let id = host.to_string();
    let before: Option<(String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT state, since, stop_alerted_at FROM host_recording WHERE host_id = ?",
    )
    .bind(&id)
    .fetch_optional(tx.conn())
    .await?;
    let on = state == Recording::On;
    let was = before.as_ref().map(|(s, ..)| s.as_str());
    let of = |s: &str| match Recording::parse(s) {
        Some(Recording::On) => Kind::On,
        Some(Recording::BesideKeyholder) => Kind::Beside,
        _ => Kind::Off,
    };
    let (is, was_kind) = (of(state.as_str()), was.map(of));
    let since = match &before {
        Some((_, since, _)) if was_kind == Some(is) => *since,
        _ => now,
    };
    let last_alert = before.as_ref().and_then(|(_, _, a)| *a);
    // Once for each stop. One that comes too soon after another alert is told when it is still there after that time.
    let tell = !on && last_alert.is_none_or(|a| a < since && now - a > QUIET_MS);
    sqlx::query(
        "INSERT INTO host_recording (host_id, state, since, reported_at, stop_alerted_at, lost_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT (host_id) DO UPDATE
            SET state = ?2, since = ?3, reported_at = ?4, stop_alerted_at = ?5, lost_at = ?6",
    )
    .bind(&id)
    .bind(state.as_str())
    .bind(since)
    .bind(now)
    .bind(if tell { Some(now) } else { last_alert })
    .bind(lost_at)
    .execute(tx.conn())
    .await?;
    if was_kind == Some(Kind::Off) && is != Kind::Off {
        tx.append_event(ev(
            "activity.resumed",
            Actor::System,
            Some(id.clone()),
            json!({ "stopped_since": before.as_ref().map(|(_, since, _)| since) }),
        ))
        .await?;
    } else if on && was_kind == Some(Kind::Beside) {
        // It was recorded all the time.
        tx.append_event(ev(
            "activity.resumed",
            Actor::System,
            Some(id.clone()),
            json!({ "why": Recording::BesideKeyholder.as_str() }),
        ))
        .await?;
    }
    if !on && was != Some(state.as_str()) {
        tx.append_event(ev(
            "activity.stopped",
            Actor::System,
            Some(id),
            json!({ "why": state.as_str() }),
        ))
        .await?;
    }
    Ok(tell)
}

/// Tells the owner that recording has stopped somewhere.
pub(super) fn tell_stopped(app: &AppState, state: Option<Recording>) {
    if state == Some(Recording::BesideKeyholder) {
        alert(
            app,
            "Keyholder: a machine for AIs also runs Keyholder or a vault",
            "On one of your machines, the root helper found Keyholder or a vault. Root there could take every key, so \
             nothing new starts there, and its open folders and SSH visits are closed. A root command that was running \
             goes on. Values that were delivered to services there stay, and the machine's page lists them. Open \
             Machines in Keyholder to see which one it is.",
        );
        return;
    }
    alert(
        app,
        "Keyholder: a machine stopped recording",
        "What the AI accounts on one of your machines do is no longer recorded, so nothing starts as root there. \
         If a key was delivered to a service there, reads of its value aren't watched right now either. Open \
         Machines in Keyholder to see which one and why.",
    );
}

/// What became of a batch.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Taken {
    /// It is stored, now or since before.
    Yes {
        /// Whether the owner should hear that an AI floods the machine's audit log.
        flooded: bool,
        /// What the rules found in what there was no room for.
        found: Vec<watch::Found>,
    },
    /// Its number doesn't follow, or belongs to another batch.
    No {
        /// Whether the owner should hear of it.
        tell: bool,
    },
}

/// Which identity each account of a machine belongs to, by the newest policy.
async fn identities(tx: &mut WriteTx, host: &str) -> AppResult<BTreeMap<String, String>> {
    let text: Option<String> = sqlx::query_scalar(
        "SELECT section FROM root_policy_sections WHERE host_id = ? ORDER BY serial DESC LIMIT 1",
    )
    .bind(host)
    .fetch_optional(tx.conn())
    .await?;
    let section = text.and_then(|t| Section::parse(&t).ok());
    Ok(section
        .map(|s| {
            s.accounts
                .into_iter()
                .map(|(a, g)| (a, g.identity.to_string()))
                .collect()
        })
        .unwrap_or_default())
}

/// Stores a batch that passed its own check.
///
/// # Errors
///
/// A database error.
pub(super) async fn take(store: &Store, host: HostId, b: &Batch, now: i64) -> AppResult<Taken> {
    let id = host.to_string();
    let int = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let (number, sha256) = (int(b.number), b.sha256());
    let mut tx = store.begin_write().await?;
    let last: i64 = sqlx::query_scalar(
        "SELECT coalesce(max(number), 0) FROM activity_batches WHERE host_id = ?",
    )
    .bind(&id)
    .fetch_one(tx.conn())
    .await?;
    if number != last + 1 {
        let known: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT sha256 FROM activity_batches WHERE host_id = ? AND number = ?",
        )
        .bind(&id)
        .bind(number)
        .fetch_optional(tx.conn())
        .await?;
        if known.is_some_and(|k| k == sha256) {
            return Ok(Taken::Yes {
                flooded: false,
                found: Vec::new(),
            });
        }
        let told: Option<Option<i64>> =
            sqlx::query_scalar("SELECT refused_alerted_at FROM host_recording WHERE host_id = ?")
                .bind(&id)
                .fetch_optional(tx.conn())
                .await?;
        // The machine tries again every minute, and one event says enough.
        let tell = told.flatten().is_none_or(|t| now - t > QUIET_MS);
        if tell {
            sqlx::query(
                "INSERT INTO host_recording (host_id, state, since, reported_at, refused_alerted_at)
                 VALUES (?1, 'unclear', ?2, 0, ?2)
                 ON CONFLICT (host_id) DO UPDATE SET refused_alerted_at = ?2",
            )
            .bind(&id)
            .bind(now)
            .execute(tx.conn())
            .await?;
            tx.append_event(ev(
                "activity.refused",
                Actor::System,
                Some(id),
                json!({ "batch": number, "expected": last + 1 }),
            ))
            .await?;
            tx.commit().await?;
        }
        return Ok(Taken::No { tell });
    }
    // Before some rows may fall out.
    let mut tried: BTreeMap<String, u64> = BTreeMap::new();
    for f in &b.files {
        if f.refused == Some(Refused::LeftOut) {
            *tried.entry(f.loan.to_string()).or_default() += u64::from(f.times);
        }
    }
    let floods = b.floods.iter().map(|f| (f.loan.to_string(), f.tries));
    let from = (id.as_str(), b.number);
    // The watcher tells the owner of these.
    tell_of(&mut tx, from, "activity.left_out_tried", tried, now).await?;
    let flooded = tell_of(&mut tx, from, "activity.flooded", floods.collect(), now).await?;
    let mut b = b.clone();
    let out = fit_the_day(&mut tx, &id, &mut b, now).await?;
    let b = &b;
    let listed: u64 = b.ran.iter().map(|r| u64::from(r.times)).sum();
    let uses: u64 = b.files.iter().map(|f| u64::from(f.times)).sum();
    let record = hex::decode(&b.record_sha256).unwrap_or_default();
    sqlx::query(
        "INSERT INTO activity_batches
             (host_id, number, received_at, from_at, to_at, starts, more, file_uses, more_files, sha256, record_sha256)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(number)
    .bind(now)
    .bind(int(b.from))
    .bind(int(b.to))
    .bind(int(listed))
    .bind(int(b.more))
    .bind(int(uses))
    .bind(int(b.more_files))
    .bind(&sha256[..])
    .bind(record)
    .execute(tx.conn())
    .await?;
    let whose = identities(&mut tx, &id).await?;
    let found = watch::left_no_room(&mut tx, &id, &whose, &out, now).await?;
    for r in &b.ran {
        sqlx::query(
            "INSERT INTO activity_programs
                 (host_id, batch, at, times, account, identity_id, program, line, cut, as_root, ring, login,
                  until)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(number)
        .bind(int(r.at))
        .bind(i64::from(r.times))
        .bind(&r.account)
        .bind(whose.get(&r.account))
        .bind(&r.program)
        .bind(&r.line)
        .bind(r.cut)
        .bind(r.root)
        .bind(r.ring)
        .bind(&r.login)
        .bind(now + KEEP_MS)
        .execute(tx.conn())
        .await?;
    }
    files(&mut tx, &id, b, now).await?;
    // Numbers and hashes alone, since events stay for good.
    tx.append_event(ev(
        "activity.recorded",
        Actor::System,
        Some(id),
        json!({
            "batch": number,
            "starts": listed,
            "more": b.more,
            "files": uses,
            "more_files": b.more_files,
            "sha256": hex::encode(sha256),
            "record_sha256": b.record_sha256,
        }),
    ))
    .await?;
    tx.commit().await?;
    Ok(Taken::Yes { flooded, found })
}

/// Writes an event of this kind for each of these loans, with how often it was tried, at most one an hour. Returns whether
/// there was one.
async fn tell_of(
    tx: &mut WriteTx,
    (host, batch): (&str, u64),
    kind: &'static str,
    loans: BTreeMap<String, u64>,
    now: i64,
) -> AppResult<bool> {
    let mut tell = false;
    for (loan, times) in loans {
        let new: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM folder_requests WHERE id = ?1 AND host_id = ?2)
                AND NOT EXISTS (SELECT 1 FROM events WHERE subject = ?1 AND kind = ?4 AND at_ms > ?3)",
        )
        .bind(&loan)
        .bind(host)
        .bind(now - LOAN_QUIET_MS)
        .bind(kind)
        .fetch_one(tx.conn())
        .await?;
        if new {
            // Which files stays out of the log, since events stay for good.
            tx.append_event(ev(
                kind,
                Actor::System,
                Some(loan),
                json!({ "host": host, "batch": batch, "times": times }),
            ))
            .await?;
            tell = true;
        }
    }
    Ok(tell)
}

/// Tells the owner that an AI makes so many refused tries that others' records may be lost.
pub(super) fn tell_flooded(app: &AppState) {
    alert(
        app,
        "Keyholder: an AI floods a machine's audit log",
        "An AI that you lent a folder to makes very many tries to open files that it may not open. Keyholder's own record \
         stays whole, but the machine's audit log in /var/log/audit has little room, so older entries there, also about \
         others, may be gone soon. If you don't know why it does that, take the folder back and pause the AI. What the AI did, on its \
         page under AI identities, says which machine it is.",
    );
}

/// What a day has no more room for.
#[derive(Debug, Default)]
pub(crate) struct NoRoom {
    pub(crate) ran: Vec<Ran>,
    pub(crate) files: Vec<Touched>,
    /// The account or the lent folder with the most rows, if the whole machine's day got full just now.
    pub(crate) filled_by: Option<Whose>,
    /// The lent folders whose reads didn't fit any more. Whatever took the room, nobody could tell afterwards that many
    /// files were read.
    pub(crate) reads_of: BTreeSet<String>,
}

/// Whose rows they are.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Whose {
    Account(String),
    Loan(String),
}

/// Takes out the rows for which there is no more room today, and counts them with those that the machine left out.
async fn fit_the_day(tx: &mut WriteTx, host: &str, b: &mut Batch, now: i64) -> AppResult<NoRoom> {
    let mut today: BTreeMap<Whose, i64> = BTreeMap::new();
    for (whose, sql) in [
        (
            Whose::Account as fn(String) -> Whose,
            "SELECT account, count(*) FROM activity_programs WHERE host_id = ? AND until > ? GROUP BY account",
        ),
        (
            Whose::Loan,
            "SELECT loan_id, count(*) FROM activity_files WHERE host_id = ? AND until > ? GROUP BY loan_id",
        ),
    ] {
        let rows: Vec<(String, i64)> = sqlx::query_as(sql)
            .bind(host)
            .bind(now + KEEP_MS - DAY_MS)
            .fetch_all(tx.conn())
            .await?;
        today.extend(rows.into_iter().map(|(name, n)| (whose(name), n)));
    }
    let before: i64 = today.values().sum();
    let mut all = before;
    // Whether a row fits, and whether it is its own account or folder that has no room.
    let mut fits = |whose: Whose, most: i64, matched: bool| {
        let n = today.entry(whose).or_default();
        let (more, more_of_all) = if matched {
            (FOR_RULES, FOR_RULES_OF_A_MACHINE)
        } else {
            (0, 0)
        };
        let own = *n < most + more;
        let ok = own && all < MOST_OF_A_MACHINE + more_of_all;
        *n += i64::from(ok);
        all += i64::from(ok);
        (ok, !own)
    };
    let mut out = NoRoom::default();
    for r in std::mem::take(&mut b.ran) {
        let matched = !rules::of_program(&r.program, &r.line).is_empty();
        if fits(Whose::Account(r.account.clone()), MOST_A_DAY, matched).0 {
            b.ran.push(r);
        } else {
            b.more = b.more.saturating_add(u64::from(r.times));
            out.ran.push(r);
        }
    }
    for f in std::mem::take(&mut b.files) {
        let matched = !rules::of_file(&f.path, f.to.as_deref(), f.refused).is_empty();
        let most = match f.action {
            FileAction::Read if !matched => MOST_A_DAY / 2,
            _ => MOST_A_DAY,
        };
        let (ok, full) = fits(Whose::Loan(f.loan.to_string()), most, matched);
        if ok {
            b.files.push(f);
        } else {
            if full && f.action == FileAction::Read {
                out.reads_of.insert(f.loan.to_string());
            }
            b.more_files = b.more_files.saturating_add(u64::from(f.times));
            out.files.push(f);
        }
    }
    if before < MOST_OF_A_MACHINE && all >= MOST_OF_A_MACHINE {
        out.filled_by = today.into_iter().max_by_key(|(_, n)| *n).map(|(w, _)| w);
    }
    Ok(out)
}

/// Whose accounts and lent folders have no more room since this summary, and when that was. Reads that find no room before
/// that are in [`NoRoom`].
///
/// # Errors
///
/// A database error.
pub(crate) async fn filled_the_day(
    pool: &sqlx::SqlitePool,
    host: &str,
    batch: i64,
) -> AppResult<Vec<(Option<String>, i64)>> {
    let mut out: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT new.identity_id, max(new.at) FROM activity_programs new
          WHERE new.host_id = ?1 AND new.batch = ?2
          GROUP BY new.account
         HAVING (SELECT count(*) FROM activity_programs p
                  WHERE p.host_id = ?1 AND p.account = new.account AND p.until > max(new.until) - ?3)
                BETWEEN ?4 AND ?4 - 1 + count(*)",
    )
    .bind(host)
    .bind(batch)
    .bind(DAY_MS)
    .bind(MOST_A_DAY)
    .fetch_all(pool)
    .await?;
    let folders: Vec<(Option<String>, i64)> = sqlx::query_as(
        "SELECT new.identity_id, max(new.at) FROM activity_files new
          WHERE new.host_id = ?1 AND new.batch = ?2
          GROUP BY new.loan_id
         HAVING (SELECT count(*) FROM activity_files f
                  WHERE f.host_id = ?1 AND f.loan_id = new.loan_id AND f.until > max(new.until) - ?3)
                BETWEEN ?4 AND ?4 - 1 + count(*)",
    )
    .bind(host)
    .bind(batch)
    .bind(DAY_MS)
    .bind(MOST_A_DAY)
    .fetch_all(pool)
    .await?;
    out.extend(folders);
    Ok(out)
}

/// Stores what was done with files in lent folders.
async fn files(tx: &mut WriteTx, host: &str, b: &Batch, now: i64) -> AppResult<()> {
    let int = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    let mut whose: BTreeMap<String, Option<String>> = BTreeMap::new();
    for f in &b.files {
        let loan = f.loan.to_string();
        // By the loan, not the account: what nobody is known to have done belongs on the same page.
        if !whose.contains_key(&loan) {
            let identity: Option<String> = sqlx::query_scalar(
                "SELECT identity_id FROM folder_requests WHERE id = ? AND host_id = ?",
            )
            .bind(&loan)
            .bind(host)
            .fetch_optional(tx.conn())
            .await?;
            whose.insert(loan.clone(), identity);
        }
        sqlx::query(
            "INSERT INTO activity_files
                 (host_id, batch, at, times, loan_id, identity_id, account, action, path, new_path, program, size, cut,
                  as_root, login, refused, until)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(host)
        .bind(int(b.number))
        .bind(int(f.at))
        .bind(i64::from(f.times))
        .bind(&loan)
        .bind(whose.get(&loan).cloned().flatten())
        .bind(&f.account)
        .bind(f.action.as_str())
        .bind(&f.path)
        .bind(&f.to)
        .bind(&f.program)
        .bind(f.size.map(int))
        .bind(f.cut)
        .bind(f.root)
        .bind(&f.login)
        .bind(f.refused.map(Refused::as_str))
        .bind(now + KEEP_MS)
        .execute(tx.conn())
        .await?;
    }
    Ok(())
}

/// Tells the owner that a machine's summaries don't fit together.
pub(super) fn tell_refused(app: &AppState) {
    alert(
        app,
        "Keyholder: a machine's record doesn't fit",
        "One of your machines sent a summary of what its AI accounts did whose number doesn't follow the last one. \
         Something was left out, sent twice or made up, or one of the two was restored from a backup. Open Machines in \
         Keyholder to see which one.",
    );
}

/// Removes rows whose time is over.
///
/// # Errors
///
/// A database error.
pub(super) async fn prune(store: &Store) -> AppResult<()> {
    // The database checks the time again, in whole seconds, so this one is a little behind.
    let now = kh_store::now_ms() - 1000;
    let due: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM activity_programs WHERE until <= ?1)
                 OR EXISTS (SELECT 1 FROM activity_files WHERE until <= ?1)",
    )
    .bind(now)
    .fetch_one(store.pool())
    .await?;
    if !due {
        return Ok(());
    }
    let mut tx = store.begin_write().await?;
    for sql in [
        "DELETE FROM watch_lines WHERE until <= ?",
        "DELETE FROM activity_programs WHERE until <= ?",
        "DELETE FROM activity_files WHERE until <= ?",
    ] {
        sqlx::query(sql).bind(now).execute(tx.conn()).await?;
    }
    tx.commit().await?;
    Ok(())
}
