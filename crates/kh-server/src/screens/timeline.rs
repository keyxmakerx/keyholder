//! What one AI did, from everything that Keyholder keeps: keys, requests through the broker, root commands, the
//! programs its accounts started, what was done with files in lent folders, and where nothing was recorded. Decision 0005.
//!
//! Much of the text here was chosen by the AI. The page shows it as text, with what can't be seen written out, and has
//! no script.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use kh_core::activity::Recording;
use kh_core::id::IdentityId;
use kh_core::root::Section;
use kh_core::root::shown::shown;
use kh_lend::Recorded;
use serde::Deserialize;
use sqlx::SqlitePool;
use std::collections::BTreeMap;

use super::said::{self, SaidView};
use super::{chrome, deliveries, findings, fmt, folders, person_or_redirect, query, visits};
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page};

/// How many entries one page has.
const PAGE: usize = 100;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

/// The kinds of entries, as the address and the page name them.
const KINDS: &[(&str, &str)] = &[
    ("key", "Keys"),
    ("request", "Requests with a key"),
    ("root", "Root commands"),
    ("folder", "Folders"),
    ("visit", "SSH visits"),
    ("delivery", "Deliveries"),
    ("program", "Programs it started"),
    ("file", "Files in lent folders"),
    ("gap", "Gaps in the recording"),
    ("finding", "Findings"),
];

/// One entry.
#[derive(Debug)]
struct Entry {
    at: i64,
    /// Tells apart entries of the same moment, so that a page can end between them.
    key: String,
    kind: &'static str,
    machine: Option<String>,
    link: Option<String>,
    /// What happened, in Keyholder's words.
    what: String,
    /// The AI's own text about it.
    text: Option<String>,
    notes: Vec<String>,
}

/// Which entries are asked for.
struct Want<'a> {
    identity: &'a str,
    /// Up to and with this time.
    until: i64,
    from: i64,
    /// Only this machine. Entries without one are left out then.
    host: Option<&'a str>,
    /// Only what this account did there.
    account: Option<&'a str>,
}

/// How many entries of each kind are read. Those of the same moment as the last one of the page before come again and
/// are dropped by their key, so it has to be more than a page and all that can share a moment: two full batches.
const SOME: i64 = 1200;

async fn keys(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    if w.host.is_some() {
        return Ok(());
    }
    let rows: Vec<(String, i64, String, String, String)> = sqlx::query_as(
        "SELECT r.id, r.created_at, r.state, coalesce(k.name, r.key_ref, r.service), r.reason
           FROM requests r LEFT JOIN keys k ON k.id = r.key_id
          WHERE r.identity_id = ? AND r.created_at BETWEEN ? AND ? ORDER BY r.created_at DESC LIMIT ?",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(SOME)
    .fetch_all(pool)
    .await?;
    out.extend(rows.into_iter().map(|(id, at, state, name, reason)| Entry {
        at,
        kind: "key",
        machine: None,
        link: Some(format!("/requests/{id}")),
        what: format!("Asked for the key {}: {}", shown(&name), answered(&state)),
        text: Some(shown(&reason)),
        notes: Vec::new(),
        key: id,
    }));
    let rows: Vec<(String, i64, String, String)> = sqlx::query_as(
        "SELECT l.id, l.ended_at, l.end_reason, k.name FROM loans l JOIN keys k ON k.id = l.key_id
          WHERE l.identity_id = ? AND l.ended_at BETWEEN ? AND ? ORDER BY l.ended_at DESC LIMIT ?",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(SOME)
    .fetch_all(pool)
    .await?;
    out.extend(rows.into_iter().map(|(id, at, why, name)| Entry {
        at,
        key: id,
        kind: "key",
        machine: None,
        link: None,
        what: format!(
            "The loan of {} ended: {}",
            shown(&name),
            match why.as_str() {
                "expired" => "its time was over",
                "spent" => "its uses were made",
                "taken_back" => "it was taken back",
                "returned" => "the AI returned it",
                "shutdown" => "everything was shut down",
                _ => "it was lost",
            }
        ),
        text: None,
        notes: Vec::new(),
    }));
    Ok(())
}

fn answered(state: &str) -> &'static str {
    match state {
        "pending" => "waiting for you",
        "approved" => "approved",
        "declined" => "declined",
        "refused" => "refused by your rules",
        "cancelled" => "the AI took it back",
        _ => "nobody answered in time",
    }
}

async fn requests(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    type Row = (
        String,
        i64,
        String,
        String,
        String,
        bool,
        String,
        Option<String>,
        Option<i64>,
    );
    if w.host.is_some() {
        return Ok(());
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT b.use_id, b.at, b.action, b.host, b.path, b.has_query, k.name, s.outcome, s.status
           FROM loans l JOIN uses u ON u.loan_id = l.id JOIN broker_requests b ON b.use_id = u.id
           JOIN keys k ON k.id = l.key_id LEFT JOIN broker_results s ON s.use_id = b.use_id
          WHERE l.identity_id = ? AND b.at BETWEEN ? AND ? ORDER BY b.at DESC LIMIT ?",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(SOME)
    .fetch_all(pool)
    .await?;
    for (key, at, action, host, path, has_query, name, outcome, status) in rows {
        let mut notes = Vec::new();
        if has_query {
            notes.push("with a query that isn't kept".to_owned());
        }
        notes.push(match (outcome.as_deref(), status) {
            (Some("answered"), Some(s)) => format!("answered {s}"),
            (Some("cut_off"), _) => "cut off before the end".to_owned(),
            (Some("service_failed"), _) => "the service didn't answer".to_owned(),
            (Some("vault_failed" | "not_sent"), _) => "not sent".to_owned(),
            (None, _) => "under way".to_owned(),
            _ => "how it ended isn't known".to_owned(),
        });
        out.push(Entry {
            at,
            key,
            kind: "request",
            machine: None,
            link: None,
            what: format!("Used the key {}", shown(&name)),
            text: Some(shown(&format!("{action} {host}{path}"))),
            notes,
        });
    }
    Ok(())
}

async fn root(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    type Row = (
        String,
        i64,
        String,
        String,
        String,
        String,
        Option<String>,
        Option<i64>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT r.id, r.created_at, r.task, r.state, r.reason, h.name, u.outcome, u.exit_code
           FROM root_requests r JOIN hosts h ON h.id = r.host_id LEFT JOIN root_runs u ON u.request_id = r.id
          WHERE r.identity_id = ?1 AND r.created_at BETWEEN ?2 AND ?3 AND (?4 IS NULL OR r.host_id = ?4)
          ORDER BY r.created_at DESC LIMIT ?5",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(w.host)
    .bind(SOME)
    .fetch_all(pool)
    .await?;
    for (id, at, task, state, reason, machine, outcome, code) in rows {
        let mut notes = vec![answered(&state).to_owned()];
        match (outcome.as_deref(), code) {
            (Some("exited"), Some(c)) => notes.push(format!("ran, exit code {c}")),
            (Some("killed"), _) => notes.push("ran, and was killed".to_owned()),
            (Some("timed_out"), _) => notes.push("ran out of time".to_owned()),
            (Some("not_started"), _) => notes.push("didn't start".to_owned()),
            (Some(_), _) => notes.push("started, and how it ended isn't known".to_owned()),
            (None, _) => {}
        }
        let what = if task == kh_core::root::policy::ONE_OFF {
            "Asked to run a one-off command as root".to_owned()
        } else {
            format!("Asked to run {} as root", shown(&task))
        };
        out.push(Entry {
            at,
            kind: "root",
            machine: Some(machine),
            link: Some(format!("/runs/{id}")),
            what,
            text: Some(shown(&reason)),
            notes,
            key: id,
        });
    }
    Ok(())
}

async fn lent(pool: &SqlitePool, w: &Want<'_>, now: i64, out: &mut Vec<Entry>) -> AppResult<()> {
    for r in folders::asked(pool, w.identity, (w.from, w.until), w.host, SOME).await? {
        let verb = if r.may_write { "work in" } else { "read" };
        out.push(Entry {
            at: r.created_at,
            kind: "folder",
            what: format!("Asked to {verb} the folder {}", r.shown()),
            link: Some(format!("/folders/{}", r.id)),
            text: Some(shown(&r.reason)),
            notes: vec![folders::how(&r, now)],
            machine: Some(r.machine),
            key: r.id,
        });
    }
    Ok(())
}

async fn let_in(pool: &SqlitePool, w: &Want<'_>, now: i64, out: &mut Vec<Entry>) -> AppResult<()> {
    for r in visits::asked(pool, w.identity, (w.from, w.until), w.host, SOME).await? {
        out.push(Entry {
            at: r.created_at,
            kind: "visit",
            what: format!("Asked to log in over SSH as {}", shown(&r.account)),
            link: Some(format!("/visits/{}", r.id)),
            text: Some(shown(&r.reason)),
            notes: vec![visits::how(&r, now)],
            machine: Some(r.machine),
            key: r.id,
        });
    }
    Ok(())
}

async fn delivered(
    pool: &SqlitePool,
    w: &Want<'_>,
    now: i64,
    out: &mut Vec<Entry>,
) -> AppResult<()> {
    for r in deliveries::asked(pool, w.identity, (w.from, w.until), w.host, SOME).await? {
        out.push(Entry {
            at: r.created_at,
            kind: "delivery",
            what: format!("Asked to have {} delivered", r.what()),
            link: Some(format!("/deliveries/{}", r.id)),
            text: Some(shown(&r.reason)),
            notes: vec![deliveries::how(&r, now)],
            machine: Some(r.machine),
            key: r.id,
        });
    }
    Ok(())
}

/// For what one account did under the login of another, which a process without a login can choose by itself.
fn other_login(login: &str) -> String {
    format!(
        "it carried the login of {}, another account, which can be done on purpose",
        shown(login)
    )
}

async fn programs(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        at: i64,
        times: i64,
        account: String,
        program: String,
        line: String,
        cut: bool,
        as_root: bool,
        ring: bool,
        login: Option<String>,
        machine: String,
        visit: Option<String>,
    }
    // An account has one visit at a time, and outside one nothing runs under it.
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.id, p.at, p.times, p.account, p.program, p.line, p.cut, p.as_root, p.ring, p.login,
                h.name AS machine,
                (SELECT v.request_id FROM ssh_requests r JOIN ssh_visits v ON v.request_id = r.id
                  WHERE r.host_id = p.host_id AND r.account = p.account AND r.identity_id = p.identity_id
                    AND p.at BETWEEN v.started_at AND coalesce(v.ended_at, 9223372036854775807)
                  ORDER BY v.started_at DESC LIMIT 1) AS visit
           FROM activity_programs p JOIN hosts h ON h.id = p.host_id
          WHERE p.identity_id = ?1 AND p.at BETWEEN ?2 AND ?3 AND (?4 IS NULL OR p.host_id = ?4)
            AND (?6 IS NULL OR p.account = ?6)
          ORDER BY p.at DESC, p.id DESC LIMIT ?5",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(w.host)
    .bind(SOME)
    .bind(w.account)
    .fetch_all(pool)
    .await?;
    for r in rows {
        let mut notes = vec![format!("account {}", shown(&r.account))];
        notes.extend(r.visit.is_some().then(|| "in an SSH visit".to_owned()));
        notes.extend(r.login.as_deref().map(other_login));
        if r.times > 1 {
            notes.push(format!("{} times within a minute or so", r.times));
        }
        if r.line.contains(kh_core::redact::MARK) {
            notes.push("something that looked secret was removed".to_owned());
        }
        if r.cut {
            notes.push("cut, the rest is on the machine".to_owned());
        }
        out.push(Entry {
            at: r.at,
            key: format!("a{:019}", r.id),
            kind: "program",
            machine: Some(r.machine),
            link: r.visit.map(|v| format!("/visits/{v}")),
            what: if r.ring {
                format!(
                    "Used io_uring, whose work isn't recorded, in {}",
                    shown(&r.program)
                )
            } else if r.as_root {
                format!("Started {} as root", shown(&r.program))
            } else {
                format!("Started {}", shown(&r.program))
            },
            text: Some(shown(&r.line)).filter(|l| !l.is_empty()),
            notes,
        });
    }
    Ok(())
}

async fn files(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        at: i64,
        times: i64,
        account: Option<String>,
        loan_id: String,
        action: String,
        path: String,
        new_path: Option<String>,
        program: String,
        size: Option<i64>,
        cut: bool,
        as_root: bool,
        login: Option<String>,
        refused: Option<String>,
        folder: String,
        machine: String,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT f.id, f.at, f.times, f.account, f.loan_id, f.action, f.path, f.new_path, f.program, f.size, f.cut,
                f.as_root, f.login, f.refused, r.path AS folder, h.name AS machine
           FROM activity_files f JOIN hosts h ON h.id = f.host_id JOIN folder_requests r ON r.id = f.loan_id
          WHERE f.identity_id = ?1 AND f.at BETWEEN ?2 AND ?3 AND (?4 IS NULL OR f.host_id = ?4)
            AND (?6 IS NULL OR f.account = ?6)
          ORDER BY f.at DESC, f.id DESC LIMIT ?5",
    )
    .bind(w.identity)
    .bind(w.from)
    .bind(w.until)
    .bind(w.host)
    .bind(SOME)
    .bind(w.account)
    .fetch_all(pool)
    .await?;
    for r in rows {
        let what = match (r.action.as_str(), &r.account) {
            _ if r.refused.as_deref() == Some("left_out") => {
                "Tried to open a file that was left out of the loan, and didn't get it"
            }
            ("read", _) if r.refused.is_some() => "Tried to read a file, and was refused",
            ("created", _) if r.refused.is_some() => "Tried to make a file here, and was refused",
            _ if r.refused.is_some() => "Tried to change a file, and was refused",
            ("unchecked", _) if r.path.is_empty() => {
                "The folder couldn't be looked at wholly when the loan ended, so some changes there may not be known"
            }
            ("unchecked", _) => "This couldn't be looked at, so what changed there isn't known",
            ("read", _) => "Read a file",
            ("created", Some(_)) => "Made a file or folder",
            ("written", Some(_)) => "Opened a file to change it",
            ("renamed", _) => "Renamed a file or folder",
            ("deleted", Some(_)) => "Deleted a file or folder",
            ("rights", _) => "Changed a file's rights",
            ("created", None) => "New file or folder, made by someone else or not known by whom",
            ("deleted", None) => {
                "File or folder gone, deleted by someone else or not known by whom"
            }
            _ => "File changed by someone else, or not known by whom",
        };
        let whole = |p: &str| {
            let folder = r.folder.trim_end_matches('/');
            if p.is_empty() {
                shown(folder)
            } else {
                shown(&format!("{folder}/{p}"))
            }
        };
        let mut notes = Vec::new();
        if !r.program.is_empty() {
            notes.push(format!("with {}", shown(&r.program)));
        }
        if r.as_root {
            notes.push("as root".to_owned());
        }
        notes.extend(r.login.as_deref().map(other_login));
        if let Some(s) = r.size.and_then(|s| u64::try_from(s).ok()) {
            notes.push(format!("{} afterwards", folders::size(s)));
        }
        if r.times > 1 {
            notes.push(format!("{} times within a minute or so", r.times));
        }
        if r.cut {
            notes.push("cut, the rest is on the machine".to_owned());
        }
        out.push(Entry {
            at: r.at,
            key: format!("f{:019}", r.id),
            kind: "file",
            machine: Some(r.machine),
            link: Some(format!("/folders/{}", r.loan_id)),
            what: what.to_owned(),
            text: Some(match &r.new_path {
                Some(to) => format!("{} to {}", whole(&r.path), whole(to)),
                None => whole(&r.path),
            }),
            notes,
        });
    }
    Ok(())
}

/// The stops and starts of recording on the identity's machines, floods of its own, and batches with more than could be
/// listed.
async fn gaps(
    pool: &SqlitePool,
    w: &Want<'_>,
    machines: &BTreeMap<String, String>,
    out: &mut Vec<Entry>,
) -> AppResult<()> {
    for (host, name) in machines {
        if w.host.is_some_and(|h| h != host) {
            continue;
        }
        let rows: Vec<(i64, i64, String, Option<String>)> = sqlx::query_as(
            "SELECT seq, at_ms, kind, json_extract(data, '$.why') FROM events
              WHERE subject = ? AND kind IN ('activity.stopped', 'activity.resumed', 'activity.refused', 'activity.gap_seen')
                AND at_ms BETWEEN ? AND ? ORDER BY at_ms DESC LIMIT ?",
        )
        .bind(host)
        .bind(w.from)
        .bind(w.until)
        .bind(SOME)
        .fetch_all(pool)
        .await?;
        out.extend(rows.into_iter().map(|(seq, at, kind, why)| Entry {
            at,
            key: format!("e{seq:019}"),
            kind: "gap",
            machine: Some(name.clone()),
            link: Some(format!("/machines/{host}")),
            what: match kind.as_str() {
                "activity.resumed" if why.is_some() => {
                    "Keyholder and its vault are no longer on that machine, so something may start there again".to_owned()
                }
                "activity.resumed" => "Recording works again".to_owned(),
                "activity.gap_seen" => "You said that you have looked at the lost records".to_owned(),
                "activity.refused" => {
                    "A summary from this machine didn't follow the last one, so something may be missing".to_owned()
                }
                _ => match why.and_then(|w| Recording::parse(&w)) {
                    Some(w @ Recording::BesideKeyholder) => w.words().to_owned(),
                    w => format!(
                        "Recording stopped. {}",
                        w.unwrap_or(Recording::Unclear).words()
                    ),
                },
            },
            text: None,
            notes: Vec::new(),
        }));
        let rows: Vec<(i64, i64, String, i64)> = sqlx::query_as(
            "SELECT seq, at_ms, subject, json_extract(data, '$.times') FROM events
              WHERE kind = 'activity.flooded' AND at_ms BETWEEN ? AND ?
                AND subject IN (SELECT id FROM folder_requests WHERE identity_id = ? AND host_id = ?)
              ORDER BY at_ms DESC LIMIT ?",
        )
        .bind(w.from)
        .bind(w.until)
        .bind(w.identity)
        .bind(host)
        .bind(SOME)
        .fetch_all(pool)
        .await?;
        out.extend(rows.into_iter().map(|(seq, at, loan, times)| Entry {
            at,
            key: format!("e{seq:019}"),
            kind: "gap",
            machine: Some(name.clone()),
            link: Some(format!("/folders/{loan}")),
            what: format!(
                "Flooded the machine's audit log with refused tries to open files, {times} within a minute or so. Older \
                 entries in /var/log/audit there may be gone. Keyholder's own record is whole."
            ),
            text: None,
            notes: Vec::new(),
        }));
        let rows: Vec<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT number, to_at, more, more_files FROM activity_batches
              WHERE host_id = ? AND more + more_files > 0 AND to_at BETWEEN ? AND ? ORDER BY to_at DESC LIMIT ?",
        )
        .bind(host)
        .bind(w.from)
        .bind(w.until)
        .bind(SOME)
        .fetch_all(pool)
        .await?;
        out.extend(rows.into_iter().map(|(number, at, more, files)| Entry {
            at,
            key: format!("b{number:019}{host}"),
            kind: "gap",
            machine: Some(name.clone()),
            link: None,
            what: format!(
                "{} than could be listed, by any of the AI accounts there. The machine's own record has them.",
                match (more, files) {
                    (_, 0) => format!("{more} more starts of programs"),
                    (0, _) => format!("{files} more uses of files"),
                    _ => format!("{more} more starts of programs and {files} more uses of files"),
                }
            ),
            text: None,
            notes: Vec::new(),
        }));
    }
    Ok(())
}

/// What the watcher found. A finding can be about several machines, so it comes up only if none is picked.
async fn found(pool: &SqlitePool, w: &Want<'_>, out: &mut Vec<Entry>) -> AppResult<()> {
    if w.host.is_some() {
        return Ok(());
    }
    let rows = findings::of(pool, w.identity, (w.from, w.until), SOME).await?;
    out.extend(rows.into_iter().map(|(at, id, what)| Entry {
        at,
        kind: "finding",
        machine: None,
        link: Some(format!("/findings/{id}")),
        what,
        text: None,
        notes: Vec::new(),
        key: id,
    }));
    Ok(())
}

/// The machines where the identity has an account now, or did something: id and name.
async fn machines(pool: &SqlitePool, identity: &str) -> AppResult<BTreeMap<String, String>> {
    let mut found: BTreeMap<String, String> = sqlx::query_as(
        "SELECT h.id, h.name FROM hosts h
          WHERE EXISTS (SELECT 1 FROM activity_programs p WHERE p.identity_id = ?1 AND p.host_id = h.id)
             OR EXISTS (SELECT 1 FROM root_requests r WHERE r.identity_id = ?1 AND r.host_id = h.id)
             OR EXISTS (SELECT 1 FROM folder_requests r WHERE r.identity_id = ?1 AND r.host_id = h.id)
             OR EXISTS (SELECT 1 FROM ssh_requests r WHERE r.identity_id = ?1 AND r.host_id = h.id)
             OR EXISTS (SELECT 1 FROM delivery_requests r WHERE r.identity_id = ?1 AND r.host_id = h.id)",
    )
    .bind(identity)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let sections: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT h.id, h.name, s.section FROM hosts h JOIN root_policy_sections s ON s.host_id = h.id
          WHERE h.removed_at IS NULL
            AND s.serial = (SELECT max(serial) FROM root_policy_sections WHERE host_id = h.id)",
    )
    .fetch_all(pool)
    .await?;
    for (id, name, section) in sections {
        if Section::parse(&section).is_ok_and(|s| {
            s.accounts
                .values()
                .any(|g| g.identity.to_string() == identity)
        }) {
            found.insert(id, name);
        }
    }
    Ok(found)
}

/// A machine, and how recording stands there.
struct MachineLine {
    id: String,
    name: String,
    state: String,
    picked: bool,
}

struct Kind {
    value: &'static str,
    label: &'static str,
    picked: bool,
}

/// An entry as the page shows it.
struct Line {
    day: Option<String>,
    clock: String,
    kind: &'static str,
    machine: Option<String>,
    link: Option<String>,
    what: String,
    text: Option<String>,
    notes: String,
    said: Option<SaidView>,
}

#[derive(Template)]
#[template(path = "timeline.html")]
struct TimelinePage {
    c: Chrome,
    id: String,
    name: String,
    machines: Vec<MachineLine>,
    kinds: Vec<Kind>,
    day: String,
    entries: Vec<Line>,
    narrowed: bool,
    /// The visit that this is only about: its id, and where it was.
    visit: Option<(String, String)>,
    older: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct Narrow {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    machine: String,
    /// `2026-12-22`, in the owner's time zone.
    #[serde(default)]
    day: String,
    /// Only what ran in this visit over SSH.
    #[serde(default)]
    visit: String,
    /// The last entry of the page before: its time and key.
    #[serde(default)]
    before: String,
}

/// The first moment of a day in the owner's time zone.
fn day_start(day: &str, offset_minutes: i32) -> Option<i64> {
    let mut parts = day.splitn(3, '-');
    let year = parts.next()?.parse().ok()?;
    let month: u8 = parts.next()?.parse().ok()?;
    let date = parts.next()?.parse().ok()?;
    let d = time::Date::from_calendar_date(year, month.try_into().ok()?, date).ok()?;
    Some((d.midnight().assume_utc().unix_timestamp() - i64::from(offset_minutes) * 60) * 1000)
}

pub async fn show(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Query(n): Query<Narrow>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = IdentityId::parse(&id)
        .map_err(|_| AppError::NotFound)?
        .to_string();
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let row = query::identity(pool, &id, now)
        .await?
        .ok_or(AppError::NotFound)?;
    let hosts = machines(pool, &id).await?;
    // Anything that isn't one of the choices narrows nothing, and the form then shows that.
    let kind = KINDS.iter().map(|(v, _)| *v).find(|v| *v == n.kind);
    let visit = match n.visit.as_str() {
        "" => None,
        v => visits::one_of(pool, &id, v).await?,
    };
    let visit = visit.and_then(|r| Some((r.started_at?, r)));
    let machine = visit.as_ref().map_or(&n.machine, |(_, r)| &r.host_id);
    let host = hosts.keys().find(|h| *h == machine).map(String::as_str);
    let offset = app.cfg.utc_offset_minutes;
    let day = day_start(&n.day, offset);
    let before = n
        .before
        .split_once('-')
        .and_then(|(at, key)| Some((at.parse::<i64>().ok()?, key)));
    let mut from = day.unwrap_or(0);
    let mut until = day.map_or(i64::MAX, |d| d + DAY_MS - 1);
    if let Some((started, r)) = &visit {
        from = from.max(*started);
        until = until.min(r.ended_at.unwrap_or(i64::MAX));
    }
    let want = Want {
        identity: &id,
        from,
        until: before.map_or(until, |(at, _)| at.min(until)),
        host,
        account: visit.as_ref().map(|(_, r)| r.account.as_str()),
    };
    let is = |k: &str| kind.is_none_or(|x| x == k);
    let mut all = Vec::new();
    if is("key") {
        keys(pool, &want, &mut all).await?;
    }
    if is("request") {
        requests(pool, &want, &mut all).await?;
    }
    if is("root") {
        root(pool, &want, &mut all).await?;
    }
    if is("folder") {
        lent(pool, &want, now, &mut all).await?;
    }
    if is("visit") {
        let_in(pool, &want, now, &mut all).await?;
    }
    if is("delivery") {
        delivered(pool, &want, now, &mut all).await?;
    }
    if is("program") {
        programs(pool, &want, &mut all).await?;
    }
    if is("file") {
        files(pool, &want, &mut all).await?;
    }
    if is("gap") {
        gaps(pool, &want, &hosts, &mut all).await?;
    }
    if is("finding") {
        found(pool, &want, &mut all).await?;
    }
    all.sort_unstable_by(|a, b| (b.at, &b.key).cmp(&(a.at, &a.key)));
    if let Some((at, key)) = before {
        all.retain(|e| (e.at, e.key.as_str()) < (at, key));
    }
    let more = all.len() > PAGE;
    all.truncate(PAGE);
    let older = all.last().filter(|_| more).map(|e| {
        let mut q = url::form_urlencoded::Serializer::new(String::new());
        q.append_pair("before", &format!("{}-{}", e.at, e.key));
        for (k, v) in [
            ("kind", kind.unwrap_or_default()),
            ("machine", host.unwrap_or_default()),
            ("day", if day.is_some() { &n.day } else { "" }),
            ("visit", visit.as_ref().map_or("", |(_, r)| &r.id)),
        ] {
            if !v.is_empty() {
                q.append_pair(k, v);
            }
        }
        format!("/identities/{id}/timeline?{}", q.finish())
    });
    let mut last_day = String::new();
    let mut entries = Vec::with_capacity(all.len());
    for e in all {
        let d = fmt::date(e.at, offset);
        let new = d != last_day;
        last_day.clone_from(&d);
        entries.push(Line {
            said: said::of(pool, &e.key, now).await?,
            day: new.then_some(d),
            clock: fmt::clock(e.at, offset),
            kind: KINDS
                .iter()
                .find(|(v, _)| *v == e.kind)
                .map_or("", |(_, l)| l),
            machine: e.machine,
            link: e.link,
            what: e.what,
            text: e.text,
            notes: e.notes.join(", "),
        });
    }
    let mut lines = Vec::new();
    let mut conn = pool.acquire().await?;
    for (h, name) in &hosts {
        let host_id = kh_core::id::HostId::parse(h).map_err(|_| AppError::NotFound)?;
        lines.push(MachineLine {
            id: h.clone(),
            name: name.clone(),
            state: match kh_lend::recorded(&mut conn, host_id, now).await? {
                Recorded::Yes { since } => format!("recording since {}", fmt::ago(since, now)),
                Recorded::No {
                    why: why @ Recording::BesideKeyholder,
                    ..
                } => why.words().to_owned(),
                Recorded::No { why, since } => {
                    format!(
                        "not recording, stopped {}. {}",
                        fmt::ago(since, now),
                        why.words()
                    )
                }
                Recorded::Unknown { last: Some(t) } => {
                    format!("not known, last heard from {}", fmt::ago(t, now))
                }
                Recorded::Unknown { last: None } => "not known, never heard from".to_owned(),
            },
            picked: host == Some(h.as_str()),
        });
    }
    drop(conn);
    Ok(page(&TimelinePage {
        c: chrome(&app, format!("What {} did", row.name), "identities", &s).await?,
        name: row.name,
        machines: lines,
        kinds: KINDS
            .iter()
            .map(|(value, label)| Kind {
                value,
                label,
                picked: kind == Some(*value),
            })
            .collect(),
        day: if day.is_some() { n.day } else { String::new() },
        entries,
        narrowed: kind.is_some() || host.is_some() || day.is_some(),
        visit: visit.map(|(_, r)| (r.id.clone(), r.place())),
        older,
        id,
    })
    .into_response())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_day_begins_where_the_owner_is() {
        assert_eq!(day_start("1970-01-02", 0), Some(DAY_MS));
        assert_eq!(day_start("1970-01-02", 60), Some(DAY_MS - 3_600_000));
        for bad in [
            "",
            "1970",
            "1970-13-01",
            "1970-02-30",
            "x-1-1",
            "1970-1-1-1",
        ] {
            assert_eq!(day_start(bad, 0), None, "{bad}");
        }
    }
}
