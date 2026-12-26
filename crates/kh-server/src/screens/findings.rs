//! What the watcher found (decision 0008), what the owner said is normal, and what a copy for a review would hold.
//!
//! The text of a command or a file's name was chosen by the AI. The pages show it as text, with what can't be seen
//! written out.

use askama::Template;
use axum::Form;
use axum::extract::{Path, Query, State};
use axum::response::Response;
use kh_core::id::{FindingId, IdentityId};
use kh_core::root::shown::shown;
use kh_core::watch::review::Concern;
use kh_core::watch::{Level, Rule};
use serde::Deserialize;
use sqlx::SqlitePool;

use super::watcher::{self, Reviewed};
use super::{chrome, fmt, person_or_redirect, query};
use crate::auth::people;
use crate::auth::routes::require_person;
use crate::watch;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// How many findings one page has.
const PAGE: usize = 50;
/// How many of them Now shows.
const ON_NOW: i64 = 5;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug, sqlx::FromRow)]
struct Row {
    id: String,
    identity_id: Option<String>,
    name: Option<String>,
    kind: String,
    level: String,
    found_at: i64,
    first_at: i64,
    last_at: i64,
    times: i64,
    seen_at: Option<i64>,
    by_ai: bool,
    review_id: Option<String>,
    said: Option<String>,
}

const SELECT: &str = "SELECT f.id, f.identity_id, i.name, f.kind, f.level, f.found_at, f.first_at, f.last_at, f.times,
        f.seen_at, f.found_by = 'ai' AS by_ai, f.review_id, f.said
   FROM watch_findings f LEFT JOIN identities i ON i.id = f.identity_id";

/// One finding in a list.
#[derive(Debug)]
pub struct FindingLine {
    pub id: String,
    pub who: String,
    pub what: &'static str,
    pub level: &'static str,
    pub high: bool,
    pub when: String,
    pub times: i64,
}

fn who(name: Option<&str>) -> String {
    name.unwrap_or("An account that belongs to no AI")
        .to_owned()
}

fn level_word(level: &str) -> &'static str {
    match Level::parse(level) {
        Some(Level::High) => "Look at it now",
        Some(Level::Medium) => "Unusual",
        _ => "Minor",
    }
}

fn words(kind: &str) -> &'static str {
    Rule::parse(kind).map_or("did something unusual", Rule::words)
}

impl Row {
    fn words(&self) -> &'static str {
        if self.by_ai {
            Concern::parse(&self.kind).map_or("did something odd", Concern::words)
        } else {
            words(&self.kind)
        }
    }

    fn about(&self) -> &'static str {
        if self.by_ai {
            "The AI review says so. It read a copy of the record in which names and values are replaced, and it can be wrong."
        } else {
            Rule::parse(&self.kind).map_or("", Rule::about)
        }
    }
}

impl FindingLine {
    fn new(r: &Row, now: i64) -> Self {
        Self {
            id: r.id.clone(),
            who: who(r.name.as_deref()),
            what: r.words(),
            level: level_word(&r.level),
            high: Level::parse(&r.level) == Some(Level::High),
            when: fmt::ago(r.last_at, now),
            times: r.times,
        }
    }
}

/// The findings that nobody has seen yet, the most serious first, for Now: the first ones, and how many there are.
pub async fn unseen(pool: &SqlitePool, now: i64) -> AppResult<(Vec<FindingLine>, i64)> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE f.seen_at IS NULL
          ORDER BY CASE f.level WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, f.found_at DESC LIMIT {ON_NOW}"
    )))
    .fetch_all(pool)
    .await?;
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM watch_findings WHERE seen_at IS NULL")
        .fetch_one(pool)
        .await?;
    Ok((rows.iter().map(|r| FindingLine::new(r, now)).collect(), all))
}

/// One AI's findings in a stretch of time, for its timeline: when, the id, what, and how often.
pub async fn of(
    pool: &SqlitePool,
    identity: &str,
    (from, until): (i64, i64),
    most: i64,
) -> AppResult<Vec<(i64, String, String)>> {
    let rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE f.identity_id = ? AND f.found_at BETWEEN ? AND ? ORDER BY f.found_at DESC LIMIT ?"
    )))
    .bind(identity)
    .bind(from)
    .bind(until)
    .bind(most)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let who = if r.by_ai {
                "The AI review says"
            } else {
                "Keyholder noticed"
            };
            let line = format!("{who}: it {}", r.words());
            (r.found_at, r.id, line)
        })
        .collect())
}

/// Something the owner said is normal.
#[derive(Debug)]
struct Expected {
    id: i64,
    who: String,
    what: &'static str,
    program: String,
    until: String,
}

/// What one AI did in the last day, in numbers.
#[derive(Debug, sqlx::FromRow)]
struct Day {
    id: String,
    name: String,
    programs: i64,
    files: i64,
    requests: i64,
    findings: i64,
}

async fn day(pool: &SqlitePool, now: i64) -> AppResult<Vec<Day>> {
    Ok(sqlx::query_as(
        "SELECT i.id, i.name,
                (SELECT coalesce(sum(p.times), 0) FROM activity_programs p WHERE p.identity_id = i.id AND p.at > ?1)
                    AS programs,
                (SELECT coalesce(sum(f.times), 0) FROM activity_files f JOIN folder_requests l ON l.id = f.loan_id
                  WHERE l.identity_id = i.id AND f.at > ?1) AS files,
                (SELECT count(*) FROM requests r WHERE r.identity_id = i.id AND r.created_at > ?1)
              + (SELECT count(*) FROM root_requests r WHERE r.identity_id = i.id AND r.created_at > ?1)
              + (SELECT count(*) FROM folder_requests r WHERE r.identity_id = i.id AND r.created_at > ?1)
              + (SELECT count(*) FROM ssh_requests r WHERE r.identity_id = i.id AND r.created_at > ?1)
              + (SELECT count(*) FROM delivery_requests r WHERE r.identity_id = i.id AND r.created_at > ?1) AS requests,
                (SELECT count(*) FROM watch_findings w WHERE w.identity_id = i.id AND w.found_at > ?1) AS findings
           FROM identities i WHERE i.id <> ?2 ORDER BY i.name",
    )
    .bind(now - DAY_MS)
    .bind(kh_store::DELIVERIES_IDENTITY)
    .fetch_all(pool)
    .await?)
}

#[derive(Template)]
#[template(path = "findings.html")]
struct ListPage {
    c: Chrome,
    new: Vec<FindingLine>,
    seen: Vec<FindingLine>,
    older: Option<String>,
    first: bool,
    expected: Vec<Expected>,
    day: Vec<Day>,
    /// How far the AI review is. Empty without one.
    reviewed: Vec<Reviewed>,
}

#[derive(Debug, Deserialize)]
pub struct Before {
    /// The last finding of the page before.
    #[serde(default)]
    before: String,
}

/// `GET /findings`.
pub async fn list(
    State(app): State<AppState>,
    s: Session,
    Query(b): Query<Before>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let before = FindingId::parse(&b.before).ok().map(|i| i.to_string());
    // Ids begin with the time, so their order is that of the findings.
    let mut rows: Vec<Row> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE ?1 IS NULL OR f.id < ?1 ORDER BY f.id DESC LIMIT ?2"
    )))
    .bind(&before)
    .bind(i64::try_from(PAGE + 1).unwrap_or(i64::MAX))
    .fetch_all(pool)
    .await?;
    let more = rows.len() > PAGE;
    rows.truncate(PAGE);
    let older = rows
        .last()
        .filter(|_| more)
        .map(|r| format!("/findings?before={}", r.id));
    let (seen, new): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r.seen_at.is_some());
    let lines = |rows: Vec<&Row>| rows.into_iter().map(|r| FindingLine::new(r, now)).collect();
    let expected: Vec<(i64, String, String, String, i64)> = sqlx::query_as(
        "SELECT e.id, i.name, e.rule, e.program, e.until FROM watch_expected e JOIN identities i ON i.id = e.identity_id
          WHERE e.ended_at IS NULL AND e.until > ? ORDER BY e.until",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;
    page(&ListPage {
        c: chrome(&app, "Findings", "findings", &s).await?,
        new: lines(new),
        seen: lines(seen),
        older,
        first: before.is_none(),
        expected: expected
            .into_iter()
            .map(|(id, who, rule, program, until)| Expected {
                id,
                who,
                what: words(&rule),
                program: shown(&program),
                until: fmt::date(until, app.cfg.utc_offset_minutes),
            })
            .collect(),
        day: day(pool, now).await?,
        reviewed: watcher::reviewed(pool, app.cfg.utc_offset_minutes).await?,
    })
}

/// What a finding points at.
#[derive(Debug)]
struct Pointed {
    when: String,
    what: String,
    text: String,
    link: Option<String>,
    notes: String,
}

#[derive(Template)]
#[template(path = "finding.html")]
struct ShowPage {
    c: Chrome,
    id: String,
    /// The AI's page, and its name.
    ai: Option<String>,
    who: String,
    what: &'static str,
    about: &'static str,
    level: &'static str,
    high: bool,
    first: String,
    last: String,
    times: i64,
    lines: Vec<Pointed>,
    more: bool,
    /// The review that found it, and what the model wrote about it.
    review: Option<(String, String)>,
    seen: Option<String>,
    /// It grew while the person looked at it.
    grew: bool,
    /// The programs that can be called normal.
    programs: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
pub struct Grew {
    #[serde(default)]
    grew: u8,
}

/// `GET /findings/{id}`.
pub async fn show(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Query(g): Query<Grew>,
) -> AppResult<Response> {
    let person = match person_or_redirect(&app, &s).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    let id = FindingId::parse(&id)
        .map_err(|_| AppError::NotFound)?
        .to_string();
    let pool = app.store.pool();
    let offset = app.cfg.utc_offset_minutes;
    let r: Row = sqlx::query_as(sqlx::AssertSqlSafe(format!("{SELECT} WHERE f.id = ?")))
        .bind(&id)
        .fetch_optional(pool)
        .await?
        .ok_or(AppError::NotFound)?;
    let (lines, mut programs) = pointed(pool, &id, offset).await?;
    programs.sort();
    programs.dedup();
    let owner = people::get(pool, &person)
        .await?
        .is_some_and(|p| p.role == "owner");
    // A rule can be told what is normal. A model can't.
    if r.identity_id.is_none() || !owner || r.by_ai {
        programs.clear();
    }
    let when = |at| format!("{} {}", fmt::date(at, offset), fmt::clock(at, offset));
    let who = who(r.name.as_deref());
    let review = match &r.review_id {
        Some(review) => {
            let said = said(pool, review, r.said.as_deref().unwrap_or_default()).await?;
            Some((review.clone(), said))
        }
        None => None,
    };
    page(&ShowPage {
        c: chrome(&app, format!("{who} {}", r.words()), "finding", &s).await?,
        ai: r.identity_id.as_ref().map(|i| format!("/identities/{i}")),
        who,
        what: r.words(),
        about: r.about(),
        level: level_word(&r.level),
        high: Level::parse(&r.level) == Some(Level::High),
        first: when(r.first_at),
        last: when(r.last_at),
        times: r.times,
        more: usize::try_from(r.times).unwrap_or(0) > lines.len() && !lines.is_empty(),
        lines,
        review,
        seen: r.seen_at.map(when),
        grew: g.grew == 1,
        programs: programs.into_iter().map(|p| (shown(&p), p)).collect(),
        id,
    })
}

/// What the model wrote, with the names behind the markers while they are kept.
async fn said(pool: &SqlitePool, review: &str, text: &str) -> AppResult<String> {
    let names: Option<String> = sqlx::query_scalar("SELECT names FROM watch_reviews WHERE id = ?")
        .bind(review)
        .fetch_optional(pool)
        .await?
        .flatten();
    let text = watcher::names(names.as_deref())?
        .into_iter()
        .fold(text.to_owned(), |t, (marker, name)| {
            t.replace(&marker, &name)
        });
    Ok(shown(&text))
}

/// The lines of a finding that are still there, by time, and the programs in them.
async fn pointed(
    pool: &SqlitePool,
    id: &str,
    offset: i32,
) -> AppResult<(Vec<Pointed>, Vec<String>)> {
    let when = |at| format!("{} {}", fmt::date(at, offset), fmt::clock(at, offset));
    let mut out: Vec<(i64, Pointed)> = Vec::new();
    let mut names = Vec::new();
    let rows: Vec<(i64, String, String, String, bool, i64)> = sqlx::query_as(
        "SELECT p.at, p.program, p.line, h.name, p.as_root, p.times
           FROM watch_lines l JOIN activity_programs p ON p.id = l.ref JOIN hosts h ON h.id = p.host_id
          WHERE l.finding_id = ? AND l.source = 'program'",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    for (at, program, line, machine, root, times) in rows {
        let as_root = if root { " as root" } else { "" };
        out.push((
            at,
            Pointed {
                when: when(at),
                what: format!("Started {}{as_root} on {machine}", shown(&program)),
                text: shown(&line),
                link: None,
                notes: often(times),
            },
        ));
        names.push(program);
    }
    type File = (i64, String, String, String, String, String, bool, i64);
    let rows: Vec<File> = sqlx::query_as(
        "SELECT f.at, f.action, rtrim(r.path, '/') || '/' || f.path, f.program, h.name, f.loan_id,
                f.refused IS NOT NULL, f.times
           FROM watch_lines l JOIN activity_files f ON f.id = l.ref JOIN hosts h ON h.id = f.host_id
           JOIN folder_requests r ON r.id = f.loan_id
          WHERE l.finding_id = ? AND l.source = 'file'",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    for (at, action, path, program, machine, loan, refused, times) in rows {
        let did = match (refused, action.as_str()) {
            (true, _) => "Tried to open a file, and didn't get it,",
            (_, "read") => "Read a file",
            (_, "deleted") => "Deleted a file or folder",
            (_, "renamed") => "Renamed a file or folder",
            (_, "created") => "Made a file or folder",
            _ => "Changed a file",
        };
        out.push((
            at,
            Pointed {
                when: when(at),
                what: format!("{did} on {machine}, with {}", shown(&program)),
                text: shown(&path),
                link: Some(format!("/folders/{loan}")),
                notes: often(times),
            },
        ));
        names.push(program);
    }
    for (source, page, table) in [
        ("key", "requests", "requests"),
        ("root", "runs", "root_requests"),
        ("folder", "folders", "folder_requests"),
        ("visit", "visits", "ssh_requests"),
        ("delivery", "deliveries", "delivery_requests"),
    ] {
        let rows: Vec<(i64, String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT r.created_at, r.id, r.reason FROM watch_lines l JOIN {table} r ON r.id = l.ref
              WHERE l.finding_id = ? AND l.source = ?"
        )))
        .bind(id)
        .bind(source)
        .fetch_all(pool)
        .await?;
        out.extend(rows.into_iter().map(|(at, request, reason)| {
            let line = Pointed {
                when: when(at),
                what: "Asked for something, with this reason".to_owned(),
                text: shown(&reason),
                link: Some(format!("/{page}/{request}")),
                notes: String::new(),
            };
            (at, line)
        }));
    }
    out.sort_by_key(|(at, _)| *at);
    names.retain(|n| !n.is_empty());
    Ok((out.into_iter().map(|(_, l)| l).collect(), names))
}

fn often(times: i64) -> String {
    if times > 1 {
        format!("{times} times within a minute or so")
    } else {
        String::new()
    }
}

#[derive(Debug, Deserialize)]
pub struct SeenForm {
    /// How often it had happened on the page that the person saw.
    times: i64,
}

/// `POST /findings/{id}/seen`. No passkey: it takes the finding off Now, and changes nothing else.
pub async fn seen(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(f): Form<SeenForm>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = FindingId::parse(&id).map_err(|_| AppError::NotFound)?;
    Ok(if watch::seen(&app.store, id, f.times, person).await? {
        see_other("/findings")
    } else {
        see_other(&format!("/findings/{id}?grew=1"))
    })
}

/// `POST /findings/expected/{id}/end`.
pub async fn end_expected(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<i64>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    watch::end_expected(&app.store, id, person).await?;
    Ok(see_other("/findings#expected"))
}

#[derive(Template)]
#[template(path = "watch_copy.html")]
struct CopyPage {
    c: Chrome,
    id: String,
    name: String,
    count: usize,
    more: usize,
    text: String,
    names: Vec<(String, String)>,
}

/// `GET /identities/{id}/copy`: what a review of the last day would be given. Nothing is sent.
pub async fn copy(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = IdentityId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let row = query::identity(pool, &id.to_string(), now)
        .await?
        .ok_or(AppError::NotFound)?;
    let range = watch::copy::since(pool, now - DAY_MS).await?;
    let copy = watch::copy::make(pool, &id, range).await?;
    page(&CopyPage {
        c: chrome(
            &app,
            format!("What would be sent about {}", row.name),
            "copy",
            &s,
        )
        .await?,
        id: id.to_string(),
        name: row.name,
        count: copy.lines.len(),
        more: copy.more,
        text: copy.text()?,
        names: copy
            .names()
            .into_iter()
            .map(|(marker, name)| (marker, shown(&name)))
            .collect(),
    })
}
