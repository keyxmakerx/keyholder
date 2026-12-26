//! The AI review's own pages (decision 0008): the connected service, how far each AI was reviewed, and for each review the
//! exact text that was sent.

use askama::Template;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::ReviewId;
use kh_core::root::shown::shown;
use kh_core::watch::review::{Concern, INSTRUCTIONS};
use kh_core::watch::wire::{Format, Trouble};
use sqlx::SqlitePool;

use super::{chrome, fmt, person_or_redirect};
use crate::auth::people;
use crate::watch::actions::{CLAUDE_CODE_URL, NOT_HERE};
use crate::watch::reviews;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page};

/// How many reviews the list has.
const SOME: i64 = 50;

/// The connected service.
#[derive(Debug)]
struct Connected {
    host: String,
    url: String,
    asked_as: &'static str,
    model: String,
    since: String,
    reviews: i64,
    reviews_a_day: i64,
    tokens: String,
    tokens_a_day: String,
    /// A limit is reached, so reviews wait.
    full: bool,
    /// `kh-watcher` has lost its key.
    lost: bool,
}

/// How far one AI was reviewed.
#[derive(Debug)]
pub struct Reviewed {
    pub id: String,
    pub name: String,
    pub until: String,
    /// What is missing, if something is.
    pub missing: String,
}

/// One review in the list.
#[derive(Debug)]
struct ReviewLine {
    id: String,
    who: String,
    when: String,
    lines: i64,
    state: String,
}

#[derive(Template)]
#[template(path = "watcher.html")]
struct WatcherPage {
    c: Chrome,
    service: Option<Connected>,
    /// `kh-watcher` asked for work a moment ago.
    here: bool,
    not_here: &'static str,
    owner: bool,
    formats: Vec<(&'static str, &'static str, &'static str)>,
    ais: Vec<Reviewed>,
    reviews: Vec<ReviewLine>,
}

fn asked_as(f: Format) -> &'static str {
    match f {
        Format::Anthropic => "Anthropic (Messages API)",
        Format::OpenAi => "OpenAI and services that work like it (chat completions)",
        Format::ClaudeCode => "Claude Code on this server, with your own login",
    }
}

/// Where most people's service is.
fn usual_url(f: Format) -> &'static str {
    match f {
        Format::Anthropic => "https://api.anthropic.com",
        Format::OpenAi => "https://api.openai.com/v1",
        Format::ClaudeCode => CLAUDE_CODE_URL,
    }
}

/// 1234567 as "1,234,567".
fn grouped(n: i64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, d) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(d);
    }
    out
}

/// How far the connected service reviewed each AI. Empty without a service.
pub async fn reviewed(pool: &SqlitePool, offset: i32) -> AppResult<Vec<Reviewed>> {
    type Row = (String, String, Option<i64>, i64, Option<i64>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT i.id, i.name, iif(p.reviewed_at IS NULL, NULL, (SELECT e.at_ms FROM events e WHERE e.seq = p.seq)),
                coalesce(p.failed, 0),
                (SELECT r.more FROM watch_reviews r
                  WHERE r.identity_id = i.id AND r.service_id = s.id AND r.state = 'done' ORDER BY r.id DESC LIMIT 1)
           FROM identities i JOIN watch_services s ON s.ended_at IS NULL
           LEFT JOIN watch_progress p ON p.identity_id = i.id AND p.service_id = s.id
          WHERE i.id <> ? ORDER BY i.name",
    )
    .bind(kh_store::DELIVERIES_IDENTITY)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name, until, failed, more)| {
            let missing = match (failed, more.unwrap_or(0)) {
                (0, 0) => String::new(),
                (0, n) => format!("{n} lines of the last review didn't fit"),
                (1, _) => "The last review failed".to_owned(),
                (n, _) => format!("The last {n} reviews failed"),
            };
            Reviewed {
                id,
                name,
                until: until.map_or_else(
                    || "Not reviewed yet".to_owned(),
                    |at| format!("{} {}", fmt::date(at, offset), fmt::clock(at, offset)),
                ),
                missing,
            }
        })
        .collect())
}

/// How a review went, as a sentence.
fn state_words(state: &str, trouble: Option<&str>, tries: i64) -> String {
    match (state, trouble.and_then(Trouble::parse)) {
        ("done", _) => "Reviewed.".to_owned(),
        ("failed", Some(t)) => format!("Failed. {}", t.words()),
        ("failed", None) => "Failed.".to_owned(),
        ("taken", _) => "At the service now.".to_owned(),
        _ if tries > 0 => "Waits for a second try.".to_owned(),
        _ => "Waits for the watcher.".to_owned(),
    }
}

/// `GET /watcher`.
pub async fn show(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let person = match person_or_redirect(&app, &s).await? {
        Ok(p) => p,
        Err(r) => return Ok(r),
    };
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let offset = app.cfg.utc_offset_minutes;
    let (reviews, tokens) = reviews::used(pool, now).await?;
    let service = reviews::service(pool).await?.map(|v| Connected {
        host: reviews::host_of(&v.url),
        asked_as: Format::parse(&v.format).map_or("", asked_as),
        url: v.url,
        model: v.model,
        since: format!(
            "{} {}",
            fmt::date(v.connected_at, offset),
            fmt::clock(v.connected_at, offset)
        ),
        reviews,
        reviews_a_day: v.reviews_a_day,
        tokens: grouped(tokens),
        tokens_a_day: grouped(v.tokens_a_day),
        full: reviews >= v.reviews_a_day || tokens >= v.tokens_a_day,
        lost: v.lost_at.is_some(),
    });
    type Row = (String, String, i64, i64, String, Option<String>, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT r.id, i.name, r.made_at, r.lines, r.state, r.trouble, r.tries
           FROM watch_reviews r JOIN identities i ON i.id = r.identity_id ORDER BY r.id DESC LIMIT ?",
    )
    .bind(SOME)
    .fetch_all(pool)
    .await?;
    page(&WatcherPage {
        c: chrome(&app, "The AI review", "watcher", &s).await?,
        service,
        here: app.watcher.is_here(),
        not_here: NOT_HERE,
        owner: people::get(pool, &person)
            .await?
            .is_some_and(|p| p.role == "owner"),
        formats: Format::ALL
            .iter()
            .map(|f| (f.as_str(), asked_as(*f), usual_url(*f)))
            .collect(),
        ais: reviewed(pool, offset).await?,
        reviews: rows
            .into_iter()
            .map(|(id, who, at, lines, state, trouble, tries)| ReviewLine {
                id,
                who,
                when: format!("{} {}", fmt::date(at, offset), fmt::clock(at, offset)),
                lines,
                state: state_words(&state, trouble.as_deref(), tries),
            })
            .collect(),
    })
}

#[derive(sqlx::FromRow)]
struct Row {
    identity_id: String,
    name: String,
    url: String,
    model: String,
    made_at: i64,
    state: String,
    trouble: Option<String>,
    tries: i64,
    text: Option<String>,
    names: Option<String>,
    sha256: Vec<u8>,
    planted: i64,
    lines: i64,
    more: i64,
    tokens_in: i64,
    tokens_out: i64,
}

#[derive(Template)]
#[template(path = "review.html")]
struct ReviewPage {
    c: Chrome,
    ai: String,
    who: String,
    state: String,
    /// Whether it may have been sent.
    sent: bool,
    service: String,
    model: String,
    when: String,
    tries: i64,
    lines: i64,
    more: i64,
    tokens: String,
    sha256: String,
    instructions: &'static str,
    /// Each line, and whether Keyholder made it up. `None` once the records behind it are gone.
    text: Option<Vec<(String, bool)>>,
    names: Vec<(String, String)>,
    found: Vec<(String, &'static str)>,
}

/// What each marker of a review stands for, while that is kept.
pub fn names(json: Option<&str>) -> AppResult<Vec<(String, String)>> {
    Ok(json
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default())
}

/// `GET /reviews/{id}`.
pub async fn review(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = ReviewId::parse(&id)
        .map_err(|_| AppError::NotFound)?
        .to_string();
    let pool = app.store.pool();
    let offset = app.cfg.utc_offset_minutes;
    let r: Row = sqlx::query_as(
        "SELECT r.identity_id, i.name, s.url, s.model, r.made_at, r.state, r.trouble, r.tries, r.text, r.names,
                r.sha256, r.planted, r.lines, r.more, r.tokens_in, r.tokens_out
           FROM watch_reviews r JOIN identities i ON i.id = r.identity_id JOIN watch_services s ON s.id = r.service_id
          WHERE r.id = ?",
    )
    .bind(&id)
    .fetch_optional(pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let found: Vec<(String, String)> =
        sqlx::query_as("SELECT id, kind FROM watch_findings WHERE review_id = ? ORDER BY id")
            .bind(&id)
            .fetch_all(pool)
            .await?;
    page(&ReviewPage {
        c: chrome(&app, format!("A review of {}", r.name), "review", &s).await?,
        ai: r.identity_id,
        who: r.name,
        state: state_words(&r.state, r.trouble.as_deref(), r.tries),
        sent: r.tries > 0,
        service: reviews::host_of(&r.url),
        model: r.model,
        when: format!(
            "{} {}",
            fmt::date(r.made_at, offset),
            fmt::clock(r.made_at, offset)
        ),
        tries: r.tries,
        lines: r.lines,
        more: r.more,
        tokens: format!("{} in, {} out", grouped(r.tokens_in), grouped(r.tokens_out)),
        sha256: hex::encode(&r.sha256),
        instructions: INSTRUCTIONS,
        text: r.text.map(|t| {
            t.lines()
                .zip(1..)
                .map(|(l, n)| (l.to_owned(), n == r.planted))
                .collect()
        }),
        names: names(r.names.as_deref())?
            .into_iter()
            .map(|(marker, name)| (marker, shown(&name)))
            .collect(),
        found: found
            .into_iter()
            .map(|(id, kind)| (id, Concern::parse(&kind).map_or("", Concern::words)))
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers_in_groups() {
        for (n, want) in [
            (0, "0"),
            (999, "999"),
            (1000, "1,000"),
            (1_234_567, "1,234,567"),
        ] {
            assert_eq!(super::grouped(n), want);
        }
    }
}
