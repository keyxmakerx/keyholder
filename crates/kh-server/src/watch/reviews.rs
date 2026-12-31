//! Reviews by the connected AI service (decision 0008): when one is due, what it gets, and what its answer means.
//!
//! Nothing in here sends anything. `kh-watcher` fetches a review over its socket (see [`super::desk`]). An answer can add
//! findings and nothing else, so it can't touch what a rule found.

use std::collections::{BTreeMap, BTreeSet};

use kh_core::id::{FindingId, IdentityId, ReviewId};
use kh_core::watch::Level;
use kh_core::watch::review::{Concern, PLANTS, Said, read_answer};
use kh_core::watch::wire::{Outcome, Review, Trouble};
use serde_json::json;
use sqlx::SqlitePool;

use super::copy::{self, Ref};
use super::{HOUR_MS, NEWS, new_finding_id};
use crate::events::{Actor, Store, WriteTx, ev};
use crate::util::{random_bytes, sha256};
use crate::web::error::{AppError, AppResult};

const MINUTE_MS: i64 = 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;
/// How often one AI is reviewed.
const EVERY_MS: i64 = HOUR_MS;
/// How often a review is tried.
const TRIES: i64 = 2;
/// How long to wait before the second try, if the service was busy or out of reach.
const AGAIN_AFTER_MS: i64 = MINUTE_MS;
/// A review that nobody fetched for this long has failed.
const FETCHED_WITHIN_MS: i64 = 30 * MINUTE_MS;
/// So has one that was fetched and never came back.
const BACK_WITHIN_MS: i64 = 10 * MINUTE_MS;
/// After this many failures in a row the owner is told, and once a day for as long as it goes on.
const TOLD_AFTER: i64 = 3;

/// An alert to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tell {
    /// How much it matters.
    pub weight: crate::alerts::Weight,
    /// Its title.
    pub title: &'static str,
    /// Its text, without the origin's link.
    pub text: String,
    /// The page to look at.
    pub page: String,
}

/// The connected service, without its key, which is only in `kh-watcher`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Service {
    /// The connection.
    pub id: String,
    /// How it is asked.
    pub format: String,
    /// Its address.
    pub url: String,
    /// The model.
    pub model: String,
    /// The most reviews in 24 hours.
    pub reviews_a_day: i64,
    /// The most tokens in 24 hours.
    pub tokens_a_day: i64,
    /// The last event before it was connected.
    pub after_seq: i64,
    /// When that was.
    pub connected_at: i64,
    /// Since when `kh-watcher` has no key for it.
    pub lost_at: Option<i64>,
}

/// The connected service, if there is one.
///
/// # Errors
///
/// A database error.
pub async fn service(pool: &SqlitePool) -> AppResult<Option<Service>> {
    Ok(sqlx::query_as(
        "SELECT id, format, url, model, reviews_a_day, tokens_a_day, after_seq, connected_at, lost_at
           FROM watch_services WHERE ended_at IS NULL",
    )
    .fetch_optional(pool)
    .await?)
}

/// How many reviews and tokens were used in the last 24 hours. Every try counts.
///
/// # Errors
///
/// A database error.
pub async fn used(pool: &SqlitePool, now: i64) -> AppResult<(i64, i64)> {
    Ok(sqlx::query_as(
        "SELECT coalesce(sum(max(tries, 1)), 0), coalesce(sum(tokens_in + tokens_out), 0)
           FROM watch_reviews WHERE made_at > ?",
    )
    .bind(now - DAY_MS)
    .fetch_one(pool)
    .await?)
}

/// Does what is due: forgets old texts, gives up on reviews that are stuck, and makes new ones.
///
/// # Errors
///
/// A database error. The next call goes on.
pub async fn tick(store: &Store, now: i64) -> AppResult<Vec<Tell>> {
    let pool = store.pool();
    sqlx::query(
        "UPDATE watch_reviews SET text = NULL, names = NULL, refs = NULL WHERE text IS NOT NULL AND until <= ?",
    )
    .bind(now)
    .execute(pool)
    .await?;
    let stuck: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM watch_reviews
          WHERE (state = 'waiting' AND take_at < ?1 - ?2) OR (state = 'taken' AND taken_at < ?1 - ?3)",
    )
    .bind(now)
    .bind(FETCHED_WITHIN_MS)
    .bind(BACK_WITHIN_MS)
    .fetch_all(pool)
    .await?;
    let mut out = Vec::new();
    for id in stuck {
        out.extend(not_done(store, &id, now).await?);
    }
    let Some(service) = service(pool).await?.filter(|s| s.lost_at.is_none()) else {
        return Ok(out);
    };
    // Those with something new since their last review, unless that was less than an hour ago.
    let due: Vec<(String, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.id, coalesce((SELECT p.seq FROM watch_progress p WHERE p.identity_id = i.id AND p.service_id = ?1),
                               ?2) AS after
           FROM identities i
          WHERE i.id <> ?3
            AND NOT EXISTS (SELECT 1 FROM watch_reviews r WHERE r.identity_id = i.id
                             AND (r.state IN ('waiting', 'taken') OR (r.service_id = ?1 AND r.made_at > ?4)))
            AND EXISTS (SELECT 1 FROM events e WHERE e.seq > after AND e.kind IN {NEWS})
          ORDER BY after, i.id"
    )))
    .bind(&service.id)
    .bind(service.after_seq)
    .bind(kh_store::DELIVERIES_IDENTITY)
    .bind(now - EVERY_MS)
    .fetch_all(pool)
    .await?;
    let mut waits = None;
    for (who, after) in due {
        if has_room(pool, &service, &who, now).await? {
            make(store, &service, &who, after, now).await?;
        } else {
            waits.get_or_insert(who);
        }
    }
    if let Some(who) = waits {
        out.extend(full(pool, &service, &who, now).await?);
    }
    Ok(out)
}

/// Whether the day's limit leaves room to review this AI. The last quarter is only for those that had less than an equal
/// share, so that one busy AI can't use up what the others need.
async fn has_room(pool: &SqlitePool, s: &Service, who: &str, now: i64) -> AppResult<bool> {
    let (reviews, tokens) = used(pool, now).await?;
    if reviews >= s.reviews_a_day || tokens >= s.tokens_a_day {
        return Ok(false);
    }
    if reviews * 4 < s.reviews_a_day * 3 && tokens * 4 < s.tokens_a_day * 3 {
        return Ok(true);
    }
    let (reviews, tokens, ais): (i64, i64, i64) = sqlx::query_as(
        "SELECT coalesce(sum(max(tries, 1)), 0), coalesce(sum(tokens_in + tokens_out), 0),
                (SELECT count(*) FROM identities WHERE id <> ?3)
           FROM watch_reviews WHERE made_at > ?1 AND identity_id = ?2",
    )
    .bind(now - DAY_MS)
    .bind(who)
    .bind(kh_store::DELIVERIES_IDENTITY)
    .fetch_one(pool)
    .await?;
    Ok(reviews * ais < s.reviews_a_day && tokens * ais < s.tokens_a_day)
}

/// Tells the owner, once a day, that the limit makes an AI wait.
async fn full(pool: &SqlitePool, s: &Service, who: &str, now: i64) -> AppResult<Option<Tell>> {
    let told = sqlx::query(
        "UPDATE watch_services SET full_told_at = ?1
          WHERE id = ?2 AND ended_at IS NULL AND (full_told_at IS NULL OR full_told_at <= ?1 - ?3)",
    )
    .bind(now)
    .bind(&s.id)
    .bind(DAY_MS)
    .execute(pool)
    .await?;
    if told.rows_affected() == 0 {
        return Ok(None);
    }
    let name: String = sqlx::query_scalar("SELECT name FROM identities WHERE id = ?")
        .bind(who)
        .fetch_one(pool)
        .await?;
    Ok(Some(Tell {
        weight: crate::alerts::Weight::Routine,
        title: "Keyholder: the AI review has reached its limit",
        text: format!(
            "What {name} did waits for a review, because of the limit that you set for 24 hours. It goes on when there \
             is room again. To raise the limit, connect the service again. The fixed rules go on."
        ),
        page: "/watcher".to_owned(),
    }))
}

/// Makes a review of what is new about one AI. If nothing is, it notes how far it looked.
async fn make(store: &Store, service: &Service, who: &str, after: i64, now: i64) -> AppResult<()> {
    let pool = store.pool();
    let to: i64 = sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM events")
        .fetch_one(pool)
        .await?;
    let identity = IdentityId::parse(who).map_err(|_| AppError::NotFound)?;
    let mut copy = copy::make(pool, &identity, (after, to)).await?;
    if copy.lines.is_empty() {
        let mut tx = store.begin_write().await?;
        reviewed_to(&mut tx, service_and(&service.id, who), to, now).await?;
        tx.commit().await?;
        return Ok(());
    }
    let plant = &PLANTS[below(PLANTS.len())];
    let place = below(copy.lines.len() + 1);
    let planted = copy.plant(plant, place);
    let text = copy.text()?;
    let sha = sha256(text.as_bytes());
    // As long as every record in it, and 90 days at most.
    let until = copy
        .refs
        .iter()
        .flatten()
        .filter_map(|r| r.until)
        .min()
        .unwrap_or(i64::MAX)
        .min(now + 90 * DAY_MS);
    let id = ReviewId::from_parts(u64::try_from(now).unwrap_or(0), random_bytes())
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("no review id: the clock is wrong")))?;
    let mut tx = store.begin_write().await?;
    // The service may have been disconnected meanwhile.
    sqlx::query(
        "INSERT INTO watch_reviews (id, service_id, identity_id, after_seq, to_seq, made_at, take_at, text, names, refs,
                                    until, sha256, planted, lines, more)
         SELECT ?1, id, ?2, ?3, ?4, ?5, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13
           FROM watch_services WHERE id = ?14 AND ended_at IS NULL",
    )
    .bind(id.to_string())
    .bind(who)
    .bind(after)
    .bind(to)
    .bind(now)
    .bind(&text)
    .bind(serde_json::to_string(&copy.names())?)
    .bind(serde_json::to_string(&copy.refs)?)
    .bind(until)
    .bind(&sha[..])
    .bind(count(planted))
    .bind(count(copy.lines.len()))
    .bind(count(copy.more))
    .bind(&service.id)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(())
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A random number below `n`. That a few come up a little more often doesn't matter here.
fn below(n: usize) -> usize {
    let r = u64::from_le_bytes(random_bytes());
    usize::try_from(r % u64::try_from(n.max(1)).unwrap_or(1)).unwrap_or(0)
}

#[derive(Clone, Copy)]
struct ServiceAnd<'a> {
    service: &'a str,
    who: &'a str,
}

fn service_and<'a>(service: &'a str, who: &'a str) -> ServiceAnd<'a> {
    ServiceAnd { service, who }
}

async fn reviewed_to(tx: &mut WriteTx, of: ServiceAnd<'_>, seq: i64, now: i64) -> AppResult<()> {
    sqlx::query(
        "INSERT INTO watch_progress (identity_id, service_id, seq, reviewed_at, failed) VALUES (?1, ?2, ?3, ?4, 0)
         ON CONFLICT (identity_id) DO UPDATE SET service_id = ?2, seq = ?3, reviewed_at = ?4, failed = 0, told_at = NULL",
    )
    .bind(of.who)
    .bind(of.service)
    .bind(seq)
    .bind(now)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Hands out the next review of a connection.
///
/// # Errors
///
/// A database error.
pub async fn take(store: &Store, connection: &str, now: i64) -> AppResult<Option<Review>> {
    let mut tx = store.begin_write().await?;
    let next: Option<(String, String)> = sqlx::query_as(
        "UPDATE watch_reviews SET state = 'taken', taken_at = ?1, tries = tries + 1
          WHERE id = (SELECT r.id FROM watch_reviews r JOIN watch_services s ON s.id = r.service_id
                       WHERE r.state = 'waiting' AND r.take_at <= ?1 AND r.text IS NOT NULL
                         AND s.id = ?2 AND s.ended_at IS NULL
                       ORDER BY r.take_at, r.id LIMIT 1)
        RETURNING id, text",
    )
    .bind(now)
    .bind(connection)
    .fetch_optional(tx.conn())
    .await?;
    tx.commit().await?;
    Ok(next.and_then(|(id, text)| {
        Some(Review {
            id: ReviewId::parse(&id).ok()?,
            connection: connection.to_owned(),
            text,
        })
    }))
}

/// Gives up on a try that nobody will finish.
async fn not_done(store: &Store, id: &str, now: i64) -> AppResult<Option<Tell>> {
    let id = ReviewId::parse(id).map_err(|_| AppError::NotFound)?;
    finish(store, id, Outcome::Failed(Trouble::NotDone), now)
        .await
        .map(|t| t.into_iter().next())
}

/// Gives up on what `kh-watcher` had when it stopped. It only works on one at a time, and says so when it asks.
///
/// # Errors
///
/// A database error.
pub async fn drop_taken(store: &Store, now: i64) -> AppResult<Vec<Tell>> {
    let taken: Vec<String> =
        sqlx::query_scalar("SELECT id FROM watch_reviews WHERE state = 'taken'")
            .fetch_all(store.pool())
            .await?;
    let mut out = Vec::new();
    for id in taken {
        out.extend(not_done(store, &id, now).await?);
    }
    Ok(out)
}

#[derive(sqlx::FromRow)]
struct Open {
    service_id: String,
    identity_id: String,
    name: String,
    model: String,
    url: String,
    to_seq: i64,
    state: String,
    tries: i64,
    refs: Option<String>,
    sha256: Vec<u8>,
    planted: i64,
    lines: i64,
    more: i64,
}

/// Takes in how a review went. One that is already over, or was never handed out, is left alone.
///
/// # Errors
///
/// A database error.
pub async fn finish(
    store: &Store,
    id: ReviewId,
    outcome: Outcome,
    now: i64,
) -> AppResult<Vec<Tell>> {
    let mut tx = store.begin_write().await?;
    let gave_up = matches!(outcome, Outcome::Failed(Trouble::NotDone));
    let open: Option<Open> = sqlx::query_as(
        "SELECT r.service_id, r.identity_id, i.name, s.model, s.url, r.to_seq, r.state, r.tries, r.refs, r.sha256,
                r.planted, r.lines, r.more
           FROM watch_reviews r JOIN identities i ON i.id = r.identity_id JOIN watch_services s ON s.id = r.service_id
          WHERE r.id = ?1 AND (r.state = 'taken' OR (?2 AND r.state = 'waiting'))",
    )
    .bind(id.to_string())
    .bind(gave_up)
    .fetch_optional(tx.conn())
    .await?;
    let Some(o) = open else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let trouble = match outcome {
        Outcome::Failed(t) => Some(t),
        Outcome::Answered {
            text,
            tokens_in,
            tokens_out,
        } => {
            sqlx::query(
                "UPDATE watch_reviews SET tokens_in = tokens_in + ?, tokens_out = tokens_out + ? WHERE id = ?",
            )
            .bind(tokens(tokens_in))
            .bind(tokens(tokens_out))
            .bind(id.to_string())
            .execute(tx.conn())
            .await?;
            let sent = usize::try_from(o.lines).unwrap_or(0);
            match read_answer(&text, sent) {
                Err(_) => Some(Trouble::BadAnswer),
                Ok(said) => {
                    let planted = usize::try_from(o.planted).unwrap_or(0);
                    let saw_it = said.iter().any(|s| s.lines.contains(&planted));
                    // What it did see counts, also if it missed the planted line.
                    out.extend(note(&mut tx, &id, &o, said, planted, now).await?);
                    (!saw_it).then_some(Trouble::MissedPlanted)
                }
            }
        }
    };
    match trouble {
        None => {
            sqlx::query("UPDATE watch_reviews SET state = 'done', ended_at = ? WHERE id = ?")
                .bind(now)
                .bind(id.to_string())
                .execute(tx.conn())
                .await?;
            reviewed_to(
                &mut tx,
                service_and(&o.service_id, &o.identity_id),
                o.to_seq,
                now,
            )
            .await?;
        }
        Some(t) if o.state == "taken" && o.tries < TRIES && again(t) => {
            let wait = match t {
                Trouble::Busy | Trouble::Unreachable | Trouble::TooSlow => AGAIN_AFTER_MS,
                _ => 0,
            };
            sqlx::query("UPDATE watch_reviews SET state = 'waiting', take_at = ? WHERE id = ?")
                .bind(now + wait)
                .bind(id.to_string())
                .execute(tx.conn())
                .await?;
            tx.commit().await?;
            return Ok(out);
        }
        Some(t) => out.extend(failed(&mut tx, &id, &o, t, now).await?),
    }
    let mut data = json!({
        "identity": o.identity_id, "service": host_of(&o.url), "model": o.model, "lines": o.lines, "more": o.more,
        "tries": o.tries, "sha256": hex::encode(&o.sha256),
    });
    if let Some(t) = trouble {
        data["why"] = json!(t.as_str());
    }
    let kind = if trouble.is_none() {
        "watch.reviewed"
    } else {
        "watch.failed"
    };
    tx.append_event(ev(kind, Actor::System, Some(id.to_string()), data))
        .await?;
    tx.commit().await?;
    Ok(out)
}

fn tokens(n: u64) -> i64 {
    // The service says this, and a sum of such numbers must fit.
    i64::try_from(n.min(100_000_000)).unwrap_or(0)
}

/// Whether trying once more could help.
fn again(t: Trouble) -> bool {
    !matches!(
        t,
        Trouble::KeyRefused
            | Trouble::NotFound
            | Trouble::Refused
            | Trouble::Disconnected
            | Trouble::NotInstalled
            | Trouble::NotSignedIn
            | Trouble::HadTools
    )
}

pub(crate) fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Ends a review that didn't work. Its lines stay new, so the next one has them too.
async fn failed(
    tx: &mut WriteTx,
    id: &ReviewId,
    o: &Open,
    why: Trouble,
    now: i64,
) -> AppResult<Option<Tell>> {
    sqlx::query(
        "UPDATE watch_reviews SET state = 'failed', trouble = ?, ended_at = ? WHERE id = ?",
    )
    .bind(why.as_str())
    .bind(now)
    .bind(id.to_string())
    .execute(tx.conn())
    .await?;
    let in_a_row: i64 = sqlx::query_scalar(
        "INSERT INTO watch_progress (identity_id, service_id, seq, failed)
         SELECT ?1, ?2, after_seq, 1 FROM watch_services WHERE id = ?2
         ON CONFLICT (identity_id) DO UPDATE SET
             seq = iif(service_id = ?2, seq, excluded.seq),
             reviewed_at = iif(service_id = ?2, reviewed_at, NULL),
             failed = iif(service_id = ?2, failed, 0) + 1,
             told_at = iif(service_id = ?2, told_at, NULL),
             service_id = ?2
         RETURNING failed",
    )
    .bind(&o.identity_id)
    .bind(&o.service_id)
    .fetch_one(tx.conn())
    .await?;
    let told = sqlx::query(
        "UPDATE watch_progress SET told_at = ?1
          WHERE identity_id = ?2 AND failed >= ?3 AND (told_at IS NULL OR told_at <= ?1 - ?4)",
    )
    .bind(now)
    .bind(&o.identity_id)
    .bind(TOLD_AFTER)
    .bind(DAY_MS)
    .execute(tx.conn())
    .await?;
    Ok((told.rows_affected() == 1).then(|| Tell {
        // This is also what it looks like when someone stops `kh-watcher`.
        weight: crate::alerts::Weight::Important,
        title: "Keyholder: the AI review doesn't work",
        text: format!(
            "{in_a_row} reviews of what {} did failed in a row. {} The fixed rules go on.",
            o.name,
            why.words()
        ),
        page: "/watcher".to_owned(),
    }))
}

/// Ends the reviews of a service that is being disconnected.
///
/// # Errors
///
/// A database error.
pub async fn disconnected(tx: &mut WriteTx, now: i64) -> AppResult<()> {
    sqlx::query(
        "UPDATE watch_reviews SET state = 'failed', trouble = ?, ended_at = ? WHERE state IN ('waiting', 'taken')",
    )
    .bind(Trouble::Disconnected.as_str())
    .bind(now)
    .execute(tx.conn())
    .await?;
    Ok(())
}

/// Stores what a review found. The planted line is taken out, since the watched AI didn't do that.
async fn note(
    tx: &mut WriteTx,
    review: &ReviewId,
    o: &Open,
    said: Vec<Said>,
    planted: usize,
    now: i64,
) -> AppResult<Option<Tell>> {
    let refs: Vec<Vec<Ref>> = o
        .refs
        .as_deref()
        .map(serde_json::from_str)
        .transpose()?
        .unwrap_or_default();
    // One finding for each kind, with the lines of all of them, so that a second try or a wordy model adds no more.
    let mut by_kind: BTreeMap<Concern, (Level, BTreeSet<usize>, String)> = BTreeMap::new();
    for mut s in said {
        s.lines.remove(&planted);
        if s.lines.is_empty() {
            continue;
        }
        let e = by_kind
            .entry(s.concern)
            .or_insert_with(|| (s.level, BTreeSet::new(), s.why.clone()));
        if s.level > e.0 {
            (e.0, e.2) = (s.level, s.why);
        }
        e.1.extend(s.lines);
    }
    let mut tell = None;
    for (concern, (level, lines, why)) in by_kind {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM watch_findings WHERE review_id = ? AND kind = ?)",
        )
        .bind(review.to_string())
        .bind(concern.as_str())
        .fetch_one(tx.conn())
        .await?;
        let refs: Vec<&Ref> = lines
            .iter()
            .filter_map(|n| refs.get(n - 1))
            .flatten()
            .collect();
        let (Some(first), Some(last)) = (
            refs.iter().map(|r| r.at).min(),
            refs.iter().map(|r| r.at).max(),
        ) else {
            continue;
        };
        if known {
            continue;
        }
        let told: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM watch_findings
              WHERE identity_id = ? AND found_by = 'ai' AND alerted = 1 AND found_at > ?)",
        )
        .bind(&o.identity_id)
        .bind(now - HOUR_MS)
        .fetch_one(tx.conn())
        .await?;
        let alert = level == Level::High && !told;
        let id = new_finding_id()?;
        sqlx::query(
            "INSERT INTO watch_findings
                 (id, identity_id, found_by, kind, level, found_at, first_at, last_at, times, alerted, review_id, said)
             VALUES (?, ?, 'ai', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(id.to_string())
        .bind(&o.identity_id)
        .bind(concern.as_str())
        .bind(level.as_str())
        .bind(now)
        .bind(first)
        .bind(last)
        .bind(count(lines.len()))
        .bind(alert)
        .bind(review.to_string())
        .bind(&why)
        .execute(tx.conn())
        .await?;
        for r in refs
            .iter()
            .filter(|r| r.until.is_none_or(|u| u > now + MINUTE_MS))
            .take(super::LINES)
        {
            sqlx::query(
                "INSERT OR IGNORE INTO watch_lines (finding_id, source, ref, until) VALUES (?, ?, ?, ?)",
            )
            .bind(id.to_string())
            .bind(&r.source)
            .bind(&r.id)
            .bind(r.until)
            .execute(tx.conn())
            .await?;
        }
        tx.append_event(ev(
            "watch.found",
            Actor::System,
            Some(id.to_string()),
            json!({ "identity": o.identity_id, "by": "ai", "kind": concern.as_str(), "level": level.as_str(),
                    "review": review.to_string() }),
        ))
        .await?;
        if alert {
            tell = Some(found(&o.name, concern, id));
        }
    }
    Ok(tell)
}

/// `kh-watcher` runs, but has no key for the connected service: its volume is gone, or someone deleted it. Returns the
/// alert, once.
///
/// # Errors
///
/// A database error.
pub async fn lost(store: &Store, service: &str, now: i64) -> AppResult<Vec<Tell>> {
    let done = sqlx::query("UPDATE watch_services SET lost_at = ? WHERE id = ? AND ended_at IS NULL AND lost_at IS NULL")
        .bind(now)
        .bind(service)
        .execute(store.pool())
        .await?;
    if done.rows_affected() == 0 {
        return Ok(Vec::new());
    }
    Ok(vec![Tell {
        // Someone who wants to go unseen would stop the review first.
        weight: crate::alerts::Weight::Important,
        title: "Keyholder: the AI review has stopped",
        text: "The watcher has lost the key of the AI service, so nothing is reviewed. Connect it again. The fixed \
               rules go on."
            .to_owned(),
        page: "/watcher".to_owned(),
    }])
}

/// The alert for a finding. It holds nothing that the model or the watched AI wrote.
fn found(who: &str, concern: Concern, id: FindingId) -> Tell {
    Tell {
        weight: crate::alerts::Weight::Important,
        title: "Keyholder: the AI review found something",
        text: format!(
            "{who} {}. An AI said so, and it can be wrong. Nothing was stopped.",
            concern.words()
        ),
        page: format!("/findings/{id}"),
    }
}
