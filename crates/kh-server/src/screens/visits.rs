//! The card for a visit over SSH: which account on which machine, for how long, from the document the owner signs, then
//! the agent's reason, labelled as its claim. The same page follows the visit until it is over. Decision 0006.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::SshVisitId;
use kh_core::root::shown::shown;
use kh_core::root::ssh::VisitDoc;
use sqlx::SqlitePool;

use super::now::Ask;
use super::removed::From;
use super::requests::{Decided, Fact, state_words};
use super::said::{self, SaidView};
use super::{BESIDE, chrome, fmt, halt_note, lending, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::root::actions::root_error;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// One request to get in, with its visit once the machine started one.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct VisitRow {
    pub id: String,
    pub identity_id: String,
    pub identity: String,
    pub machine: String,
    pub host_id: String,
    machine_removed: bool,
    pub account: String,
    asked_minutes: u32,
    minutes: Option<u32>,
    state: String,
    refusal_rule: Option<String>,
    pub reason: String,
    visit_doc: Option<String>,
    pub created_at: i64,
    pub decided_at: Option<i64>,
    failed_at: Option<i64>,
    failed_why: Option<String>,
    visit: Option<String>,
    pub started_at: Option<i64>,
    pub opened_at: Option<i64>,
    ends_at: Option<i64>,
    recalled_at: Option<i64>,
    stuck_at: Option<i64>,
    pub ended_at: Option<i64>,
    ended_why: Option<String>,
    programs_ended: Option<u32>,
}

const COLS: &str = "r.id, r.identity_id, i.name AS identity, h.name AS machine, r.host_id,
     h.removed_at IS NOT NULL AS machine_removed, r.account, r.asked_minutes, r.minutes, r.state, r.refusal_rule,
     r.reason, r.visit_doc, r.created_at, r.decided_at, r.failed_at, r.failed_why, v.state AS visit, v.started_at, v.opened_at,
     v.ends_at, v.recalled_at, v.stuck_at, v.ended_at, v.ended_why, v.programs_ended
     FROM ssh_requests r
     JOIN identities i ON i.id = r.identity_id
     JOIN hosts h ON h.id = r.host_id
     LEFT JOIN ssh_visits v ON v.request_id = r.id";

async fn rows(pool: &SqlitePool, rest: &'static str, bind: &str) -> AppResult<Vec<VisitRow>> {
    Ok(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} {rest}")))
            .bind(bind)
            .fetch_all(pool)
            .await?,
    )
}

/// Requests waiting for a person, oldest first. Before the machine wrote the document there is nothing to sign.
pub async fn pending(pool: &SqlitePool) -> AppResult<Vec<VisitRow>> {
    let rest = "WHERE r.state = ? AND r.visit_doc IS NOT NULL ORDER BY r.created_at LIMIT 100";
    rows(pool, rest, "pending").await
}

/// What was asked of a machine, newest first, with what the rules refused.
pub async fn on_machine(pool: &SqlitePool, host: &str) -> AppResult<Vec<VisitRow>> {
    let rest = "WHERE r.host_id = ? ORDER BY r.created_at DESC LIMIT 50";
    rows(pool, rest, host).await
}

/// The visits that aren't over, by the end of their time, with those that a machine may still open. A removed machine
/// can't say any more that one is over.
pub async fn open(pool: &SqlitePool) -> AppResult<Vec<VisitRow>> {
    let rest = "WHERE h.removed_at IS NULL AND r.state = 'approved' AND r.failed_at IS NULL
                  AND iif(v.state IS NULL, r.created_at >= CAST(? AS INTEGER), v.state <> 'ended')
                ORDER BY v.ends_at LIMIT 100";
    let since = fmt::now_ms() - kh_lend::ROOT_TTL_MS;
    rows(pool, rest, &since.to_string()).await
}

/// The latest that were opened, newest first.
pub async fn opened(pool: &SqlitePool) -> AppResult<Vec<VisitRow>> {
    let rest = "WHERE r.state = ? AND v.opened_at IS NOT NULL ORDER BY v.opened_at DESC LIMIT 12";
    rows(pool, rest, "approved").await
}

/// What a person answered or let expire since `since_ms`, newest first.
pub async fn decided(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<VisitRow>> {
    let rest = "WHERE r.state IN ('approved', 'declined', 'cancelled', 'expired')
                  AND r.created_at >= CAST(? AS INTEGER)
                ORDER BY coalesce(r.decided_at, r.created_at) DESC LIMIT 100";
    rows(pool, rest, &since_ms.to_string()).await
}

/// What one identity asked for between two moments, newest first, on one machine or all.
pub async fn asked(
    pool: &SqlitePool,
    identity: &str,
    (from, until): (i64, i64),
    host: Option<&str>,
    most: i64,
) -> AppResult<Vec<VisitRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE r.identity_id = ?1 AND r.created_at BETWEEN ?2 AND ?3 AND (?4 IS NULL OR r.host_id = ?4)
          ORDER BY r.created_at DESC LIMIT ?5"
    )))
    .bind(identity)
    .bind(from)
    .bind(until)
    .bind(host)
    .bind(most)
    .fetch_all(pool)
    .await?)
}

/// One request of an identity's.
pub async fn one_of(pool: &SqlitePool, identity: &str, id: &str) -> AppResult<Option<VisitRow>> {
    let found = rows(pool, "WHERE r.id = ?", id).await?.pop();
    Ok(found.filter(|r| r.identity_id == identity))
}

impl VisitRow {
    /// "agent on web".
    pub fn place(&self) -> String {
        format!("{} on {}", shown(&self.account), self.machine)
    }

    fn is_out(&self) -> bool {
        self.visit.as_deref().is_some_and(|v| v != "ended")
    }

    /// Whether it is the machine's turn to end it.
    fn is_recalled(&self, now: i64) -> bool {
        self.recalled_at.is_some() || self.ends_at.is_some_and(|t| t <= now)
    }

    /// Whether the owner can end it, or stop it from opening.
    fn can_end(&self, now: i64) -> bool {
        let coming = self.state == "approved"
            && self.visit.is_none()
            && self.failed_at.is_none()
            && now - self.created_at <= kh_lend::ROOT_TTL_MS;
        !self.machine_removed && (coming || (self.is_out() && !self.is_recalled(now)))
    }
}

impl Ask {
    /// A waiting request to get in, as the lists show it.
    pub fn for_visit(r: &VisitRow, now: i64) -> Self {
        Self {
            href: format!("/visits/{}", r.id),
            who: r.identity.clone(),
            what: r.machine.clone(),
            verb: "asks for",
            line: format!(
                "SSH access as {} · {} · waiting {}",
                shown(&r.account),
                time(r.asked_minutes),
                fmt::duration(((now - r.created_at) / 60_000).max(1) * 60)
            ),
        }
    }
}

impl Decided {
    /// A request to get in that was decided, as the list shows it.
    pub fn for_visit(r: &VisitRow, now: i64) -> Self {
        Self {
            href: format!("/visits/{}", r.id),
            who: r.identity.clone(),
            what: format!("SSH to {}", r.place()),
            state: how(r, now),
            when: fmt::ago(r.decided_at.unwrap_or(r.created_at), now),
        }
    }
}

fn time(minutes: u32) -> String {
    fmt::duration(i64::from(minutes) * 60)
}

/// Why it was refused, or ended, in words.
fn rule_words(rule: &str) -> String {
    match rule {
        "time_up" => "its time was up",
        "taken_back" | "taken back" => "taken back",
        "console" => "ended at the machine",
        "machine_restarted" => "the machine restarted",
        "helper_restarted" => "the root helper there restarted",
        "keyholder_unreachable" => "the machine couldn't reach Keyholder for 5 minutes",
        "not_open" => "it couldn't be opened",
        "machine" => "something went wrong on the machine. Its journal says what: journalctl -u kh-hostd",
        "rules_changed" => "your rules changed",
        "account_not_allowed" => "your rules don't let it in there",
        "time_too_long" => "your rules allow a shorter time",
        "key_not_pinned" => {
            "your rules for that machine don't have the key that the AI uses now. If the AI made a new one, change it there"
        }
        "policy_mismatch" => "the machine and Keyholder hold different rules",
        "recording_stopped" => "the machine wasn't recording what AIs do",
        "beside_keyholder" => BESIDE,
        "account_not_ready" => {
            "its account doesn't pass the machine's checks. Run “sudo kh-hostd doctor” there: it says what is wrong"
        }
        "server_not_ready" => {
            "the machine's SSH server isn't set up for this. Run “sudo kh-hostd ssh setup” there"
        }
        "already_open" => "the account had a visit already",
        "approval_not_valid" => {
            "the machine didn't accept your passkey's signature. Either it doesn't trust this passkey yet, or its clock is \
             wrong"
        }
        "not_asked" => "the machine didn't know the request any more, as after a restart",
        "flood_brake" => "it asked too often",
        other => return other.replace('_', " "),
    }
    .to_owned()
}

/// Where a request stands, and its visit.
pub fn how(r: &VisitRow, now: i64) -> String {
    let words = |w: &Option<String>| w.as_deref().map(rule_words).unwrap_or_default();
    let left = |t: i64| fmt::duration(((t - now + 59_999) / 60_000).max(1) * 60);
    match (r.visit.as_deref(), r.ends_at) {
        (None, _) => match r.state.as_str() {
            "approved" if r.failed_at.is_some() => {
                format!("never opened: {}", words(&r.failed_why))
            }
            "approved" if now - r.created_at > kh_lend::ROOT_TTL_MS => {
                "approved, never opened".into()
            }
            "approved" => "approved, waiting for the machine".into(),
            "refused" => format!("refused: {}", words(&r.refusal_rule)),
            "pending" if r.visit_doc.is_none() => "the machine is looking at it".into(),
            s => state_words(s).into(),
        },
        (Some("ended"), _) => format!("over: {}", words(&r.ended_why)),
        _ if r.machine_removed => {
            "the machine was removed, so whether it was ended isn't known".into()
        }
        _ if r.stuck_at.is_some() => match r.ends_at.filter(|t| *t > now) {
            // Without Keyholder the machine ends it by itself after 5 minutes.
            Some(t) => format!("not ended yet, over in {} at the latest", left(t)),
            None => "not ended yet".into(),
        },
        _ if r.is_recalled(now) => "being ended".into(),
        (Some("open"), Some(t)) => format!("open for {} more", left(t)),
        _ => "being opened".into(),
    }
}

/// A visit that isn't over, as Now, the machine's page and the AI's page show it.
#[derive(Debug)]
pub struct Open {
    pub id: String,
    pub place: String,
    pub who: String,
    pub state: String,
    pub why: String,
    pub ends: Option<i64>,
    /// The owner has to look at the machine.
    pub stuck: bool,
    /// It can still be asked back.
    pub take_back: bool,
}

impl Open {
    fn new(r: &VisitRow, now: i64) -> Self {
        Self {
            id: r.id.clone(),
            place: r.place(),
            who: r.identity.clone(),
            state: how(r, now),
            why: r.reason.clone(),
            ends: r.ends_at,
            stuck: r.stuck_at.is_some(),
            take_back: r.can_end(now),
        }
    }

    /// The ones that `which` picks.
    pub async fn all(
        pool: &SqlitePool,
        now: i64,
        which: impl Fn(&VisitRow) -> bool,
    ) -> AppResult<Vec<Self>> {
        let all = open(pool).await?;
        Ok(all
            .iter()
            .filter(|r| which(r))
            .map(|r| Self::new(r, now))
            .collect())
    }
}

#[derive(Template)]
#[template(path = "visit.html")]
struct CardPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    who: String,
    machine: String,
    /// `None` once the machine was removed.
    machine_href: Option<String>,
    account: String,
    eyebrow: &'static str,
    asked: String,
    /// Whether an answer can be given now.
    pending: bool,
    outcome: Option<String>,
    said: Option<SaidView>,
    ended_programs: Option<String>,
    take_back: bool,
    /// Where to read what ran in it, once it was open.
    timeline: Option<String>,
    facts: Vec<Fact>,
    details: Vec<Fact>,
    /// The time asked for, which is the most the owner can give.
    minutes: u32,
    reason: String,
    /// Why it can't be approved now.
    blocked: Option<String>,
}

fn facts(r: &VisitRow, doc: Option<&VisitDoc>) -> Vec<Fact> {
    let fact = |dt, dd: String, muted: Option<&str>| Fact {
        dt,
        dd,
        muted: muted.map(str::to_owned),
    };
    let mut out = vec![
        fact(
            "It may",
            format!("do anything the account {} can do there", shown(&r.account)),
            Some(
                "Not one command, but as many as it likes, with the network that the machine has.",
            ),
        ),
        fact("Asked for", time(r.asked_minutes), None),
    ];
    if let Some(m) = r.minutes {
        out.push(fact("You gave", time(m), None));
    }
    if let Some(d) = doc {
        let from: Vec<&str> = d.from.iter().map(String::as_str).collect();
        out.push(if from.is_empty() {
            fact("From", "any address".into(), Some("Your rules name none."))
        } else {
            fact("Only from", from.join(", "), None)
        });
        out.push(fact(
            "With the key",
            d.key.clone(),
            Some("The AI's own, as pinned in this machine's rules."),
        ));
    }
    out
}

fn details(d: &VisitDoc) -> Vec<Fact> {
    [
        ("Rules", format!("version {}", d.serial)),
        ("Request", d.id.to_string()),
        ("Machine", d.host.to_string()),
        ("AI identity", d.identity.to_string()),
        ("AI's account", format!("{} ({})", shown(&d.account), d.uid)),
        ("One-time number", d.nonce.clone()),
        ("Form", format!("version {}", d.v)),
    ]
    .into_iter()
    .map(|(dt, dd)| Fact::new(dt, dd))
    .collect()
}

/// `GET /visits/{id}`.
pub async fn card(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = SshVisitId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let r = rows(pool, "WHERE r.id = ?", &id.to_string())
        .await?
        .pop()
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    let doc = r
        .visit_doc
        .as_deref()
        .map(VisitDoc::parse)
        .transpose()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("a stored visit document: {e}")))?;
    let pending = r.state == "pending" && doc.is_some();
    let blocked = match &doc {
        Some(d) if pending => {
            let mut conn = pool.acquire().await?;
            let l = lending(&app)?;
            match l.visit_approvable(&mut conn, id, d.minutes).await {
                Ok(_) => None,
                Err(e) => match root_error(e) {
                    AppError::Internal(e) => return Err(AppError::Internal(e)),
                    e => Some(e.to_string()),
                },
            }
        }
        _ => None,
    };
    let clock = fmt::clock(r.created_at, app.cfg.utc_offset_minutes);
    let mut outcome = how(&r, now);
    if let Some(first) = outcome.get(..1).map(str::to_uppercase) {
        outcome.replace_range(..1, &first);
    }
    if let Some(t) = r.ended_at {
        outcome.push_str(&format!(", {}", fmt::ago(t, now)));
    }
    outcome.push('.');
    if r.stuck_at.is_some() && r.is_out() && !r.machine_removed {
        outcome.push_str(
            " The machine didn't say that all of it is over. If it is on, end it there: sudo kh-hostd ssh end all",
        );
    }
    let said = said::of(pool, &r.id, now).await?;
    page(&CardPage {
        c: chrome(
            &app,
            format!("{} asks for SSH access", r.identity),
            "visit",
            &s,
        )
        .await?,
        halt: halt_note(&app).await,
        id: r.id.clone(),
        machine_href: (!r.machine_removed).then(|| format!("/machines/{}", r.host_id)),
        account: shown(&r.account),
        eyebrow: if pending {
            "SSH request · waiting for you"
        } else {
            "SSH request"
        },
        asked: if pending {
            let left = r.created_at + kh_lend::ROOT_TTL_MS - now;
            let left = fmt::duration((left / 60_000).max(1) * 60);
            format!("Asked at {clock}. It expires in {left}.")
        } else {
            format!("Asked at {clock}, {}.", fmt::ago(r.created_at, now))
        },
        said,
        outcome: (!pending).then_some(outcome),
        ended_programs: r.programs_ended.filter(|n| *n > 0).map(|n| {
            let s = if n == 1 { "" } else { "s" };
            format!("The machine ended {n} program{s} that ran in it at the end.")
        }),
        take_back: r.can_end(now),
        timeline: r
            .opened_at
            .map(|_| format!("/identities/{}/timeline?visit={}", r.identity_id, r.id)),
        facts: facts(&r, doc.as_ref()),
        details: doc.as_ref().map(details).unwrap_or_default(),
        minutes: r.asked_minutes,
        blocked,
        pending,
        who: r.identity,
        machine: r.machine,
        reason: r.reason,
    })
}

/// `POST /visits/{id}/decline`, a plain form. Declining needs no passkey.
pub async fn decline(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = SshVisitId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .visit_decline(id, person)
        .await
        .map_err(app_error)?;
    Ok(see_other("/requests"))
}

/// `POST /visits/{id}/take-back`, a plain form. No passkey: taking access away is always allowed.
pub async fn take_back(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(from): Form<From>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = SshVisitId::parse(&id).map_err(|_| AppError::NotFound)?;
    match lending(&app)?.visit_take_back(id, person).await {
        // It ended by itself meanwhile, which is as good.
        Ok(()) | Err(kh_lend::LendError::NotFound) => Ok(see_other(from.href())),
        Err(e) => Err(app_error(e)),
    }
}
