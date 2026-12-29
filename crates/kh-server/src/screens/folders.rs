//! The card for a folder on a machine: what would be lent, from the document the owner signs, then the agent's
//! reason, labelled as its claim. The same page follows the loan until it is over. Decision 0004.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::activity::{Change, NO_TEXT, Recording};
use kh_core::id::FolderLoanId;
use kh_core::root::folder::{FolderDoc, Listed};
use kh_core::root::shown::{has_lookalike_risk, shown};
use sqlx::SqlitePool;
use std::time::{Duration, Instant};

use super::now::Ask;
use super::removed::From;
use super::requests::{Decided, Fact, Flag, state_words};
use super::said::{self, SaidView};
use super::{BESIDE, chrome, fmt, halt_note, lending, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::root::actions::root_error;
use crate::root::looks::{self, Said};
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// One folder request, with its loan once the machine started one.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FolderRow {
    pub id: String,
    pub identity: String,
    pub machine: String,
    pub host_id: String,
    machine_removed: bool,
    pub path: String,
    pub may_write: bool,
    pub state: String,
    refusal_rule: Option<String>,
    pub reason: String,
    pub created_at: i64,
    pub decided_at: Option<i64>,
    loan: Option<String>,
    pub opened_at: Option<i64>,
    ends_at: Option<i64>,
    recalled_at: Option<i64>,
    stuck_at: Option<i64>,
    ended_at: Option<i64>,
    ended_why: Option<String>,
}

const COLS: &str = "r.id, i.name AS identity, h.name AS machine, r.host_id, h.removed_at IS NOT NULL AS machine_removed,
     r.path, r.may_write, r.state, r.refusal_rule, r.reason, r.created_at, r.decided_at, l.state AS loan, l.opened_at,
     l.ends_at, l.recalled_at, l.stuck_at, l.ended_at, l.ended_why
     FROM folder_requests r
     JOIN identities i ON i.id = r.identity_id
     JOIN hosts h ON h.id = r.host_id
     LEFT JOIN folder_loans l ON l.request_id = r.id";

async fn rows(pool: &SqlitePool, rest: &'static str, bind: &str) -> AppResult<Vec<FolderRow>> {
    Ok(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} {rest}")))
            .bind(bind)
            .fetch_all(pool)
            .await?,
    )
}

/// Requests waiting for a person, oldest first.
pub async fn pending(pool: &SqlitePool) -> AppResult<Vec<FolderRow>> {
    let rest = "WHERE r.state = ? ORDER BY r.created_at LIMIT 100";
    rows(pool, rest, "pending").await
}

/// What was asked of a machine, newest first, with what the rules refused.
pub async fn on_machine(pool: &SqlitePool, host: &str) -> AppResult<Vec<FolderRow>> {
    let rest = "WHERE r.host_id = ? ORDER BY r.created_at DESC LIMIT 50";
    rows(pool, rest, host).await
}

/// The folders that are lent now, by the end of their time. A removed machine can't say any more that one is over.
pub async fn out(pool: &SqlitePool) -> AppResult<Vec<FolderRow>> {
    let rest = "WHERE l.state <> ? AND h.removed_at IS NULL ORDER BY l.ends_at LIMIT 100";
    rows(pool, rest, "ended").await
}

/// The latest that were opened, newest first.
pub async fn opened(pool: &SqlitePool) -> AppResult<Vec<FolderRow>> {
    let rest = "WHERE r.state = ? AND l.opened_at IS NOT NULL ORDER BY l.opened_at DESC LIMIT 12";
    rows(pool, rest, "approved").await
}

/// What a person answered or let expire in the last week, newest first.
pub async fn decided(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<FolderRow>> {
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
) -> AppResult<Vec<FolderRow>> {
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

impl FolderRow {
    fn use_words(&self) -> &'static str {
        if self.may_write {
            "read and write"
        } else {
            "read only"
        }
    }

    /// The path, with nothing in it that could hide.
    pub fn shown(&self) -> String {
        shown(&self.path)
    }

    /// Whether it was open once, on a machine that can still be asked.
    fn has_changes(&self) -> bool {
        self.opened_at.is_some() && !self.machine_removed
    }

    fn is_out(&self) -> bool {
        self.loan.as_deref().is_some_and(|l| l != "ended")
    }

    /// Whether it is the machine's turn to give it back.
    fn is_recalled(&self, now: i64) -> bool {
        self.recalled_at.is_some() || self.ends_at.is_some_and(|t| t <= now)
    }
}

impl Ask {
    /// A waiting folder request, as the lists show it.
    pub fn for_folder(r: &FolderRow, now: i64) -> Self {
        Self {
            href: format!("/folders/{}", r.id),
            who: r.identity.clone(),
            what: r.shown(),
            verb: "asks for",
            line: format!(
                "a folder on {} · {} · waiting {}",
                r.machine,
                r.use_words(),
                fmt::duration(((now - r.created_at) / 60_000).max(1) * 60)
            ),
        }
    }
}

impl Decided {
    /// A folder request that was decided, as the list shows it.
    pub fn for_folder(r: &FolderRow, now: i64) -> Self {
        Self {
            href: format!("/folders/{}", r.id),
            who: r.identity.clone(),
            what: format!("{} on {}", r.shown(), r.machine),
            state: how(r, now),
            when: fmt::ago(r.decided_at.unwrap_or(r.created_at), now),
        }
    }
}

/// Why it was refused, in words.
fn rule_words(rule: &str) -> String {
    match rule {
        "account_not_allowed" => "its account may not ask for anything there",
        "folder_not_listed" => "the folder isn't on your list",
        "folder_read_only" => "your list has it for reading only",
        "time_too_long" => "your list has it for a shorter time",
        "folder_not_accepted" => {
            "it isn't the folder that you accepted at the machine. If that is right, run “sudo kh-hostd policy accept” \
             there"
        }
        "already_lent" => "it, or one around or inside it, is lent already",
        "too_many" => "it has three folders there already",
        "cannot_be_shown" => "it held something that can't be shown to you",
        "file_system" | "no_acl" => "that file system can't give one account access",
        "mount_inside" => "something else is mounted inside it",
        "linked_outside" => "a file in it has another name outside",
        "home_folder" => "it holds files that act for a person, such as .ssh or .profile",
        "own_folder" => "it belongs to the root helper",
        "runs_by_itself" => "the machine runs something from it",
        "root_owned" => "something in it belongs to root",
        "too_many_files" => "it holds too many files",
        "protected_hardlinks" => "the machine lets anyone link other people's files",
        "no_such_folder" => "there is no such folder, or its path goes through a link",
        "account_has_root" => "its account has a way to root",
        "container_uids" => {
            "its account may use other uids in containers. Run “sudo kh-hostd doctor” there: it says how to change that"
        }
        "policy_mismatch" => "the machine and Keyholder hold different rules",
        "beside_keyholder" => BESIDE,
        "flood_brake" => "it asked too often",
        other => return other.replace('_', " "),
    }
    .to_owned()
}

fn end_words(why: &str) -> String {
    match why {
        "time_up" => "its time was up",
        "given_back" => "the AI gave it back",
        "taken_back" => "taken back",
        "console" => "ended at the machine",
        "machine_restarted" => "the machine restarted",
        "not_opened" => "it couldn't be opened",
        "rules_changed" => "your rules changed",
        "account_changed" => "its account changed",
        "account_has_root" => "its account got a way to root",
        "container_uids" => "its account may now use other uids in containers",
        "cannot_check" => "the machine couldn't check its account",
        other => return other.replace('_', " "),
    }
    .to_owned()
}

/// Where a request stands, and its loan.
pub fn how(r: &FolderRow, now: i64) -> String {
    let left = |t: i64| fmt::duration(((t - now) / 60_000).max(1) * 60);
    match (r.loan.as_deref(), r.ends_at) {
        (None, _) => match r.state.as_str() {
            "approved" if now - r.created_at > kh_lend::ROOT_TTL_MS => {
                "approved, never opened".into()
            }
            "approved" => "approved, not open yet".into(),
            "refused" => {
                let why = r.refusal_rule.as_deref().map(rule_words);
                format!("refused: {}", why.unwrap_or_default())
            }
            s => state_words(s).into(),
        },
        (Some("ended"), _) => format!(
            "over: {}",
            r.ended_why.as_deref().map(end_words).unwrap_or_default()
        ),
        _ if r.machine_removed => {
            "the machine was removed, so whether it was taken back isn't known".into()
        }
        _ if r.stuck_at.is_some() => "not taken back yet".into(),
        _ if r.is_recalled(now) => "being taken back".into(),
        (Some("open"), Some(t)) => format!("open for {} more", left(t)),
        (Some("closed"), Some(t)) => format!("closed for now, with {} left", left(t)),
        _ => "being opened".into(),
    }
}

/// A folder that is lent now, as Now shows it.
#[derive(Debug)]
pub struct Lent {
    pub id: String,
    pub path: String,
    pub who: String,
    pub machine: String,
    pub access: &'static str,
    pub state: String,
    pub why: String,
    pub ends: Option<i64>,
    /// The owner has to look at the machine.
    pub stuck: bool,
    /// It can still be asked back.
    pub take_back: bool,
}

impl Lent {
    pub fn new(r: &FolderRow, now: i64) -> Self {
        Self {
            id: r.id.clone(),
            path: r.shown(),
            who: r.identity.clone(),
            machine: r.machine.clone(),
            access: r.use_words(),
            state: how(r, now),
            why: r.reason.clone(),
            ends: r.ends_at,
            stuck: r.stuck_at.is_some(),
            take_back: !r.is_recalled(now),
        }
    }
}

/// "3 files", or "1 file".
fn count(n: u32, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let (mut n, mut unit) = (bytes, 0);
    let mut tenth = 0;
    while n >= 1000 && unit + 1 < UNITS.len() {
        (tenth, n) = (n % 1000 / 100, n / 1000);
        unit += 1;
    }
    if unit > 0 && n < 10 {
        format!("{n}.{tenth} {}", UNITS[unit])
    } else {
        format!("{n} {}", UNITS[unit])
    }
}

/// Some files under a heading, and how many more there are.
#[derive(Debug)]
struct Names {
    title: String,
    text: &'static str,
    first: Vec<String>,
    more: Option<String>,
}

impl Names {
    fn new(title: &str, text: &'static str, l: &Listed) -> Option<Self> {
        let more = usize::try_from(l.count)
            .unwrap_or(usize::MAX)
            .saturating_sub(l.first.len());
        (l.count > 0).then(|| Self {
            title: format!("{title}: {}", l.count),
            text,
            first: l.first.clone(),
            more: (more > 0).then(|| format!("and {more} more")),
        })
    }
}

fn flags(d: &FolderDoc) -> Vec<Flag> {
    let mut out = Vec::new();
    let mut flag = |title: &str, detail: &str| {
        out.push(Flag {
            title: title.to_owned(),
            detail: Some(detail.to_owned()),
        });
    };
    if d.write && d.git {
        flag(
            "It is a Git repository.",
            "Git runs programs that are named in .git/config and .git/hooks as whoever uses Git there. The AI could \
             change both. A clone of its own is safer.",
        );
    }
    if d.write && d.starts_programs.count > 0 {
        flag(
            "It holds files that start programs.",
            "The AI could change them. What you, or a service, start there later is then the AI's.",
        );
    }
    if !d.included.is_empty() {
        flag(
            "The AI asks for files that look like secrets.",
            "They are listed on this page. If you approve, count what is in them as seen, and change those passwords afterwards.",
        );
    }
    if d.already_open {
        flag(
            "Its account can open some of it already.",
            "Everyone on the machine can, or a group that it is in. Taking the folder back doesn't change that.",
        );
    }
    let names = [&d.path, &d.owner]
        .into_iter()
        .chain(&d.included)
        .chain(&d.left_out.first)
        .chain(&d.starts_programs.first)
        .chain(d.largest.iter().map(|f| &f.path));
    if names.into_iter().any(|t| has_lookalike_risk(t)) {
        flag(
            "It holds letters from outside plain English.",
            "Some look the same as others, so a name may not be the one it seems to be.",
        );
    }
    out
}

/// The folder document's parts.
#[derive(Debug)]
struct DocView {
    facts: Vec<Fact>,
    lists: Vec<Names>,
    details: Vec<Fact>,
    minutes: u32,
}

impl DocView {
    fn new(d: &FolderDoc, given: Option<u32>) -> Self {
        let fact = |dt, dd: String, muted: Option<&str>| Fact {
            dt,
            dd,
            muted: muted.map(str::to_owned),
        };
        let time = |m: u32| fmt::duration(i64::from(m) * 60);
        let mut facts = vec![
            fact(
                "It may",
                if d.write {
                    "read, change, add and delete files".into()
                } else {
                    "read files, and change nothing".into()
                },
                None,
            ),
            fact("Asked for", time(d.minutes), None),
            fact(
                "In it",
                format!(
                    "{} in {}, {}",
                    count(d.files, "file"),
                    count(d.folders, "folder"),
                    size(d.bytes)
                ),
                None,
            ),
            fact(
                "Belongs to",
                d.owner.clone(),
                d.write
                    .then_some("This account gets what the AI makes there."),
            ),
            fact(
                "Asked by",
                format!("the account {}", d.account),
                Some("The machine itself saw which account asked."),
            ),
        ];
        if let Some(m) = given {
            facts.insert(2, fact("You gave", time(m), None));
        }
        let included = Listed {
            count: u32::try_from(d.included.len()).unwrap_or(u32::MAX),
            first: d.included.iter().cloned().collect(),
        };
        let largest = Listed {
            count: u32::try_from(d.largest.len()).unwrap_or(u32::MAX),
            first: d
                .largest
                .iter()
                .map(|f| format!("{} ({})", f.path, size(f.bytes)))
                .collect(),
        };
        let lists = [
            Names::new("Look like secrets, and the AI asks for them", "", &included),
            Names::new(
                "Look like secrets, and stay closed",
                "By their names, or because they hold a private key.",
                &d.left_out,
            ),
            Names::new(
                "Can start programs",
                "For whoever works in this folder.",
                &d.starts_programs,
            ),
            Names::new("The largest files", "", &largest),
        ];
        Self {
            facts,
            lists: lists.into_iter().flatten().collect(),
            details: details(d),
            minutes: d.minutes,
        }
    }
}

/// The rest of the document, so that everything the passkey signs can be read.
fn details(d: &FolderDoc) -> Vec<Fact> {
    let yes = |b: bool| if b { "yes" } else { "no" };
    let mut out = vec![
        Fact::new("A Git repository", yes(d.git)),
        Fact::new("Open to its account already", yes(d.already_open)),
    ];
    for (dt, n) in [
        ("Secrets that it asks for", d.included.len()),
        ("Secrets that stay closed", d.left_out.count as usize),
        (
            "Files that start programs",
            d.starts_programs.count as usize,
        ),
    ] {
        if n == 0 {
            out.push(Fact::new(dt, "none found"));
        }
    }
    out.extend([
        Fact::new("Size of all files", format!("{} bytes", d.bytes)),
        Fact::new(
            "The folder itself",
            format!("inode {} on device {}", d.inode, d.dev),
        ),
        Fact::new("Rules", format!("version {}", d.serial)),
        Fact::new("Request", d.id.to_string()),
        Fact::new("Machine", d.host.to_string()),
        Fact::new("AI identity", d.identity.to_string()),
        Fact::new("AI's account", format!("{} ({})", d.account, d.uid)),
        Fact::new("One-time number", d.nonce.as_str()),
        Fact::new("Form", format!("version {}", d.v)),
    ]);
    out
}

/// What the machine counted when a loan ended.
#[derive(Debug, Default, sqlx::FromRow)]
struct Counts {
    handed_over: i64,
    programs_ended: i64,
    linked_outside: i64,
    not_found: i64,
}

fn counted(c: &Counts) -> Vec<String> {
    let n = |n: i64| u32::try_from(n).unwrap_or(u32::MAX);
    let mut out = Vec::new();
    if c.handed_over > 0 {
        out.push(format!(
            "The folder's owner got {} that the AI made.",
            count(n(c.handed_over), "file")
        ));
    }
    if c.programs_ended > 0 {
        out.push(format!(
            "{} of the AI's still had a file of it open and had to end.",
            count(n(c.programs_ended), "program")
        ));
    }
    if c.linked_outside > 0 {
        out.push(format!(
            "{} of the AI's still can be reached by a name outside the folder. The machine's log names each: \
             journalctl -u kh-hostd",
            count(n(c.linked_outside), "file")
        ));
    }
    if c.not_found > 0 {
        out.push(format!(
            "Not found at the end: {} that the folder held at the start. If nobody deleted what is missing but you moved \
             it out, it may still be open to the AI where it is now.",
            count(n(c.not_found), "file")
        ));
    }
    out
}

#[derive(Template)]
#[template(path = "folder.html")]
struct CardPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    who: String,
    machine: String,
    /// `None` once the machine was removed.
    machine_href: Option<String>,
    path: String,
    write: bool,
    eyebrow: &'static str,
    asked: String,
    pending: bool,
    outcome: Option<String>,
    said: Option<SaidView>,
    /// What the end of the loan came to.
    counts: Vec<String>,
    /// The account, if a program from before the recording keeps folders there closed.
    old_program: Option<String>,
    take_back: bool,
    /// Whether the machine can say what changed in it.
    changes: bool,
    /// `None` when the machine refused before it wrote one.
    doc: Option<DocView>,
    flags: Vec<Flag>,
    reason: String,
    /// Why it can't be approved now.
    blocked: Option<String>,
}

/// `GET /folders/{id}`.
pub async fn card(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = FolderLoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let key = id.to_string();
    let r = rows(pool, "WHERE r.id = ?", &key)
        .await?
        .pop()
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    let offset = app.cfg.utc_offset_minutes;
    let pending = r.state == "pending";
    let (doc, given): (Option<String>, Option<u32>) =
        sqlx::query_as("SELECT folder_doc, minutes FROM folder_requests WHERE id = ?")
            .bind(&key)
            .fetch_one(pool)
            .await?;
    let doc = doc
        .map(|t| FolderDoc::parse(&t))
        .transpose()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("a stored folder document: {e}")))?;
    let blocked = match &doc {
        Some(d) if pending => {
            let mut conn = pool.acquire().await?;
            match lending(&app)?
                .folder_approvable(&mut conn, id, d.minutes)
                .await
            {
                Ok(_) => None,
                Err(e) => match root_error(e) {
                    AppError::Internal(e) => return Err(AppError::Internal(e)),
                    e => Some(e.to_string()),
                },
            }
        }
        _ => None,
    };
    let counts: Option<Counts> = sqlx::query_as(
        "SELECT coalesce(data ->> 'handed_over', 0) AS handed_over,
                coalesce(data ->> 'programs_ended', 0) AS programs_ended,
                coalesce(data ->> 'linked_outside', 0) AS linked_outside,
                coalesce(data ->> 'not_found', 0) AS not_found
           FROM events WHERE kind = 'grant.ended' AND subject = ?",
    )
    .bind(&key)
    .fetch_optional(pool)
    .await?;
    let left = r.created_at + kh_lend::ROOT_TTL_MS - now;
    let clock = fmt::clock(r.created_at, offset);
    let old_program = if r.loan.as_deref() == Some("closed") && !r.is_recalled(now) {
        let state: Option<String> =
            sqlx::query_scalar("SELECT state FROM host_recording WHERE host_id = ?")
                .bind(&r.host_id)
                .fetch_optional(pool)
                .await?;
        let is_old = state.as_deref() == Some(Recording::OldProcess.as_str());
        doc.as_ref().filter(|_| is_old).map(|d| d.account.clone())
    } else {
        None
    };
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
            " The machine keeps trying. If it is on and connected, look at its log: journalctl -u kh-hostd",
        );
    }
    let said = said::of(pool, &r.id, now).await?;
    page(&CardPage {
        c: chrome(
            &app,
            format!("{} asks for a folder", r.identity),
            "folder",
            &s,
        )
        .await?,
        halt: halt_note(&app).await,
        id: key,
        machine_href: (!r.machine_removed).then(|| format!("/machines/{}", r.host_id)),
        path: r.shown(),
        write: r.may_write,
        eyebrow: if pending {
            "Folder request · waiting for you"
        } else {
            "Folder request"
        },
        asked: if pending {
            format!(
                "Asked at {clock}. It expires in {}.",
                fmt::duration((left / 60_000).max(1) * 60)
            )
        } else {
            format!("Asked at {clock}, {}.", fmt::ago(r.created_at, now))
        },
        said,
        outcome: (!pending).then_some(outcome),
        counts: counts.as_ref().map(counted).unwrap_or_default(),
        old_program,
        take_back: r.is_out() && !r.machine_removed && !r.is_recalled(now),
        changes: r.has_changes(),
        flags: match &doc {
            Some(d) if pending => flags(d),
            _ => Vec::new(),
        },
        doc: doc.as_ref().map(|d| DocView::new(d, given)),
        blocked,
        pending,
        who: r.identity,
        machine: r.machine,
        reason: r.reason,
    })
}

/// How long the page waits for the machine before it says that there is no answer yet.
const PATIENCE: Duration = Duration::from_secs(15);

/// One file on the page.
struct Changed {
    path: String,
    how: String,
    /// The lines that differ, each with its mark in front.
    lines: Vec<String>,
    note: Option<&'static str>,
}

impl Changed {
    fn new(c: &Change) -> Self {
        let mut how = match (c.was, c.now) {
            (None, None) => "made and deleted again".to_owned(),
            (None, Some(n)) => format!("new, {}", size(n)),
            (Some(n), None) => format!("deleted, was {}", size(n)),
            (Some(a), Some(b)) => format!("{} before, {} after", size(a), size(b)),
        };
        if !c.programs.is_empty() {
            let names: Vec<_> = c.programs.iter().map(|p| shown(p)).collect();
            how.push_str(&format!(", with {}", names.join(", ")));
        }
        how.push_str(match (c.unexplained, c.programs.is_empty()) {
            (true, true) => ", by someone else or not known by whom",
            (true, false) => ", and also by someone else or not known by whom",
            _ => "",
        });
        Self {
            path: shown(&c.path),
            how,
            lines: c.lines.iter().flat_map(|t| t.lines().map(shown)).collect(),
            note: if c.same {
                Some("It holds the same as before.")
            } else if c.lines.is_none() {
                Some(NO_TEXT)
            } else if c.cut {
                Some("Not all of it fits here. This shows the rest, on the machine:")
            } else {
                None
            },
        }
    }
}

#[derive(Template)]
#[template(path = "changes.html")]
struct ChangesPage {
    c: Chrome,
    id: String,
    who: String,
    machine: String,
    path: String,
    /// What there is to say instead of a list.
    says: Option<&'static str>,
    /// Whether a new signature can help.
    ask: bool,
    /// Whether loading the page again can.
    again: bool,
    files: Vec<Changed>,
    more: u32,
}

/// `GET /folders/{id}/changes`: what the machine sent for this person's passkey, for ten minutes.
pub async fn changes(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let person = require_person(&s)?;
    let id = FolderLoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let r = rows(pool, "WHERE r.id = ?", &id.to_string())
        .await?
        .pop()
        .filter(FolderRow::has_changes)
        .ok_or(AppError::NotFound)?;
    let asked = looks::asked(pool, person, id).await?;
    let mut said = None;
    if let Some(proof) = &asked {
        let until = Instant::now() + PATIENCE;
        loop {
            said = app.answers.get(proof);
            if said.is_some() || Instant::now() >= until {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    let again = asked.is_some() && said.is_none();
    let (says, files, more) = match said {
        None if again => (
            Some(
                "The machine hasn't answered yet. If it is on and connected, load this page again in a moment.",
            ),
            Vec::new(),
            0,
        ),
        None => (None, Vec::new(), 0),
        Some(Said::Changes(files, 0)) if files.is_empty() => (
            Some("No file in it was found changed. Renames are only in what the AI did."),
            Vec::new(),
            0,
        ),
        Some(Said::Changes(files, more)) => (None, files.iter().map(Changed::new).collect(), more),
        Some(Said::Nothing) => (
            Some("The machine keeps nothing about this folder any more. It does for 90 days."),
            Vec::new(),
            0,
        ),
        Some(Said::Refused) => (
            Some(
                "The machine didn't accept your passkey's signature. Either it doesn't trust this passkey yet, or its \
                 clock is wrong. Its log says which: journalctl -u kh-hostd",
            ),
            Vec::new(),
            0,
        ),
        Some(Said::Failed) => (
            Some("The machine couldn't put it together. Its log says why: journalctl -u kh-hostd"),
            Vec::new(),
            0,
        ),
    };
    // Like every page, it is never stored by the browser.
    page(&ChangesPage {
        c: chrome(&app, "What changed", "changes", &s).await?,
        id: id.to_string(),
        path: r.shown(),
        who: r.identity,
        machine: r.machine,
        ask: files.is_empty() && !again,
        again,
        says,
        files,
        more,
    })
}

/// `POST /folders/{id}/decline`, a plain form. Declining needs no passkey.
pub async fn decline(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = FolderLoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .folder_decline(id, person)
        .await
        .map_err(app_error)?;
    Ok(see_other("/requests"))
}

/// `POST /folders/{id}/take-back`, a plain form. No passkey: taking access away is always allowed.
pub async fn take_back(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(from): Form<From>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = FolderLoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    match lending(&app)?.folder_take_back(id, person).await {
        // It ended by itself meanwhile, which is as good.
        Ok(()) | Err(kh_lend::LendError::NotFound) => Ok(see_other(from.href())),
        Err(e) => Err(app_error(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn sizes_are_short() {
        for (n, text) in [
            (0, "0 bytes"),
            (999, "999 bytes"),
            (1_250, "1.2 KB"),
            (43_000_000, "43 MB"),
            (2_000_000_000, "2.0 GB"),
        ] {
            assert_eq!(size(n), text);
        }
    }
}
