//! Now: what waits for you, what is out, what came back, and what the AIs touched. Also the two
//! things you can do from any page: take a loan back, and "Shut it all down".

use askama::Template;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use kh_core::event::Actor;
use kh_core::id::LoanId;
use kh_core::model::ExposureTier;
use serde_json::json;

use super::deliveries::{self, Standing};
use super::findings::{self, FindingLine};
use super::folders::{self, Lent};
use super::query::{self, LoanRow, RequestRow};
use super::removed::From;
use super::renewals;
use super::root_query;
use super::visits::{self, Open};
use super::{Tier, chrome, fmt, halt_note, lending, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// A waiting request, as the orange bar on Now shows it.
#[derive(Debug)]
pub struct Ask {
    pub href: String,
    pub who: String,
    /// What stands between who and what.
    pub verb: &'static str,
    pub what: String,
    pub line: String,
}

impl Ask {
    pub fn new(r: &RequestRow, now: i64) -> Self {
        let what = match (&r.key, &r.key_ref, &r.service) {
            (Some(k), _, _) => k.clone(),
            (None, Some(k), _) => k.clone(),
            (None, None, Some(s)) => format!("a new key for {s}"),
            _ => "a key".into(),
        };
        let mut bits = vec![format!("{}, {}", fmt::duration(r.secs), fmt::uses(r.uses))];
        if let Some(t) = r.key_tier {
            bits.push(Tier::from(t).word.into());
        }
        if let Some(k) = r.new_kind {
            bits.push(format!("new {}", fmt::kind(k)));
        }
        bits.push(format!(
            "waiting {}",
            fmt::duration(((now - r.created_ms) / 60_000).max(1) * 60)
        ));
        Self {
            href: format!("/requests/{}", r.id),
            who: r.identity.clone(),
            verb: "asks for",
            what,
            line: bits.join(" · "),
        }
    }
}

/// Everything that waits for a person, the one that expires first on top: requests for keys, for root, for folders, for
/// SSH access and for deliveries.
pub async fn waiting(pool: &sqlx::SqlitePool, now: i64) -> AppResult<Vec<Ask>> {
    let keys = query::pending_requests(pool).await?;
    let runs = root_query::pending(pool).await?;
    let asked = folders::pending(pool).await?;
    let visits = visits::pending(pool).await?;
    let deliveries = deliveries::pending(pool).await?;
    let renewed = renewals::waiting(pool).await?;
    // A request for a key waits longer than the others. Each is sorted by when it expires.
    let longer = super::requests::ttl_secs() * 1000 - kh_lend::ROOT_TTL_MS;
    let mut all: Vec<(i64, Ask)> = keys
        .iter()
        .map(|r| (r.created_ms + longer, Ask::new(r, now)))
        .chain(runs.iter().map(|r| (r.created_ms, Ask::for_run(r, now))))
        .chain(
            asked
                .iter()
                .map(|r| (r.created_at, Ask::for_folder(r, now))),
        )
        .chain(
            visits
                .iter()
                .map(|r| (r.created_at, Ask::for_visit(r, now))),
        )
        .chain(
            deliveries
                .iter()
                .map(|r| (r.created_at, Ask::for_delivery(r, now))),
        )
        .chain(renewed)
        .collect();
    all.sort_by_key(|(at, _)| *at);
    Ok(all.into_iter().map(|(_, a)| a).collect())
}

/// What the AIs did last, newest first: keys used, commands run as root, folders opened, visits over SSH and values delivered.
async fn touched(pool: &sqlx::SqlitePool, limit: i64, offset: i32) -> AppResult<Vec<Feed>> {
    let uses = query::recent_uses(pool, limit)
        .await?
        .into_iter()
        .map(|u| (u.at_ms, format!("{} read {}", u.identity, u.key), u.reason));
    let runs = root_query::started(pool, limit).await?.into_iter();
    let runs = runs.filter_map(|r| {
        let at = r.run.as_ref()?.started_ms;
        let line = format!("{} ran {} as root on {}", r.identity, r.task, r.machine);
        Some((at, line, r.reason))
    });
    let opened = folders::opened(pool).await?.into_iter();
    let opened = opened.filter_map(|r| {
        let line = format!("{} got {} on {}", r.identity, r.shown(), r.machine);
        Some((r.opened_at?, line, r.reason))
    });
    let visits = visits::opened(pool).await?.into_iter();
    let visits = visits.filter_map(|r| {
        let line = format!("{} could log in as {}", r.identity, r.place());
        Some((r.opened_at?, line, r.reason))
    });
    let delivered = deliveries::written(pool).await?.into_iter();
    let delivered = delivered.filter_map(|r| {
        if r.renews.is_some() {
            return None;
        }
        let line = format!("{} had {} delivered on {}", r.identity, r.what(), r.machine);
        Some((r.written_at?, line, r.reason))
    });
    let mut all: Vec<_> = uses
        .chain(runs)
        .chain(opened)
        .chain(visits)
        .chain(delivered)
        .collect();
    all.sort_by_key(|(at, _, _)| std::cmp::Reverse(*at));
    all.truncate(usize::try_from(limit).unwrap_or(0));
    Ok(all
        .into_iter()
        .map(|(at, line, claim)| Feed {
            at: fmt::clock(at, offset),
            line,
            claim,
        })
        .collect())
}

/// A key out now.
#[derive(Debug)]
pub struct Out {
    pub id: String,
    pub key: String,
    pub who: String,
    pub tier: Tier,
    pub left_words: String,
    pub why: String,
    pub uses: String,
    pub note: Option<String>,
    /// Offer "Let it go on": it paused at one of its hourly limits.
    pub resume: bool,
}

impl Out {
    pub fn new(l: &LoanRow, now: i64) -> Self {
        let left_ms = (l.expires_ms - now).max(0);
        let note = match l.state.as_str() {
            "issuing" => Some("Issuing at the vault".to_string()),
            "paused" => Some(format!(
                "Paused: {}",
                l.paused_reason.as_deref().unwrap_or("no reason given")
            )),
            _ => None,
        };
        Self {
            id: l.id.clone(),
            key: l.key.clone(),
            who: l.identity.clone(),
            tier: l.tier.into(),
            left_words: format!("{} left", fmt::duration(left_ms / 1000)),
            why: l.reason.clone(),
            uses: format!(
                "{} of {} left",
                l.max_uses - l.uses_made,
                fmt::uses(l.max_uses)
            ),
            note,
            resume: l.state == "paused",
        }
    }
}

const KEY_ICON: &str = "M8 20a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9M11.3 12.3 20 3.6M16 7.6l3.2 3.2";
const FOLDER_ICON: &str = "M3 6h6l2 3h10v10H3z";
const SSH_ICON: &str = "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M13 15h4";

/// Something an AI has now, whatever its kind, as a row on Now.
#[derive(Debug)]
pub struct Row {
    /// Which kind it is: the row's data attribute.
    pub kind: &'static str,
    /// The path of its drawing.
    pub icon: &'static str,
    pub id: String,
    pub what: String,
    /// Its own page, if it has one.
    pub href: Option<String>,
    pub who: String,
    pub tier: Option<Tier>,
    /// What it may do.
    pub access: String,
    /// How long it still lasts, or why it isn't over.
    pub state: String,
    pub note: Option<String>,
    pub why: String,
    /// The owner has to look at the machine.
    pub needs: bool,
    /// Where "Take back" goes, if it can still be asked back.
    pub take_back: Option<String>,
    /// Offer "Let it go on": it paused at one of its hourly limits.
    pub resume: bool,
}

/// Keys, folders and SSH access that are out, in one list: first what needs a look, then what ends soonest.
fn rows(loans: &[LoanRow], folders: Vec<Lent>, visits: Vec<Open>, now: i64) -> Vec<Row> {
    let keys = loans.iter().map(|l| {
        let o = Out::new(l, now);
        let row = Row {
            kind: "loan",
            icon: KEY_ICON,
            what: o.key,
            href: None,
            who: o.who,
            tier: Some(o.tier),
            access: o.uses,
            state: o.left_words,
            note: o.note,
            why: o.why,
            needs: o.resume,
            take_back: Some(format!("/loans/{}/take-back", o.id)),
            resume: o.resume,
            id: o.id,
        };
        (l.expires_ms, row)
    });
    let folders = folders.into_iter().map(|f| {
        let href = format!("/folders/{}", f.id);
        let row = Row {
            kind: "folder",
            icon: FOLDER_ICON,
            what: f.path,
            who: format!("{} on {}", f.who, f.machine),
            tier: None,
            access: f.access.into(),
            state: f.state,
            note: None,
            why: f.why,
            needs: f.stuck,
            take_back: f.take_back.then(|| format!("{href}/take-back")),
            resume: false,
            href: Some(href),
            id: f.id,
        };
        (f.ends.unwrap_or(i64::MAX), row)
    });
    let visits = visits.into_iter().map(|v| {
        let href = format!("/visits/{}", v.id);
        let row = Row {
            kind: "visit",
            icon: SSH_ICON,
            what: v.place,
            who: v.who,
            tier: None,
            access: "SSH access".into(),
            state: v.state,
            note: None,
            why: v.why,
            needs: v.stuck,
            take_back: v.take_back.then(|| format!("{href}/take-back")),
            resume: false,
            href: Some(href),
            id: v.id,
        };
        (v.ends.unwrap_or(i64::MAX), row)
    });
    let mut all: Vec<(i64, Row)> = keys.chain(folders).chain(visits).collect();
    all.sort_by_key(|(ends, r)| (!r.needs, *ends));
    all.into_iter().map(|(_, r)| r).collect()
}

/// How many requests Now shows. The rest are on Requests.
const ASKS_SHOWN: usize = 3;

/// A loan that ended.
#[derive(Debug)]
pub struct Back {
    pub loan: String,
    pub key: String,
    pub key_id: String,
    pub tier: Tier,
    pub note: &'static str,
    pub needs: bool,
    /// Offer "Replace value": an Exposed key that was read and not rotated since.
    pub rotate: bool,
    pub who: String,
    pub uses: String,
    pub ended: String,
    /// The agent's "didn't work" note, an AI claim.
    pub report: Option<String>,
    /// Offer "Allow one retry": reported, and no invitation yet.
    pub retry_button: bool,
    /// What happened to the invitation, when there is one.
    pub retry_note: Option<String>,
}

fn end_words(reason: Option<&str>) -> &'static str {
    match reason {
        Some("expired") => "expired",
        Some("spent") => "used up",
        Some("taken_back") => "taken back",
        Some("returned") => "given back",
        Some("shutdown") => "shut down",
        Some("lost") => "lost",
        _ => "ended",
    }
}

impl Back {
    fn new(l: &LoanRow, now: i64, offset: i32) -> Self {
        let read = l.uses_made > 0;
        let (note, needs) = match l.tier {
            ExposureTier::Exposed if read && l.key_used_since_rotation => {
                ("used, consider rotating", true)
            }
            ExposureTier::Exposed if read => ("used, rotated since", false),
            ExposureTier::Exposed => ("not read", false),
            ExposureTier::Minted => ("destroyed at the vault", false),
            ExposureTier::Brokered => ("the agent never saw it", false),
        };
        let retry_note = match (&l.retry_used_by, l.retry_expires_ms) {
            (Some(r), _) => Some(format!("Retried as {r}")),
            (None, Some(t)) if t > now => {
                Some(format!("Retry allowed until {}", fmt::clock(t, offset)))
            }
            (None, Some(_)) => Some("Retry invitation expired".into()),
            (None, None) => None,
        };
        Self {
            loan: l.id.clone(),
            key: l.key.clone(),
            key_id: l.key_id.clone(),
            tier: l.tier.into(),
            note,
            needs,
            rotate: needs,
            who: l.identity.clone(),
            uses: format!("{} of {}", l.uses_made, l.max_uses),
            ended: format!(
                "{} {}",
                fmt::clock(l.ended_ms.unwrap_or(l.expires_ms), offset),
                end_words(l.end_reason.as_deref())
            ),
            report: l.report_note.clone(),
            retry_button: l.report_note.is_some() && l.retry_expires_ms.is_none(),
            retry_note,
        }
    }
}

/// One line of the "what the AIs touched" rail.
#[derive(Debug)]
pub struct Feed {
    pub at: String,
    pub line: String,
    pub claim: String,
}

#[derive(Template)]
#[template(path = "home.html")]
struct NowPage {
    c: Chrome,
    /// Why nothing can be lent right now, when the vault is not ready (the seal watcher's banner).
    vault: Option<&'static str>,
    halt: Option<super::HaltView>,
    /// The unseal form's progress, while the vault is sealed.
    unseal: Option<UnsealView>,
    /// The standing warning when the drift check is not running.
    unchecked: Option<&'static str>,
    /// The standing warning while vault reads are not matched with approved loans.
    unmatched: Option<String>,
    /// Parts of the vault's audit log that were missed, until the owner has seen them.
    gaps: Option<String>,
    /// Why alerts don't reach the owner, one line for each channel that fails.
    alerts: Vec<String>,
    /// AI identities that can't call Keyholder until they get a new token: page and name.
    tokenless: Vec<(String, String)>,
    /// How many wait in all. `asks` has the first of them.
    waiting: usize,
    asks: Vec<Ask>,
    /// What the watcher found and nobody has seen yet, and how many there are in all.
    findings: Vec<FindingLine>,
    unseen: i64,
    out: Vec<Row>,
    deliveries: Vec<Standing>,
    /// How many keys the vault holds.
    keys: i64,
    line: String,
    back: Vec<Back>,
    feed: Vec<Feed>,
}

impl NowPage {
    /// How many findings, and things that are out or delivered, need the owner to look at them.
    fn to_look(&self) -> usize {
        usize::try_from(self.unseen).unwrap_or(0)
            + self.out.iter().filter(|r| r.needs).count()
            + self.deliveries.iter().filter(|d| d.needs).count()
    }

    /// How many things are listed under "To fix".
    fn to_fix(&self) -> usize {
        [
            self.unchecked.is_some(),
            self.unmatched.is_some(),
            self.gaps.is_some(),
            !self.alerts.is_empty(),
            !self.tokenless.is_empty(),
        ]
        .into_iter()
        .filter(|on| *on)
        .count()
    }
}

/// How far an unseal has got.
#[derive(Debug, Clone, Copy)]
struct UnsealView {
    progress: u32,
    threshold: u32,
}

/// The unseal form's state: only while the seal watcher sees the vault sealed, and the vault says so too.
async fn unseal_view(app: &AppState) -> Option<UnsealView> {
    let sealed = app
        .seal
        .as_ref()
        .is_some_and(|rx| *rx.borrow() == kh_vault::health::SealState::Sealed);
    if !sealed {
        return None;
    }
    match app.vault.as_ref()?.seal_progress().await {
        Ok(p) if p.initialized && p.sealed => Some(UnsealView {
            progress: p.progress,
            threshold: p.threshold,
        }),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!(error = %e, "could not read the vault's unseal progress");
            None
        }
    }
}

/// `GET /`.
pub async fn home(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let offset = app.cfg.utc_offset_minutes;
    let mut asks = waiting(pool, now).await?;
    let waiting = asks.len();
    asks.truncate(ASKS_SHOWN);
    let loans = query::open_loans(pool).await?;
    let folders: Vec<Lent> = folders::out(pool)
        .await?
        .iter()
        .map(|r| Lent::new(r, now))
        .collect();
    let visits = Open::all(pool, now, |_| true).await?;
    let deliveries = Standing::all(pool, (now, app.cfg.utc_offset_minutes), |_| true).await?;
    let line = line(&loans, folders.len() + visits.len(), deliveries.len(), now);
    let out = rows(&loans, folders, visits, now);
    let back = query::ended_loans(pool, now - 86_400_000)
        .await?
        .iter()
        .map(|l| Back::new(l, now, offset))
        .collect();
    let feed = touched(pool, 12, offset).await?;
    let (findings, unseen) = findings::unseen(pool, now).await?;
    page(&NowPage {
        c: chrome(&app, "Now", "home", &s).await?,
        vault: app
            .seal
            .as_ref()
            .and_then(|rx| crate::seal::banner(*rx.borrow())),
        halt: halt_note(&app).await,
        unchecked: super::drift_unchecked(&app),
        unmatched: super::audit_unmatched(&app).await?,
        gaps: match kh_lend::audit::unseen_gaps(&mut *pool.acquire().await?).await? {
            g if g.is_empty() => None,
            g => Some(crate::audit::describe(&g, offset)),
        },
        alerts: crate::alerts::problems(pool, app.alert_key.as_ref()).await?,
        tokenless: query::tokenless(pool, now)
            .await?
            .into_iter()
            .map(|(id, name)| (format!("/identities/{id}"), name))
            .collect(),
        unseal: unseal_view(&app).await,
        waiting,
        asks,
        findings,
        unseen,
        out,
        deliveries,
        keys: query::key_count(pool).await?,
        line,
        back,
        feed,
    })
}

/// What is out, in a sentence.
fn line(loans: &[LoanRow], access: usize, delivered: usize, now: i64) -> String {
    if loans.is_empty() {
        return match (access, delivered) {
            (0, 0) => "Nothing is lent right now.".into(),
            (0, _) => {
                "Nothing is lent right now. Services still have what was delivered to them.".into()
            }
            _ => "No key is lent right now, only access to your machines.".into(),
        };
    }
    let mut who: Vec<&str> = loans.iter().map(|l| l.identity.as_str()).collect();
    who.sort_unstable();
    who.dedup();
    let keys = if loans.len() == 1 {
        "the key"
    } else {
        "the keys"
    };
    let holders = match who.len() {
        1 => format!("{} holds {keys}.", who[0]),
        n => format!("{n} AI identities hold {keys}."),
    };
    let next = loans.iter().map(|l| l.expires_ms).min().unwrap_or(now);
    let which = if loans.len() == 1 {
        "It"
    } else {
        "The next one"
    };
    format!(
        "{holders} {which} comes back in {}.",
        fmt::duration((next - now).max(0) / 1000)
    )
}

/// `POST /loans/{id}/take-back`, from a plain form on Now. No passkey: taking access away is
/// always allowed.
pub async fn take_back(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(from): Form<From>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let loan = LoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    let (_, rev) = lending(&app)?
        .take_back(loan, person)
        .await
        .map_err(app_error)?;
    if matches!(rev, kh_lend::Revocation::Queued) {
        tracing::warn!(loan = %loan, "take-back queued; the vault has not revoked the token yet");
    }
    Ok(see_other(from.href()))
}

/// `POST /shutdown`, from the hold button in the bar. No passkey: stopping is always allowed.
pub async fn shut_down(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let person = require_person(&s)?;
    let r = lending(&app)?
        .shut_down(Actor::Person(person))
        .await
        .map_err(app_error)?;
    Ok(Json(json!({
        "loans": r.loans,
        "requests": r.requests,
        "identities": r.identities,
        "revoked": r.revoked,
        "sealed": r.sealed,
        "next": "/",
    }))
    .into_response())
}

/// `POST /loans/{id}/retry`, "Allow one retry" on a loan its agent reported as not working. No
/// passkey: the retry is still a request a person approves.
pub async fn invite_retry(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let loan = LoanId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .invite_retry(loan, person)
        .await
        .map_err(app_error)?;
    Ok(see_other("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use kh_vault::health::SealState;

    fn render(vault: Option<&'static str>) -> String {
        render_with(vault, None, None)
    }

    fn render_with(
        vault: Option<&'static str>,
        halt: Option<crate::screens::HaltView>,
        unchecked: Option<&'static str>,
    ) -> String {
        let c = Chrome {
            title: "Now".into(),
            csrf: String::new(),
            page: "home",
            signed_in: true,
            waiting: 0,
        };
        NowPage {
            c,
            vault,
            halt,
            unchecked,
            unmatched: None,
            gaps: None,
            alerts: Vec::new(),
            tokenless: Vec::new(),
            unseal: None,
            waiting: 0,
            asks: Vec::new(),
            findings: Vec::new(),
            unseen: 0,
            out: Vec::new(),
            deliveries: Vec::new(),
            keys: 0,
            line: String::new(),
            back: Vec::new(),
            feed: Vec::new(),
        }
        .render()
        .unwrap_or_default()
    }

    #[test]
    fn the_banner_shows_only_when_the_vault_is_not_ready() {
        assert!(!render(crate::seal::banner(SealState::Unsealed)).contains(r#"data-vault="down""#));
        let sealed = render(crate::seal::banner(SealState::Sealed));
        assert!(sealed.contains(r#"data-vault="down""#));
        assert!(sealed.contains("The vault is sealed."));
    }

    #[test]
    fn what_needs_a_look_is_first_and_then_what_ends_soonest() {
        let folder = |id: &str, ends, stuck| Lent {
            id: id.into(),
            path: "/srv".into(),
            who: "CI bot".into(),
            machine: "web".into(),
            access: "read only",
            state: String::new(),
            why: String::new(),
            ends,
            stuck,
            take_back: true,
        };
        let visit = Open {
            id: "visit".into(),
            place: "agent on web".into(),
            who: "CI bot".into(),
            state: String::new(),
            why: String::new(),
            ends: Some(2),
            stuck: false,
            take_back: false,
        };
        let folders = vec![
            folder("late", Some(3), false),
            folder("not open", None, false),
            folder("stuck", Some(9), true),
            folder("soon", Some(1), false),
        ];
        let all = rows(&[], folders, vec![visit], 0);
        let ids: Vec<&str> = all.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["stuck", "soon", "visit", "late", "not open"]);
        assert_eq!(all[1].take_back.as_deref(), Some("/folders/soon/take-back"));
        assert_eq!(all[2].take_back, None);
    }

    #[test]
    fn a_drift_halt_shows_what_differs_and_offers_the_acknowledgement() {
        let halt = crate::screens::HaltView {
            text: "The vault no longer matches.",
            detail: Some("policy kh-loan-read: text differs".into()),
            detail_label: "What differs:",
            action: Some(crate::screens::HaltAction {
                name: "vault.drift_ack",
                label: "I checked the vault: acknowledge with passkey",
            }),
        };
        let page = render_with(None, Some(halt), None);
        assert!(page.contains("policy kh-loan-read: text differs"));
        assert!(page.contains(r#"data-action="vault.drift_ack""#));
    }

    #[test]
    fn no_observer_token_is_a_standing_warning() {
        assert!(!render(None).contains(r#"data-drift="unchecked""#));
        let page = render_with(None, None, Some("The vault is not checked for drift."));
        assert!(page.contains(r#"data-drift="unchecked""#));
        assert!(page.contains("1 thing to fix"));
    }
}
