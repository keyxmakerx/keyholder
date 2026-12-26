//! The request card: server-known facts and flags first, the terms beside the ceiling, the
//! agent's reason last and labelled as its claim, then Approve (passkey) or Decline.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::broker::{Action, Destination};
use kh_core::ceiling::Ceiling;
use kh_core::id::{KeyId, RequestId};
use kh_core::model::{ExposureTier, KeyKind};
use kh_store::rows;
use serde::Deserialize;

use super::destination::{DestinationForm, address_warnings, brokerable};
use super::now::Ask;
use super::query::{self, FolderRow, RequestCard};
use super::said::{self, SaidView};
use super::{Tier, chrome, fmt, halt_note, lending, person_or_redirect};
use super::{deliveries, folders, root_query, visits};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// How long a request waits for a person before it expires (the lending core's default).
pub(super) fn ttl_secs() -> i64 {
    i64::from(kh_lend::Config::default().request_ttl_secs)
}

/// A decided request, for the list.
#[derive(Debug)]
pub struct Decided {
    pub href: String,
    pub who: String,
    pub what: String,
    pub state: String,
    pub when: String,
}

pub(super) fn state_words(s: &str) -> &'static str {
    match s {
        "approved" => "approved",
        "declined" => "declined",
        "cancelled" => "cancelled by the agent",
        "expired" => "expired unanswered",
        "refused" => "refused by the ceiling",
        _ => "waiting",
    }
}

#[derive(Template)]
#[template(path = "requests.html")]
struct ListPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    asks: Vec<Ask>,
    decided: Vec<Decided>,
}

/// `GET /requests`.
pub async fn list(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let asks = super::now::waiting(pool, now).await?;
    let since = now - 7 * 86_400_000;
    let keys = query::decided_requests(pool, since)
        .await?
        .into_iter()
        .map(|r| {
            let at = r.decided_ms.unwrap_or(r.created_ms);
            let what = r
                .key
                .or(r.key_ref)
                .or(r.service.map(|s| format!("a new key for {s}")))
                .unwrap_or_default();
            let row = Decided {
                href: format!("/requests/{}", r.id),
                who: r.identity,
                what,
                state: state_words(&r.state).into(),
                when: fmt::ago(at, now),
            };
            (at, row)
        });
    let runs = root_query::decided(pool, since).await?;
    let runs = runs.iter().map(|r| {
        (
            r.decided_ms.unwrap_or(r.created_ms),
            Decided::for_run(r, now),
        )
    });
    let lent = folders::decided(pool, since).await?;
    let lent = lent.iter().map(|r| {
        (
            r.decided_at.unwrap_or(r.created_at),
            Decided::for_folder(r, now),
        )
    });
    let visits = visits::decided(pool, since).await?;
    let visits = visits.iter().map(|r| {
        (
            r.decided_at.unwrap_or(r.created_at),
            Decided::for_visit(r, now),
        )
    });
    let delivered = deliveries::decided(pool, since).await?;
    let delivered = delivered.iter().map(|r| {
        (
            r.decided_at.unwrap_or(r.created_at),
            Decided::for_delivery(r, now),
        )
    });
    let mut decided: Vec<(i64, Decided)> = keys
        .chain(runs)
        .chain(lent)
        .chain(visits)
        .chain(delivered)
        .collect();
    decided.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let decided = decided.into_iter().map(|(_, d)| d).collect();
    page(&ListPage {
        c: chrome(&app, "Requests", "requests", &s).await?,
        halt: halt_note(&app).await,
        asks,
        decided,
    })
}

/// One server-known fact.
#[derive(Debug)]
pub struct Fact {
    pub dt: &'static str,
    pub dd: String,
    pub muted: Option<String>,
}

impl Fact {
    pub(super) fn new(dt: &'static str, dd: impl Into<String>) -> Self {
        Self {
            dt,
            dd: dd.into(),
            muted: None,
        }
    }
}

/// Something worth a look before approving.
#[derive(Debug)]
pub struct Flag {
    pub title: String,
    pub detail: Option<String>,
}

/// One term the approver can lower.
#[derive(Debug)]
pub struct TermInput {
    pub value: i64,
    pub max: i64,
    pub unit: &'static str,
    pub unit_secs: i64,
    pub meter_max: i64,
    pub meter_value: i64,
    pub ceiling: String,
}

/// The fields for saving a new key.
#[derive(Debug)]
pub struct NewKey {
    pub name: String,
    pub folders: Vec<FolderRow>,
    pub kind: &'static str,
    pub kind_value: &'static str,
    /// A username and password: the page asks for both.
    pub login: bool,
    pub brokerable: bool,
}

/// Why a request cannot be approved as things are, and the page that fixes it, if one does.
#[derive(Debug)]
pub struct Blocked {
    pub text: &'static str,
    pub href: Option<String>,
}

#[derive(Template)]
#[template(path = "request.html")]
struct CardPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    who: String,
    eyebrow: String,
    asked: String,
    pending: bool,
    outcome: Option<String>,
    said: Option<SaidView>,
    title: String,
    tier: Tier,
    tier_note: &'static str,
    /// What the passkey signs, in words.
    facts: Vec<Fact>,
    /// What Keyholder knows besides. It isn't signed.
    known: Vec<Fact>,
    flags: Vec<Flag>,
    duration: TermInput,
    uses: TermInput,
    claims: Vec<Fact>,
    reason: String,
    details: Vec<Fact>,
    new_key: Option<NewKey>,
    blocked: Option<Blocked>,
    /// The destination a new key starts with.
    dest: DestinationForm,
}

/// The largest unit that shows `secs` as a whole number.
fn unit_for(secs: i64) -> (&'static str, i64) {
    if secs % 3600 == 0 {
        ("hours", 3600)
    } else if secs % 60 == 0 {
        ("minutes", 60)
    } else {
        ("seconds", 1)
    }
}

fn tier_note(t: ExposureTier) -> &'static str {
    match t {
        ExposureTier::Exposed => "It has nowhere it may be sent yet, so no agent can use it.",
        ExposureTier::Minted => "A short-lived key is made for this loan and destroyed after.",
        ExposureTier::Brokered => {
            "Keyholder adds the key to the agent's requests. The agent never sees it."
        }
    }
}

/// "Password" becomes "password"; "API key" stays as it is.
fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match (c.next(), c.next()) {
        (Some(a), Some(b)) if b.is_lowercase() => {
            format!("{}{}{}", a.to_lowercase(), b, c.as_str())
        }
        _ => s.to_owned(),
    }
}

pub(super) fn times(n: i64) -> String {
    match n {
        1 => "once".into(),
        2 => "twice".into(),
        n => format!("{n} times"),
    }
}

/// What the card says about where a key may be sent: every part of what the passkey will sign.
fn destination_facts(d: &Destination, c: &Ceiling) -> Vec<Fact> {
    let mut out: Vec<Fact> = d
        .describe()
        .into_iter()
        .map(|(k, dd)| Fact {
            dt: match k {
                "sent_to" => "Sent to",
                "sent_as" => "Sent as",
                "may" => "It may",
                "may_not" => "It may never",
                "certificates" => "Certificates",
                other => other,
            },
            dd,
            muted: None,
        })
        .collect();
    let all = kh_lend::Config::default();
    let least = |own: Option<u32>, all: u32| own.map_or(all, |n| n.min(all));
    out.push(Fact {
        dt: "Each use",
        dd: "One request, which is one vault read.".into(),
        muted: Some(format!(
            "The loan pauses after {} requests in an hour, or {} the rules refuse.",
            least(c.max_requests_per_hour, all.broker_requests_per_hour),
            least(c.max_refusals_per_hour, all.broker_refusals_per_hour),
        )),
    });
    out
}

/// The flags for a destination: what it can change, and hosts that share an address with
/// Keyholder or its vault.
async fn destination_flags(app: &AppState, d: &Destination) -> Vec<Flag> {
    let mut out = Vec::new();
    let changes: Vec<String> = d
        .access()
        .allow
        .iter()
        .filter(|r| {
            r.actions
                .iter()
                .any(|a| !matches!(a, Action::Get | Action::Head | Action::GitFetch))
        })
        .map(ToString::to_string)
        .collect();
    if !changes.is_empty() {
        out.push(Flag {
            title: "It can change things there, not only read them.".into(),
            detail: Some(changes.join("; ")),
        });
    }
    for w in address_warnings(app, d).await {
        out.push(Flag {
            title: "A host shares an address with Keyholder.".into(),
            detail: Some(w),
        });
    }
    out
}

/// The flags for a card, from what the server knows.
fn flags(card: &RequestCard, offset: i32) -> Vec<Flag> {
    let r = &card.row;
    let mut out = Vec::new();
    let flag = |t: &str, d: Option<String>| Flag {
        title: t.into(),
        detail: d,
    };
    if card.identity_paused {
        out.push(flag(
            "This identity is paused.",
            Some("Nothing can be lent to it until it is resumed.".into()),
        ));
    }
    match &card.key {
        Some(k) => {
            if card.lent_to_this_before == 0 {
                out.push(flag("First time this identity asks for this key.", None));
            }
            if k.admin {
                out.push(flag("This key is marked as admin access.", None));
            }
            if k.canary {
                out.push(flag(
                    "This is a decoy key.",
                    Some("It is never lent. Something asked for a key nobody should use.".into()),
                ));
            }
            if k.tier == ExposureTier::Exposed && k.used_since_rotation {
                out.push(flag(
                    "Read since it was last rotated.",
                    Some("An earlier loan already saw this value.".into()),
                ));
            }
        }
        None => out.push(flag(
            "Asks for a key that does not exist yet.",
            Some("If you approve, you save the key and lend it in one step.".into()),
        )),
    }
    if let Some(m) = card.most_uses_before
        && r.uses > m
    {
        out.push(flag(
            "More uses than it has ever asked for.",
            Some(format!("{}. Its most before was {m}.", fmt::uses(r.uses))),
        ));
    }
    if card.earlier_ms.len() >= 5 {
        let mins: Vec<u16> = card
            .earlier_ms
            .iter()
            .map(|t| fmt::local_minute(*t, offset))
            .collect();
        let (lo, hi) = (
            mins.iter().copied().min().unwrap_or(0),
            mins.iter().copied().max().unwrap_or(0),
        );
        let at = fmt::local_minute(r.created_ms, offset);
        if at < lo || at > hi {
            out.push(flag(
                "Outside its usual hours.",
                Some(format!(
                    "It usually asks between {} and {}. This came at {}.",
                    fmt::hhmm(lo),
                    fmt::hhmm(hi),
                    fmt::hhmm(at)
                )),
            ));
        }
    }
    let c = &card.ceiling;
    if r.secs > i64::from(c.max_terms.duration_secs) || r.uses > i64::from(c.max_terms.uses) {
        out.push(flag(
            "It asks for more than its ceiling allows now.",
            Some(
                "The ceiling was lowered after it asked. You can approve up to the ceiling.".into(),
            ),
        ));
    }
    if i64::from(c.max_open_loans) <= card.open_loans {
        out.push(flag(
            "It already holds as many loans as its ceiling allows.",
            Some("Approving will be refused until one comes back.".into()),
        ));
    }
    out
}

/// `GET /requests/{id}`.
pub async fn card(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = RequestId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let card = query::request_card(pool, &id.to_string())
        .await?
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    let offset = app.cfg.utc_offset_minutes;
    let r = &card.row;
    let pending = r.state == "pending";
    let eyebrow = if pending {
        format!(
            "Request · waiting {}",
            fmt::duration(((now - r.created_ms) / 60_000).max(1) * 60)
        )
    } else {
        format!("Request · {}", state_words(&r.state))
    };
    let asked = if pending {
        format!(
            "Asked at {}. It expires unanswered in {}.",
            fmt::clock(r.created_ms, offset),
            fmt::duration(((r.created_ms + ttl_secs() * 1000 - now) / 60_000).max(1) * 60)
        )
    } else {
        format!(
            "Asked at {}, {}.",
            fmt::clock(r.created_ms, offset),
            fmt::ago(r.created_ms, now)
        )
    };
    let outcome = (!pending).then(|| {
        let when = r
            .decided_ms
            .map(|t| format!(" at {}", fmt::clock(t, offset)))
            .unwrap_or_default();
        let mut o = format!("This request was {}{when}.", state_words(&r.state));
        if let Some(n) = &card.decision_note {
            o.push_str(&format!(" Your note: {n}"));
        }
        o
    });

    let loan: Option<String> = sqlx::query_scalar("SELECT id FROM loans WHERE request_id = ?")
        .bind(r.id.to_string())
        .fetch_optional(pool)
        .await?;
    let said = match loan {
        Some(l) => said::of(pool, &l, now).await?,
        None => None,
    };

    // What approving would sign, so only while it can still be approved.
    let destination = match &card.key {
        Some(k) if pending => {
            let mut conn = pool.acquire().await?;
            let key = KeyId::parse(&k.id).map_err(|_| AppError::NotFound)?;
            rows::current_destination(&mut conn, key)
                .await?
                .map(|d| d.destination)
        }
        _ => None,
    };
    const NOT_WEB: &str =
        "This kind of key cannot be sent with a web request, so no agent can use it.";
    let blocked = match (&card.key, r.new_kind) {
        (Some(k), _) if destination.is_none() => Some(if brokerable(k.kind) {
            Blocked {
                text: "No agent can use this key until you say where it may be sent.",
                href: Some(format!("/keys/{}/destination", k.id)),
            }
        } else {
            Blocked {
                text: NOT_WEB,
                href: None,
            }
        }),
        (None, Some(k)) if !brokerable(k) => Some(Blocked {
            text: NOT_WEB,
            href: None,
        }),
        _ => None,
    }
    .filter(|_| pending);

    let mut facts = Vec::new();
    let mut known = Vec::new();
    let mut claims = Vec::new();
    let (title, tier, new_key) = match &card.key {
        Some(k) => {
            known.push(Fact {
                dt: "It can",
                dd: if k.description.is_empty() {
                    "No description yet.".into()
                } else {
                    k.description.clone()
                },
                muted: Some("Your description, from when you added the key.".into()),
            });
            facts.push(Fact {
                dt: "Kind",
                dd: fmt::kind(k.kind).into(),
                muted: None,
            });
            if let Some(f) = &k.folder {
                known.push(Fact::new("Folder", f.as_str()));
            }
            if let Some(d) = &destination {
                facts.extend(destination_facts(d, &card.ceiling));
            }
            let before = match card.lent_to_this_before {
                0 => "Never lent to this identity.".to_string(),
                n => format!("Lent to this identity {} before.", times(n)),
            };
            let rotated = match k.rotated_ms {
                Some(t) => format!("Last rotated {}.", fmt::ago(t, now)),
                None => "Never rotated.".into(),
            };
            let others = if card.lent_before > card.lent_to_this_before {
                format!(
                    "Lent {} in all, to {} {}. ",
                    times(card.lent_before),
                    card.lent_to_identities,
                    if card.lent_to_identities == 1 {
                        "identity"
                    } else {
                        "identities"
                    }
                )
            } else {
                String::new()
            };
            known.push(Fact {
                dt: "Before",
                dd: before,
                muted: Some(format!("{others}{rotated}")),
            });
            (k.name.clone(), k.tier, None)
        }
        None => {
            let service = r.service.clone().unwrap_or_default();
            let kind = r.new_kind.map_or("Key", fmt::kind);
            facts.push(Fact {
                dt: "Stored",
                dd: "Nothing yet. You give the value, or Keyholder generates one.".into(),
                muted: Some("You also say where it may be sent, and for what.".into()),
            });
            claims.push(Fact {
                dt: "Service",
                dd: service.clone(),
                muted: None,
            });
            claims.push(Fact {
                dt: "Kind",
                dd: kind.into(),
                muted: None,
            });
            if let Some(a) = &card.access_wanted {
                claims.push(Fact {
                    dt: "Access it needs",
                    dd: a.clone(),
                    muted: None,
                });
            }
            let name = format!(
                "{}/{}",
                service.to_lowercase().replace(char::is_whitespace, "-"),
                r.new_kind.map_or("key", |k| k.as_str())
            );
            (
                // The service is the agent's word, so it stands with its claims.
                format!("A new {}", lower_first(kind)),
                ExposureTier::Brokered,
                Some(NewKey {
                    kind_value: r.new_kind.map_or("", |k| k.as_str()),
                    login: r.new_kind == Some(KeyKind::Login),
                    brokerable: r.new_kind.is_some_and(brokerable),
                    name: name.chars().take(120).collect(),
                    folders: query::folders(pool).await?,
                    kind,
                }),
            )
        }
    };

    if let Some(rt) = &card.retry {
        facts.push(Fact {
            dt: "Retry",
            dd: format!(
                "You invited this retry. The loan before it, {} with {}, was reported as not working after {} of its uses.",
                fmt::duration(rt.secs),
                fmt::uses(rt.max_uses),
                rt.uses_made
            ),
            muted: Some(format!("Loan {}", rt.loan)),
        });
        claims.push(Fact {
            dt: "Why it failed",
            dd: rt.note.clone(),
            muted: None,
        });
    }
    let c = &card.ceiling;
    let ceil_secs = i64::from(c.max_terms.duration_secs);
    let ceil_uses = i64::from(c.max_terms.uses);
    let secs_cap = r.secs.min(ceil_secs).max(1);
    let (unit, unit_secs) = unit_for(secs_cap);
    let duration = TermInput {
        value: secs_cap / unit_secs,
        max: secs_cap / unit_secs,
        unit,
        unit_secs,
        meter_max: ceil_secs,
        meter_value: secs_cap,
        ceiling: format!("ceiling {}", fmt::duration(ceil_secs)),
    };
    let uses_cap = r.uses.min(ceil_uses).max(1);
    let uses = TermInput {
        value: uses_cap,
        max: uses_cap,
        unit: "uses",
        unit_secs: 1,
        meter_max: ceil_uses,
        meter_value: uses_cap,
        ceiling: format!("ceiling {ceil_uses}"),
    };
    let mut details = vec![
        Fact::new("Request", r.id.as_str()),
        Fact::new("Identity", format!("{} {}", r.identity, card.identity_id)),
    ];
    if let Some(k) = &card.key {
        details.push(Fact::new("Key", k.id.as_str()));
    }
    details.extend([
        Fact::new(
            "The most it may get",
            format!("{}, {}", fmt::duration(ceil_secs), fmt::uses(ceil_uses)),
        ),
        Fact::new(
            "Open loans",
            format!("{} of {} allowed", card.open_loans, c.max_open_loans),
        ),
    ]);
    if let Some(d) = &destination {
        details.push(Fact::new(
            "Where it goes, SHA-256",
            kh_lend::destination_sha256(d).map_err(app_error)?,
        ));
    }
    let mut flags = flags(&card, offset);
    if let Some(d) = &destination {
        flags.extend(destination_flags(&app, d).await);
    }
    page(&CardPage {
        c: chrome(
            &app,
            format!("{} asks for a key", r.identity),
            "request",
            &s,
        )
        .await?,
        halt: halt_note(&app).await,
        id: r.id.clone(),
        who: r.identity.clone(),
        eyebrow,
        asked,
        pending,
        outcome,
        said,
        title,
        tier_note: tier_note(tier),
        tier: tier.into(),
        facts,
        known,
        flags,
        duration,
        uses,
        claims,
        reason: r.reason.clone(),
        details,
        new_key,
        blocked,
        dest: DestinationForm::read_only(),
    })
}

#[derive(Debug, Deserialize)]
pub struct DeclineForm {
    #[serde(default)]
    note: String,
}

/// `POST /requests/{id}/decline`, a plain form. Declining needs no passkey.
pub async fn decline(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(f): Form<DeclineForm>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = RequestId::parse(&id).map_err(|_| AppError::NotFound)?;
    let note = f.note.trim();
    if note.chars().count() > 500 {
        return Err(AppError::bad("Keep the note to 500 characters."));
    }
    let note = (!note.is_empty()).then(|| note.to_string());
    lending(&app)?
        .decline(id, person, note)
        .await
        .map_err(app_error)?;
    Ok(see_other("/"))
}
