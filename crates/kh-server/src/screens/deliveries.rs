//! The card for a delivery: which key goes to which service on which machine, from the document the owner signs, then the
//! agent's reason, labelled as its claim. The same page follows the value until it is gone. Decision 0007.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::activity::Recording;
use kh_core::id::DeliveryId;
use kh_core::root::delivery::{DeliveryDoc, DeliveryWarning, Reader, ServiceFile, Target};
use kh_core::root::shown::shown;
use kh_lend::Recorded;
use sqlx::SqlitePool;

use super::now::Ask;
use super::removed::From;
use super::requests::{Decided, Fact, state_words};
use super::{BESIDE, chrome, fmt, halt_note, lending, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::root::actions::root_error;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// One request for a delivery, with what the machine did with the value.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DeliveryRow {
    pub id: String,
    pub identity_id: String,
    pub identity: String,
    pub machine: String,
    pub host_id: String,
    machine_removed: bool,
    recording: Option<String>,
    recording_since: Option<i64>,
    recording_said: Option<i64>,
    pub account: String,
    /// The rule's name, or what the agent wrote.
    delivery: String,
    delivery_doc: Option<String>,
    /// What the key is called now. `None` once it is gone.
    key_now: Option<String>,
    pub(super) state: String,
    refusal_rule: Option<String>,
    pub reason: String,
    pub created_at: i64,
    pub decided_at: Option<i64>,
    failed_at: Option<i64>,
    failed_why: Option<String>,
    standing: Option<String>,
    pub written_at: Option<i64>,
    recalled_at: Option<i64>,
    stuck_at: Option<i64>,
    removed_at: Option<i64>,
    removed_why: Option<String>,
    /// Whether the service was restarted when the value arrived.
    restarted: Option<bool>,
    /// When something other than the service read the value last, and its uid.
    read_at: Option<i64>,
    read_by: Option<i64>,
    /// When recording was off there since the value arrived, the latest first: a JSON list of when it began and ended.
    unseen: Option<String>,
    /// The delivery that this one takes the place of. The owner asked for this one, not the AI.
    pub(super) renews: Option<String>,
    /// When the owner last asked for the key's new value in this one's place.
    pub(super) renew_at: Option<i64>,
    /// The key, if it was changed since and the service still has the old value.
    changed_key: Option<String>,
}

/// How many times without recording are listed one by one.
const MOST_TIMES: usize = 3;

const COLS: &str = "r.id, r.identity_id, i.name AS identity, h.name AS machine, r.host_id,
     r.renews, d.renew_at, h.removed_at IS NOT NULL AS machine_removed, hr.state AS recording, hr.since AS recording_since, hr.reported_at AS recording_said, r.account,
     r.delivery, r.delivery_doc, k.name AS key_now, r.state, r.refusal_rule, r.reason, r.created_at, r.decided_at,
     iif(d.state = 'written' AND d.recalled_at IS NULL AND h.removed_at IS NULL AND d.fetched_at <= k.rotated_at, k.id, NULL)
       AS changed_key,
     r.failed_at, r.failed_why, d.state AS standing, d.written_at, d.recalled_at, d.stuck_at, d.removed_at,
     d.removed_why,
     (SELECT json_extract(e.data, '$.restarted') FROM events e
       WHERE e.subject = r.id AND e.kind = 'delivery.written' ORDER BY e.seq DESC LIMIT 1) AS restarted,
     (SELECT e.at_ms FROM events e
       WHERE e.subject = r.id AND e.kind = 'delivery.read_by_other' ORDER BY e.seq DESC LIMIT 1) AS read_at,
     (SELECT json_extract(e.data, '$.uid') FROM events e
       WHERE e.subject = r.id AND e.kind = 'delivery.read_by_other' ORDER BY e.seq DESC LIMIT 1) AS read_by,
     (SELECT json_group_array(json_array(max(coalesce(json_extract(e.data, '$.stopped_since'), d.written_at), d.written_at),
         e.at_ms) ORDER BY e.seq DESC)
        FROM events e WHERE e.subject = r.host_id AND e.kind = 'activity.resumed' AND json_extract(e.data, '$.why') IS NULL
       AND e.at_ms BETWEEN d.written_at AND coalesce(d.removed_at, 9223372036854775807)) AS unseen
     FROM delivery_requests r
     JOIN identities i ON i.id = r.identity_id
     JOIN hosts h ON h.id = r.host_id
     LEFT JOIN host_recording hr ON hr.host_id = h.id
     LEFT JOIN deliveries d ON d.request_id = r.id
     LEFT JOIN keys k ON k.id = json_extract(r.delivery_doc, '$.rule.key') AND k.deleted_at IS NULL";

pub(super) async fn rows(
    pool: &SqlitePool,
    rest: &'static str,
    bind: &str,
) -> AppResult<Vec<DeliveryRow>> {
    Ok(
        sqlx::query_as(sqlx::AssertSqlSafe(format!("SELECT {COLS} {rest}")))
            .bind(bind)
            .fetch_all(pool)
            .await?,
    )
}

/// What AIs asked for and waits for a person, oldest first.
pub async fn pending(pool: &SqlitePool) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE r.state = ? AND r.renews IS NULL ORDER BY r.created_at LIMIT 100";
    rows(pool, rest, "pending").await
}

/// What was asked of a machine, newest first, with what the rules refused.
pub async fn on_machine(pool: &SqlitePool, host: &str) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE r.host_id = ? ORDER BY r.created_at DESC LIMIT 50";
    rows(pool, rest, host).await
}

/// The values that aren't gone, oldest first, with those that a machine may still fetch. A removed machine can't say any
/// more what it did. There is no limit: each stands until someone takes it back, so none may be left out.
async fn standing(pool: &SqlitePool) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE h.removed_at IS NULL AND r.state = 'approved' AND r.failed_at IS NULL
                  AND iif(d.state IS NULL, r.created_at >= CAST(? AS INTEGER), d.state <> 'removed')
                ORDER BY r.created_at";
    let since = fmt::now_ms() - kh_lend::ROOT_TTL_MS;
    rows(pool, rest, &since.to_string()).await
}

/// The latest that arrived, newest first.
pub async fn written(pool: &SqlitePool) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE r.state = ? AND d.written_at IS NOT NULL ORDER BY d.written_at DESC LIMIT 12";
    rows(pool, rest, "approved").await
}

/// What a person answered or let expire since `since_ms`, newest first.
pub async fn decided(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<DeliveryRow>> {
    let rest = "WHERE r.state IN ('approved', 'declined', 'cancelled', 'expired')
                  AND r.created_at >= CAST(? AS INTEGER)
                ORDER BY coalesce(r.decided_at, r.created_at) DESC LIMIT 100";
    rows(pool, rest, &since_ms.to_string()).await
}

/// What one identity itself asked for between two moments, newest first, on one machine or all.
pub async fn asked(
    pool: &SqlitePool,
    identity: &str,
    (from, until): (i64, i64),
    host: Option<&str>,
    most: i64,
) -> AppResult<Vec<DeliveryRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} WHERE r.identity_id = ?1 AND r.renews IS NULL AND r.created_at BETWEEN ?2 AND ?3 AND (?4 IS NULL OR r.host_id = ?4)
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

impl DeliveryRow {
    /// The document. A request that the helper refused has none.
    pub(super) fn doc(&self) -> AppResult<Option<DeliveryDoc>> {
        self.delivery_doc
            .as_deref()
            .map(DeliveryDoc::parse)
            .transpose()
            .map_err(|e| AppError::Internal(anyhow::anyhow!("a stored delivery document: {e}")))
    }

    /// "db-password for site.service", or the name that was asked for.
    pub fn what(&self) -> String {
        match self.doc() {
            Ok(Some(d)) => format!("{} for {}", shown(&d.rule.key_name), shown(&d.rule.service)),
            _ => format!("the delivery {}", shown(&self.delivery)),
        }
    }

    /// Whether the value is there, and nobody asked for it back.
    pub(super) fn stands(&self) -> bool {
        self.standing.as_deref() == Some("written") && self.recalled_at.is_none()
    }

    /// Whether it waits for an answer, or for the machine to write it.
    pub(super) fn is_open(&self, now: i64) -> bool {
        let written = self.standing.as_deref().is_some_and(|s| s != "fetched");
        matches!(self.state.as_str(), "pending" | "approved")
            && !written
            && self.failed_at.is_none()
            && now - self.created_at <= kh_lend::ROOT_TTL_MS
    }

    /// The page where the owner has the key's new value delivered, while the service has the old one.
    fn renew_page(&self) -> Option<String> {
        self.changed_key
            .as_ref()
            .map(|k| format!("/keys/{k}/deliveries"))
    }

    fn is_out(&self) -> bool {
        self.standing.as_deref().is_some_and(|s| s != "removed")
    }

    /// Whether the owner can have it removed, or stop it from being fetched.
    fn can_end(&self, now: i64) -> bool {
        let coming = self.state == "approved"
            && self.standing.is_none()
            && self.failed_at.is_none()
            && now - self.created_at <= kh_lend::ROOT_TTL_MS;
        !self.machine_removed && (coming || (self.is_out() && self.recalled_at.is_none()))
    }

    /// Whether a read by something else would be seen now.
    fn recorded(&self, now: i64) -> bool {
        let said = match (&self.recording, self.recording_since, self.recording_said) {
            (Some(state), Some(since), Some(said)) => Some((state.as_str(), since, said)),
            _ => None,
        };
        matches!(
            Recorded::of(said, now),
            Recorded::Yes { .. }
                | Recorded::No {
                    why: Recording::BesideKeyholder,
                    ..
                }
        )
    }

    /// What the owner should know about reads of the value.
    fn reads(&self, now: i64, offset: i32) -> Option<String> {
        if let (Some(at), Some(uid)) = (self.read_at, self.read_by) {
            let first = if self.can_end(now) {
                "Take it back, change"
            } else {
                "Change"
            };
            return Some(format!(
                "Something other than the service read the value, {}, as the account number {uid}. {first} the key, and \
                 look at that machine.",
                fmt::ago(at, now)
            ));
        }
        if self.written_at.is_none() || !self.is_out() || self.machine_removed {
            return None;
        }
        if !self.recorded(now) {
            return Some(
                "Reads aren't watched right now, because recording is stopped there or the machine doesn't answer. \
                 You wouldn't hear if something else read the value.".into(),
            );
        }
        self.unwatched(offset)
    }

    /// When reads weren't watched since the value arrived.
    fn unwatched(&self, offset: i32) -> Option<String> {
        let all: Vec<(i64, i64)> = serde_json::from_str(self.unseen.as_deref()?).ok()?;
        let at = |ms| format!("{} {}", fmt::date(ms, offset), fmt::clock(ms, offset));
        let times: Vec<String> = all
            .iter()
            .take(MOST_TIMES)
            .map(|(from, until)| format!("from {} to {}", at(*from), at(*until)))
            .collect();
        let more = match all.len() - times.len() {
            _ if times.is_empty() => return None,
            0 => String::new(),
            1 => ", and once before".into(),
            n => format!(", and {n} times before"),
        };
        Some(format!(
            "Reads weren't watched {}{more}, because recording was off there. You wouldn't have heard if something else read \
             the value then.",
            times.join(", ")
        ))
    }

    /// What the owner should know before a value goes to a machine that doesn't record.
    pub(super) fn not_recorded(&self, now: i64) -> Option<String> {
        (!self.recorded(now)).then(|| {
            "Recording is stopped on that machine now, or it doesn't answer. Until it works again, you won't hear if something \
             other than the service reads the value.".into()
        })
    }
}

impl Ask {
    /// A waiting request for a delivery, as the lists show it.
    pub fn for_delivery(r: &DeliveryRow, now: i64) -> Self {
        Self {
            href: format!("/deliveries/{}", r.id),
            who: r.identity.clone(),
            what: r.what(),
            verb: "asks for",
            line: format!(
                "Delivery on {}, not to the AI · waiting {}",
                r.machine,
                fmt::duration(((now - r.created_at) / 60_000).max(1) * 60)
            ),
        }
    }
}

impl Decided {
    /// A request for a delivery that was decided, as the list shows it.
    pub fn for_delivery(r: &DeliveryRow, now: i64) -> Self {
        Self {
            href: format!("/deliveries/{}", r.id),
            who: match r.renews {
                Some(_) => "You, after a change".into(),
                None => r.identity.clone(),
            },
            what: format!("{} on {}", r.what(), r.machine),
            state: how(r, now),
            when: fmt::ago(r.decided_at.unwrap_or(r.created_at), now),
        }
    }
}

/// Why it was refused, or removed, in words.
fn rule_words(rule: &str) -> String {
    match rule {
        "taken_back" | "taken back" => "taken back",
        "replaced" => "a newer delivery took its place",
        "expired" => "the approval came too late",
        "gone" => "someone removed a part of it at the machine",
        "moved" => "the file or its folder was moved at the machine",
        "rights_changed" => "someone changed who may read the file at the machine",
        "console" => "removed at the machine",
        "helper_restarted" => "the root helper there restarted before it was done. The AI has to ask again",
        "fetch_failed" => {
            "the machine couldn't fetch the value from the broker. Run “sudo kh-hostd doctor” there. The AI has to ask again"
        }
        "cannot_write" => "the machine couldn't write the value",
        "not_here" => "the machine doesn't have it",
        "rules_changed" => "your rules changed",
        "beside_keyholder" => BESIDE,
        "machine_removed" => "the machine was removed",
        "broker_not_accepted" | "broker_changed" => {
            "the machine doesn't know the broker's address, or another one. If you set or moved it, run “sudo kh-hostd \
             trust broker” there"
        }
        "delivery_not_allowed" => "your rules don't let this AI ask for that",
        "key_gone" => "the key doesn't exist any more",
        "policy_mismatch" => "the machine and Keyholder hold different rules",
        "ai_could_change" => "the AI could change what the service does or where the value goes",
        "service_is_an_ai" => "the service runs as an AI's own account",
        "user_is_shared" => {
            "something else there runs as the same user or group, and could read the value. The machine's journal names it"
        }
        "already_asked" => "it was asked for already and wasn't decided or done yet",
        "group_of_an_ai" => "an AI's account is in one of its groups",
        "reader_is_an_ai" => "an AI's account could read the file",
        "reader_is_root" => "the file's reader is root",
        "reader_is_not_the_service" => "the file's reader isn't the account that the service runs as",
        "no_such_reader" => "the file's reader doesn't exist there",
        "no_such_service" => "there is no such service there",
        "service_changed" | "service_changed_since" => "the service was changed since it was looked at",
        "service_changes_its_user" => "the service starts its program as someone else",
        "service_has_another_name" => "the service has another name there",
        "service_has_another_user" => "a program of the service runs as another account than its settings say",
        "service_has_no_fixed_user" => "the service has no account of its own (DynamicUser)",
        "service_in_a_container" => "the service runs in a container",
        "in_a_lent_folder" => "the file would lie in a folder that is lent to an AI",
        "file_exists" => "there is a file at that place that Keyholder didn't write",
        "credential_exists" => "the service has a credential of that name already",
        "goes_through_a_link" => "the way to the file goes through a link",
        "no_folder" => "the folder for the file doesn't exist",
        "no_systemd" => "the machine doesn't run systemd",
        "systemd_too_old" => "the systemd there is too old for credentials, which need version 247",
        "cannot_look" => "the machine couldn't check it. Its journal says what stood in the way",
        "account_not_ready" => {
            "the AI's account doesn't pass the machine's checks. Run “sudo kh-hostd doctor” there: it says what is wrong"
        }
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

/// Where a request stands, and its value.
pub fn how(r: &DeliveryRow, now: i64) -> String {
    let words = |w: &Option<String>| w.as_deref().map(rule_words).unwrap_or_default();
    match r.standing.as_deref() {
        None => match r.state.as_str() {
            "approved" if r.failed_at.is_some() => {
                format!("never delivered: {}", words(&r.failed_why))
            }
            "approved" if now - r.created_at > kh_lend::ROOT_TTL_MS => {
                "approved, never delivered".into()
            }
            "approved" => "approved, waiting for the machine".into(),
            "refused" => format!("refused: {}", words(&r.refusal_rule)),
            s => state_words(s).into(),
        },
        Some("removed") if r.written_at.is_none() => {
            format!("not delivered: {}", words(&r.removed_why))
        }
        Some("removed") => format!("removed: {}", words(&r.removed_why)),
        _ if r.machine_removed => {
            "the machine was removed, so whether the value is gone isn't known".into()
        }
        Some("fetched") if r.stuck_at.is_some() => {
            "the machine didn't say what it did with the value".into()
        }
        _ if r.stuck_at.is_some() => {
            "not removed yet. The machine's journal says why: journalctl -u kh-hostd".into()
        }
        _ if r.recalled_at.is_some() => "being removed".into(),
        Some("fetched") => "being written".into(),
        _ => format!(
            "delivered {}",
            fmt::ago(r.written_at.unwrap_or(r.created_at), now)
        ),
    }
}

/// A value that isn't gone, as Now, the machine's page and the AI's page show it.
#[derive(Debug)]
pub struct Standing {
    pub id: String,
    pub what: String,
    pub machine: String,
    /// Who asked for it. It doesn't have it.
    pub who: String,
    pub state: String,
    /// The AI's claim, unless the owner asked for it.
    pub why: Option<String>,
    pub note: Option<String>,
    /// The owner has to look at the machine.
    pub needs: bool,
    /// It can still be asked back.
    pub take_back: bool,
    /// Where the key's new value can be delivered, if the service still has the old one.
    pub renew: Option<String>,
}

impl Standing {
    fn new(r: &DeliveryRow, now: i64, offset: i32) -> Self {
        Self {
            id: r.id.clone(),
            what: r.what(),
            machine: r.machine.clone(),
            who: r.identity.clone(),
            state: how(r, now),
            why: r.renews.is_none().then(|| r.reason.clone()),
            note: r.reads(now, offset),
            needs: r.stuck_at.is_some() || r.read_at.is_some(),
            take_back: r.can_end(now),
            renew: r.renew_page(),
        }
    }

    /// The ones that `which` picks.
    pub async fn all(
        pool: &SqlitePool,
        (now, offset): (i64, i32),
        which: impl Fn(&DeliveryRow) -> bool,
    ) -> AppResult<Vec<Self>> {
        let all = standing(pool).await?;
        Ok(all
            .iter()
            .filter(|r| which(r))
            .map(|r| Self::new(r, now, offset))
            .collect())
    }
}

#[derive(Template)]
#[template(path = "delivery.html")]
struct CardPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    who: String,
    machine: String,
    /// `None` once the machine was removed.
    machine_href: Option<String>,
    what: String,
    eyebrow: &'static str,
    asked: String,
    /// Whether an answer can be given now.
    pending: bool,
    outcome: Option<String>,
    /// What the owner should know now that the value is there, or was.
    after: Vec<String>,
    /// Something else read the value.
    read: Option<String>,
    take_back: bool,
    /// Where the key's new value can be delivered, if the service still has the old one.
    renew: Option<String>,
    warnings: Vec<String>,
    facts: Vec<Fact>,
    details: Vec<Fact>,
    /// The AI's claim, unless the owner asked for it.
    reason: Option<String>,
    /// Why it can't be approved now.
    blocked: Option<String>,
}

pub(super) fn warnings(d: &DeliveryDoc) -> Vec<String> {
    let service = shown(&d.rule.service);
    // In the order of decision 0007.
    d.warnings()
        .into_iter()
        .map(|w| match w {
            DeliveryWarning::ServiceCanReveal => format!(
                "An AI that controls what {service} does with its input can make it reveal the value, for example with a \
                 debug page or a log. Approve this for a service that the AI deploys, not for one that it writes."
            ),
            DeliveryWarning::Listens => {
                let ports: Vec<String> = d.service.ports.iter().map(u16::to_string).collect();
                let s = if ports.len() == 1 { "" } else { "s" };
                format!(
                    "The service listens on the port{s} {}, which the AI's account can reach. That is normal, and is why \
                     the point above matters.",
                    ports.join(", ")
                )
            }
            DeliveryWarning::Restarts => "The service restarts when the value arrives.".into(),
        })
        .collect()
}

fn files(files: &[ServiceFile]) -> String {
    let one = |f: &ServiceFile| match f.owner {
        0 => format!("{} (root's)", shown(&f.path)),
        n => format!("{} (belongs to account number {n})", shown(&f.path)),
    };
    files.iter().map(one).collect::<Vec<_>>().join(", ")
}

pub(super) fn facts(r: &DeliveryRow, d: &DeliveryDoc) -> Vec<Fact> {
    let fact = |dt, dd: String, muted: Option<String>| Fact { dt, dd, muted };
    let key = shown(&d.rule.key_name);
    let renamed = match &r.key_now {
        None => Some("This key doesn't exist any more.".to_owned()),
        Some(n) if *n != d.rule.key_name => Some(format!(
            "Its name when you wrote the rule. Now it is {}.",
            shown(n)
        )),
        Some(_) => None,
    };
    let groups: Vec<String> = d.service.groups.iter().map(|g| shown(g)).collect();
    let (place, how) = match &d.rule.to {
        Target::Credential { name } => (
            format!("as its systemd credential {}", shown(name)),
            if d.encrypted {
                "Only this service gets it from systemd. The machine keeps it encrypted with a key of its own."
            } else {
                "Only this service gets it from systemd. The machine keeps it unencrypted, in a folder that only root can enter."
            }
            .to_owned(),
        ),
        Target::File { path, reader } => (
            format!("in the file {}", shown(path)),
            match reader {
                Reader::User(u) => format!("Only root and the user {} can read it.", shown(u)),
                Reader::Group(g) => format!("Root and everyone in the group {} can read it.", shown(g)),
            },
        ),
    };
    let who = format!(
        "It runs as {}{}.",
        shown(&d.service.user),
        match groups[..] {
            [] => String::new(),
            _ => format!(", with the groups {}", groups.join(", ")),
        }
    );
    vec![
        fact("Key", key, renamed),
        fact("Goes to", shown(&d.rule.service), Some(who)),
        fact("It finds it", place, Some(how)),
        fact("It starts", files(&d.service.programs), None),
        fact("Its settings", files(&d.service.unit), None),
        fact(
            "The AI gets",
            "only the place, never the value".into(),
            None,
        ),
        fact(
            "It stays",
            "until you take it back".into(),
            Some("The service needs it for as long as it runs.".into()),
        ),
    ]
}

pub(super) fn details(d: &DeliveryDoc) -> Vec<Fact> {
    let yes = |b: bool| if b { "yes" } else { "no" };
    let ports: Vec<String> = d.service.ports.iter().map(u16::to_string).collect();
    let ports = if ports.is_empty() {
        "none".to_owned()
    } else {
        ports.join(", ")
    };
    let ids = [
        ("Rule", format!("{}, version {}", d.delivery, d.serial)),
        ("Request", d.id.to_string()),
        ("Machine", d.host.to_string()),
        ("AI identity", d.identity.to_string()),
        ("AI's account", format!("{} ({})", shown(&d.account), d.uid)),
        ("Key", d.rule.key.to_string()),
        ("Service's account number", d.service.uid.to_string()),
        ("Restart when it arrives", yes(d.rule.restart).to_owned()),
        ("Kept encrypted", yes(d.encrypted).to_owned()),
        ("Ports it listens on", ports),
        ("Sealed to", d.seal_to.clone()),
        ("One-time number", d.nonce.clone()),
        ("Form", format!("version {}", d.v)),
    ];
    let hashes = d.service.programs.iter().chain(&d.service.unit);
    let hashes = hashes.map(|f| ("SHA-256", format!("{} {}", shown(&f.path), f.sha256)));
    ids.into_iter()
        .chain(hashes)
        .map(|(dt, dd)| Fact {
            dt,
            dd,
            muted: None,
        })
        .collect()
}

/// What the owner should know about the running service.
fn after(r: &DeliveryRow, d: &DeliveryDoc) -> Vec<String> {
    if r.written_at.is_none() {
        return Vec::new();
    }
    if r.recalled_at.is_some() || !r.is_out() {
        return vec![
            "A service that runs still has the value in its memory until it restarts. Change the key where that matters."
                .into(),
        ];
    }
    match (d.rule.restart, r.restarted) {
        (_, Some(true)) => Vec::new(),
        (true, _) => vec![format!(
            "The machine couldn't restart {}. It gets the value once it restarts.",
            shown(&d.rule.service)
        )],
        (false, _) => vec![format!(
            "{} gets the value once it restarts. Your rules don't let Keyholder do that.",
            shown(&d.rule.service)
        )],
    }
}

/// `GET /deliveries/{id}`.
pub async fn card(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = DeliveryId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let r = rows(pool, "WHERE r.id = ?", &id.to_string())
        .await?
        .pop()
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    let doc = r.doc()?;
    if let (Some(_), "pending", Some(d)) = (&r.renews, r.state.as_str(), &doc) {
        // One signature answers it with the others.
        return Ok(see_other(&format!("/keys/{}/deliveries", d.rule.key)));
    }
    let pending = r.state == "pending";
    let blocked = if pending {
        let mut conn = pool.acquire().await?;
        match lending(&app)?.delivery_approvable(&mut conn, id).await {
            Ok(_) => None,
            Err(e) => match root_error(e) {
                AppError::Internal(e) => return Err(AppError::Internal(e)),
                e => Some(e.to_string()),
            },
        }
    } else {
        None
    };
    let clock = fmt::clock(r.created_at, app.cfg.utc_offset_minutes);
    let mut outcome = how(&r, now);
    if let Some(first) = outcome.get(..1).map(str::to_uppercase) {
        outcome.replace_range(..1, &first);
    }
    if let Some(t) = r.removed_at {
        outcome.push_str(&format!(", {}", fmt::ago(t, now)));
    }
    outcome.push('.');
    if r.stuck_at.is_some() && r.is_out() && !r.machine_removed {
        outcome.push_str(&format!(
            " If the machine is on, remove it there: sudo kh-hostd delivery end {id}"
        ));
    }
    let mut notes = doc.as_ref().map(|d| after(&r, d)).unwrap_or_default();
    let mut read = r.reads(now, app.cfg.utc_offset_minutes);
    if r.read_at.is_none() {
        notes.extend(read.take());
    }
    page(&CardPage {
        c: chrome(
            &app,
            match r.renews {
                Some(_) => "A new value delivered".into(),
                None => format!("{} asks for a delivery", r.identity),
            },
            "delivery",
            &s,
        )
        .await?,
        halt: halt_note(&app).await,
        id: r.id.clone(),
        machine_href: (!r.machine_removed).then(|| format!("/machines/{}", r.host_id)),
        what: r.what(),
        eyebrow: if pending {
            "Delivery · waiting for you"
        } else {
            "Delivery"
        },
        asked: if pending {
            let left = r.created_at + kh_lend::ROOT_TTL_MS - now;
            let left = fmt::duration((left / 60_000).max(1) * 60);
            format!("Asked at {clock}. It expires in {left}.")
        } else {
            format!("Asked at {clock}, {}.", fmt::ago(r.created_at, now))
        },
        outcome: (!pending).then_some(outcome),
        after: notes,
        read,
        take_back: r.can_end(now),
        renew: r.renew_page(),
        warnings: match &doc {
            Some(d) if pending => warnings(d).into_iter().chain(r.not_recorded(now)).collect(),
            _ => Vec::new(),
        },
        facts: doc.as_ref().map(|d| facts(&r, d)).unwrap_or_default(),
        details: doc.as_ref().map(details).unwrap_or_default(),
        blocked,
        pending,
        who: r.identity,
        machine: r.machine,
        reason: r.renews.is_none().then_some(r.reason),
    })
}

/// `POST /deliveries/{id}/decline`, a plain form. Declining needs no passkey.
pub async fn decline(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = DeliveryId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .delivery_decline(id, person)
        .await
        .map_err(app_error)?;
    let key: Option<String> = sqlx::query_scalar(
        "SELECT json_extract(delivery_doc, '$.rule.key') FROM delivery_requests
          WHERE id = ? AND renews IS NOT NULL",
    )
    .bind(id.to_string())
    .fetch_optional(app.store.pool())
    .await?;
    Ok(see_other(&match key {
        Some(k) => format!("/keys/{k}/deliveries"),
        None => "/requests".into(),
    }))
}

/// `POST /deliveries/{id}/take-back`, a plain form. No passkey: taking access away is always allowed.
pub async fn take_back(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Form(from): Form<From>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = DeliveryId::parse(&id).map_err(|_| AppError::NotFound)?;
    match lending(&app)?.delivery_take_back(id, person).await {
        // It went by itself meanwhile, which is as good.
        Ok(()) | Err(kh_lend::LendError::NotFound) => Ok(see_other(from.href())),
        Err(e) => Err(app_error(e)),
    }
}
