//! Delivering a key's value to a service: asking, deciding, the one fetch, and following what the machine did. Decision
//! 0007.
//!
//! As with folders, the machine's helper writes the document, checks the owner's signature and does the work. The value
//! goes from the vault through the broker to the helper, sealed. Keyholder makes the token that reads it, and never
//! sees the value.

use kh_core::desk::{Delivery, Secret};
use kh_core::event::Actor;
use kh_core::id::{DeliveryId, HostId, IdentityId, KeyId, LoanId, PersonId, RequestId, UseId};
use kh_core::model::{LoanEnd, Terms};
use kh_core::root::delivery::{
    DELIVERY_APPROVE_ACTION, DELIVERY_RENEW_ACTION, DeliveryDoc, DeliveryError, MAX_RENEWED,
    renewal_list,
};
use kh_core::root::policy::is_account;
use kh_core::root::shown::shown;
use kh_core::text::{AiText, TextField};
use kh_store::rows::NewLoan;
use kh_store::{DELIVERIES_IDENTITY, WriteTx, rows};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use std::collections::BTreeSet;
use std::time::Duration;

use crate::backend::Expose as _;
use crate::error::LendError;
use crate::folder::{Whose, is_rule};
use crate::requests::{decline_brake, flooded};
use crate::root::{ROOT_TTL_MS, RootState, corrupt, newest_section, not_stopped};
use crate::takeback::end_in;
use crate::{
    Backend, FLOOD_PAUSE, Lender, event, find_key, halted_in, hex, identity_row, pause_identity_in,
    ulid,
};

/// How long the token for one delivery lives. It reads once, a moment after it is made.
const TOKEN_SECS: u32 = 120;
/// How long after a delivery should have moved on a machine may stay silent before the owner is told.
const SILENCE_MS: i64 = 5 * 60 * 1000;
/// How often a waiting call looks again by itself, for what wakes nobody.
const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// The reason on the rows that the read needs. The agent's own reason stays with its request.
const READ_REASON: &str = "a delivery to a service, which the owner approved";

/// The reason on a delivery that the owner wants again. No AI wrote it.
const RENEW_REASON: &str =
    "The key's value was changed, and its owner wants the new one delivered.";

/// What a helper sends when an agent asks for a delivery, or when the owner wants one again.
#[derive(Debug, Clone)]
pub struct DeliveryAsk {
    /// The delivery document, byte for byte as the helper wrote it.
    pub delivery_doc: String,
    /// Why, in the agent's words. Not used for one that the owner wants again.
    pub reason: String,
    /// The delivery that this one takes the place of, if the owner asked for that.
    pub renews: Option<DeliveryId>,
}

/// What a helper sends when it refused one itself.
#[derive(Debug, Clone)]
pub struct DeliveryRefusal {
    /// The delivery's id.
    pub id: DeliveryId,
    /// The calling account.
    pub account: String,
    /// The name of the delivery, as the agent wrote it.
    pub delivery: String,
    /// Why the agent asked, in its words.
    pub reason: String,
    /// The rule it broke, such as `agent_can_change_service`.
    pub rule: String,
    /// The delivery that it would have taken the place of, if the owner asked for that.
    pub renews: Option<DeliveryId>,
}

/// Where a value stands on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingState {
    /// The machine asked for the value and is writing it.
    Fetched,
    /// The service can read it.
    Written,
    /// It is gone from the machine, or never got there.
    Removed,
}

impl StandingState {
    const ALL: [Self; 3] = [Self::Fetched, Self::Written, Self::Removed];

    /// Its stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fetched => "fetched",
            Self::Written => "written",
            Self::Removed => "removed",
        }
    }
}

/// A delivery that the machine fetched, as it reported it.
#[derive(Debug, Clone)]
pub struct Standing {
    /// Where it stands.
    pub state: StandingState,
    /// When it was written, in Unix milliseconds.
    pub written_ms: Option<i64>,
    /// Someone wants it gone.
    pub recalled: bool,
    /// The machine couldn't remove it, or didn't say what it did.
    pub stuck: bool,
    /// Why it was removed, as a rule's name.
    pub removed_why: Option<String>,
}

/// A request for a delivery, and what the machine did with it.
#[derive(Debug, Clone)]
pub struct DeliveryView {
    /// Its id.
    pub id: DeliveryId,
    /// The machine.
    pub host: HostId,
    /// Whose request.
    pub identity: IdentityId,
    /// The account there.
    pub account: String,
    /// The rule's name.
    pub delivery: String,
    /// The document, unless the helper refused before writing one.
    pub delivery_doc: Option<String>,
    /// Why, in the agent's words.
    pub reason: String,
    /// Where the request stands.
    pub state: RootState,
    /// When it was made, in Unix milliseconds.
    pub created_ms: i64,
    /// Who approved or declined it.
    pub decided_by: Option<PersonId>,
    /// The signed proof, once approved.
    pub proof_id: Option<String>,
    /// Why the machine never fetched it, though it was approved.
    pub failed_why: Option<String>,
    /// What came of it, once the machine fetched it.
    pub standing: Option<Standing>,
    /// The delivery that it takes the place of. The owner asked for this one, not the AI.
    pub renews: Option<DeliveryId>,
}

/// What a machine has to do about a request or a delivery now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOrder {
    /// Nothing: nobody decided yet, or everything is halted for now.
    Wait,
    /// Check the owner's signature, then fetch the value and write it.
    Fetch,
    /// Nothing: it stands.
    Keep,
    /// Leave it, and write a document for a new one in its place.
    Renew,
    /// Remove it, or forget the request.
    Remove,
}

impl DeliveryOrder {
    /// Its stable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Fetch => "fetch",
            Self::Keep => "keep",
            Self::Renew => "renew",
            Self::Remove => "remove",
        }
    }
}

/// What a machine did with a delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryReport {
    /// The service can read the value.
    Written {
        /// The service was restarted, so it has the value now.
        restarted: bool,
    },
    /// Someone other than the service read the stored value.
    ReadByOther {
        /// The reader's uid.
        uid: u32,
    },
    /// The value couldn't be removed yet. The machine goes on trying.
    Stuck,
    /// It is gone, or never got there.
    Removed {
        /// Why, as a rule's name.
        why: String,
    },
}

const SELECT: &str = "SELECT r.id, r.host_id, r.identity_id, r.account, r.delivery, r.delivery_doc, r.reason, r.state,
        r.created_at, r.decided_by, r.proof_id, r.failed_why, r.renews,
        d.state AS standing, d.written_at, d.recalled_at, d.stuck_at, d.removed_why
   FROM delivery_requests r LEFT JOIN deliveries d ON d.request_id = r.id";
/// Neither decided against nor over.
const LIVE: &str = "(r.state = 'pending' OR (r.state = 'approved' AND r.failed_at IS NULL))
    AND (d.state IS NULL OR d.state <> 'removed')";

fn view(r: &SqliteRow) -> Result<DeliveryView, LendError> {
    let text = |c: &str| r.try_get::<String, _>(c);
    let standing = match r.try_get::<Option<String>, _>("standing")? {
        None => None,
        Some(s) => Some(Standing {
            state: StandingState::ALL
                .into_iter()
                .find(|v| v.as_str() == s)
                .ok_or_else(|| corrupt("delivery state"))?,
            written_ms: r.try_get("written_at")?,
            recalled: r.try_get::<Option<i64>, _>("recalled_at")?.is_some(),
            stuck: r.try_get::<Option<i64>, _>("stuck_at")?.is_some(),
            removed_why: r.try_get("removed_why")?,
        }),
    };
    let by: Option<String> = r.try_get("decided_by")?;
    Ok(DeliveryView {
        id: DeliveryId::parse(&text("id")?).map_err(|_| corrupt("delivery id"))?,
        host: HostId::parse(&text("host_id")?).map_err(|_| corrupt("host id"))?,
        identity: IdentityId::parse(&text("identity_id")?).map_err(|_| corrupt("identity id"))?,
        account: text("account")?,
        delivery: text("delivery")?,
        delivery_doc: r.try_get("delivery_doc")?,
        reason: text("reason")?,
        state: RootState::parse(&text("state")?)
            .ok_or_else(|| corrupt("delivery request state"))?,
        created_ms: r.try_get("created_at")?,
        decided_by: by
            .map(|p| PersonId::parse(&p).map_err(|_| corrupt("person id")))
            .transpose()?,
        proof_id: r.try_get("proof_id")?,
        failed_why: r.try_get("failed_why")?,
        standing,
        renews: r
            .try_get::<Option<String>, _>("renews")?
            .map(|id| DeliveryId::parse(&id).map_err(|_| corrupt("delivery id")))
            .transpose()?,
    })
}

/// One request for a delivery.
///
/// # Errors
///
/// A database error.
pub async fn delivery_request(
    conn: &mut SqliteConnection,
    id: DeliveryId,
) -> Result<Option<DeliveryView>, LendError> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE r.id = ?")))
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(view).transpose()
}

/// Every request that waits and every delivery that stands, the oldest first. With neither, all of them.
///
/// # Errors
///
/// A database error.
pub async fn live_deliveries(
    conn: &mut SqliteConnection,
    identity: Option<IdentityId>,
    host: Option<HostId>,
) -> Result<Vec<DeliveryView>, LendError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE {LIVE} AND (?1 IS NULL OR r.identity_id = ?1) AND (?2 IS NULL OR r.host_id = ?2)
          ORDER BY r.created_at, r.id"
    )))
    .bind(identity.map(|i| i.to_string()))
    .bind(host.map(|h| h.to_string()))
    .fetch_all(conn)
    .await?;
    rows.iter().map(view).collect()
}

/// What is delivered of a key and stands, but from before its value was changed last. The oldest first, and only as many as
/// one signature can approve.
///
/// # Errors
///
/// A database error.
pub async fn outdated_deliveries(
    conn: &mut SqliteConnection,
    key: KeyId,
) -> Result<Vec<DeliveryView>, LendError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} JOIN keys k ON k.id = json_extract(r.delivery_doc, '$.rule.key')
                  JOIN hosts h ON h.id = r.host_id
          WHERE k.id = ?1 AND d.state = 'written' AND d.recalled_at IS NULL AND d.fetched_at <= k.rotated_at
            AND h.removed_at IS NULL
          ORDER BY r.created_at, r.id LIMIT ?2"
    )))
    .bind(key.to_string())
    .bind(i64::try_from(MAX_RENEWED).unwrap_or(0))
    .fetch_all(conn)
    .await?;
    rows.iter().map(view).collect()
}

/// The deliveries on this machine that the owner wants again, and that it hasn't asked for since.
async fn to_renew(
    conn: &mut SqliteConnection,
    host: HostId,
    now: i64,
) -> Result<Vec<String>, LendError> {
    let ids = sqlx::query_scalar(
        "SELECT d.request_id FROM deliveries d JOIN delivery_requests r ON r.id = d.request_id
          WHERE r.host_id = ?1 AND d.state = 'written' AND d.recalled_at IS NULL AND d.renew_at > ?2
            AND NOT EXISTS (SELECT 1 FROM delivery_requests n WHERE n.renews = r.id AND n.created_at >= d.renew_at)",
    )
    // A machine that was off that long doesn't come up with it when nobody expects it any more.
    .bind(host.to_string())
    .bind(now - ROOT_TTL_MS)
    .fetch_all(conn)
    .await?;
    Ok(ids)
}

/// Makes sure that one that isn't over ends, and with it the new one that was on its way to take its place.
async fn stop(
    tx: &mut WriteTx,
    id: DeliveryId,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    for new in coming_after(tx.conn(), id).await? {
        stop_one(tx, &new, by, why, now).await?;
    }
    // Looked up here, because it may have ended with the one that it was to replace.
    match delivery_request(tx.conn(), id).await? {
        Some(r) => stop_one(tx, &r, by, why, now).await,
        None => Ok(()),
    }
}

/// The new deliveries that aren't written yet and would take this one's place.
async fn coming_after(
    conn: &mut SqliteConnection,
    old: DeliveryId,
) -> Result<Vec<DeliveryView>, LendError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT} WHERE r.renews = ?1 AND r.state IN ('pending', 'approved') AND r.failed_at IS NULL
            AND coalesce(d.state, 'fetched') = 'fetched'"
    )))
    .bind(old.to_string())
    .fetch_all(conn)
    .await?;
    rows.iter().map(view).collect()
}

/// What waits is given up, what was approved is never fetched, and the machine is told to remove the rest.
async fn stop_one(
    tx: &mut WriteTx,
    r: &DeliveryView,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    let id = r.id.to_string();
    let (sql, kind) = match (r.state, &r.standing) {
        (RootState::Pending, _) => (
            "UPDATE delivery_requests SET state = 'expired', decided_at = max(created_at, ?2) WHERE id = ?1 AND ?3 <> ''",
            "delivery.expired",
        ),
        (RootState::Approved, None) if r.failed_why.is_none() => (
            "UPDATE delivery_requests SET failed_at = ?2, failed_why = ?3 WHERE id = ?1",
            "delivery.recalled",
        ),
        (_, Some(s)) if s.state != StandingState::Removed && !s.recalled => (
            "UPDATE deliveries SET recalled_at = ?2, recalled_why = ?3 WHERE request_id = ?1",
            "delivery.recalled",
        ),
        _ => return Ok(()),
    };
    sqlx::query(sql)
        .bind(&id)
        .bind(now)
        .bind(why)
        .execute(tx.conn())
        .await?;
    tx.append_event(event(kind, by).subject(&id).with("why", why))
        .await?;
    Ok(())
}

/// The same for everyone it is about. The machines hear of it on their waiting call.
pub(crate) async fn recall_deliveries(
    tx: &mut WriteTx,
    whose: Whose,
    by: Actor,
    why: &str,
    now: i64,
) -> Result<(), LendError> {
    for r in live_deliveries(tx.conn(), whose.identity, whose.host).await? {
        stop(tx, r.id, by, why, now).await?;
    }
    Ok(())
}

async fn pending(conn: &mut SqliteConnection, id: DeliveryId) -> Result<DeliveryView, LendError> {
    let r = delivery_request(conn, id)
        .await?
        .ok_or(LendError::NotFound)?;
    if r.state != RootState::Pending {
        return Err(LendError::RequestDecided);
    }
    Ok(r)
}

/// The document of a request, if the newest rules still allow it.
async fn allowed_doc(
    conn: &mut SqliteConnection,
    r: &DeliveryView,
) -> Result<DeliveryDoc, LendError> {
    let doc = r
        .delivery_doc
        .as_deref()
        .and_then(|t| DeliveryDoc::parse(t).ok())
        .ok_or_else(|| corrupt("delivery document"))?;
    let section = newest_section(conn, r.host).await?;
    if section.serial != doc.serial || doc.check(&section).is_err() {
        return Err(LendError::TermsChanged);
    }
    Ok(doc)
}

/// Whether the vault has a value under this key that may be delivered, and why not.
async fn key_ready(
    conn: &mut SqliteConnection,
    key: KeyId,
) -> Result<Option<(&'static str, &'static str)>, LendError> {
    Ok(match find_key(conn, &key.to_string()).await? {
        // One answer for both: which keys are decoys is nobody's business.
        None => Some((
            "key_gone",
            "the key of that delivery doesn't exist any more",
        )),
        Some(k) if k.facts.canary => Some((
            "key_gone",
            "the key of that delivery doesn't exist any more",
        )),
        Some(_) => None,
    })
}

struct NewDelivery<'a> {
    id: DeliveryId,
    host: HostId,
    identity: IdentityId,
    account: &'a str,
    delivery: String,
    delivery_doc: Option<&'a str>,
    reason: AiText,
    /// The rule it broke and the words for the agent.
    refused: Option<(String, String)>,
    renews: Option<DeliveryId>,
}

/// The reason to keep with a request.
fn reason(text: &str, renews: Option<DeliveryId>) -> Result<AiText, LendError> {
    let text = if renews.is_some() { RENEW_REASON } else { text };
    Ok(AiText::new(TextField::Reason, text)?)
}

impl<B: Backend> Lender<B> {
    /// Takes a request from a machine's helper. The caller has checked the machine's token, so `host` is certain;
    /// everything else is only as true as that machine is.
    ///
    /// # Errors
    ///
    /// [`LendError::RootRefused`] when the rules refuse it; [`LendError::IdentityPaused`]; [`LendError::Halted`]; text
    /// and input errors.
    pub async fn delivery_ask(
        &self,
        host: HostId,
        ask: DeliveryAsk,
    ) -> Result<DeliveryView, LendError> {
        const FORM: LendError =
            LendError::BadInput("the delivery document is not in the expected form");
        let doc = DeliveryDoc::parse(&ask.delivery_doc).map_err(|_| FORM)?;
        if doc.host != host {
            return Err(LendError::BadInput(
                "the delivery document is for another machine",
            ));
        }
        let reason = reason(&ask.reason, ask.renews)?;
        let mut tx = self.store().begin_write().await?;
        let section = newest_section(tx.conn(), host).await?;
        let verdict = if doc.serial == section.serial {
            doc.check(&section)
        } else {
            Err(DeliveryError::Mismatch)
        };
        if verdict == Err(DeliveryError::Form) {
            return Err(FORM);
        }
        let mut refused = verdict.err().map(|e| (e.rule().to_owned(), e.to_string()));
        if refused.is_none() {
            // A second one while the first may still arrive would leave it open which of the two stands.
            let going = live_deliveries(tx.conn(), None, Some(host))
                .await?
                .iter()
                .any(|r| {
                    let written = r.standing.as_ref().is_some_and(|s| s.written_ms.is_some());
                    r.delivery == doc.delivery && !written
                });
            let no = if going {
                Some((
                    "already_asked",
                    "that delivery was asked for already and isn't decided or done yet",
                ))
            } else {
                key_ready(tx.conn(), doc.rule.key).await?
            };
            refused = no.map(|(rule, why)| (rule.to_owned(), why.to_owned()));
        }
        let row = NewDelivery {
            id: doc.id,
            host,
            identity: doc.identity,
            account: &doc.account,
            delivery: doc.delivery.clone(),
            delivery_doc: Some(&ask.delivery_doc),
            reason,
            refused,
            renews: ask.renews,
        };
        self.store_delivery(tx, row).await
    }

    /// Records a request that the helper refused before it could write a document, so the owner sees it and the
    /// brakes count it. Always answers with an error, for the agent.
    ///
    /// # Errors
    ///
    /// As [`Lender::delivery_ask`].
    pub async fn delivery_refused(
        &self,
        host: HostId,
        r: DeliveryRefusal,
    ) -> Result<DeliveryView, LendError> {
        if !is_rule(&r.rule) {
            return Err(LendError::BadInput("that is not a rule"));
        }
        let delivery: String = shown(&r.delivery).chars().take(64).collect();
        if delivery.is_empty() || !is_account(&r.account) {
            return Err(LendError::BadInput("the account or name is not valid"));
        }
        let reason = reason(&r.reason, r.renews)?;
        let mut tx = self.store().begin_write().await?;
        let identity = newest_section(tx.conn(), host)
            .await?
            .accounts
            .get(&r.account)
            .map(|g| g.identity)
            .ok_or(LendError::NotFound)?;
        let row = NewDelivery {
            id: r.id,
            host,
            identity,
            account: &r.account,
            delivery,
            delivery_doc: None,
            reason,
            refused: Some((r.rule, "the machine's helper refused this".into())),
            renews: r.renews,
        };
        self.store_delivery(tx, row).await
    }

    async fn store_delivery(
        &self,
        mut tx: WriteTx,
        row: NewDelivery<'_>,
    ) -> Result<DeliveryView, LendError> {
        let now = self.now();
        // A machine speaks only for the identities the owner gave it. Otherwise one hacked machine could get any
        // identity paused. Nothing is stored, so nothing is counted.
        let theirs = newest_section(tx.conn(), row.host)
            .await?
            .accounts
            .get(row.account)
            .is_some_and(|g| g.identity == row.identity);
        if !theirs {
            return Err(LendError::RootRefused {
                rule: DeliveryError::NotAllowed.rule().to_owned(),
                why: DeliveryError::NotAllowed.to_string(),
                request: None,
            });
        }
        let who = identity_row(tx.conn(), row.identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(tx.conn()).await?;
        if delivery_request(tx.conn(), row.id).await?.is_some() {
            return Err(LendError::BadInput("that delivery was already asked for"));
        }
        let host = row.host;
        if let Some(old) = row.renews
            && !to_renew(tx.conn(), host, now)
                .await?
                .contains(&old.to_string())
        {
            return Err(LendError::BadInput(
                "nobody asked for that delivery to be made again",
            ));
        }
        // The owner asked for it, so it says nothing about the AI.
        let flood = row.renews.is_none()
            && flooded(tx.conn(), row.identity, who.brake_from, self.config(), now).await?;
        let refused = row.refused.or_else(|| {
            flood.then(|| {
                (
                    "flood_brake".to_owned(),
                    "too many requests in a short time".to_owned(),
                )
            })
        });
        let rule = refused.as_ref().map(|(r, _)| r.as_str());
        sqlx::query(
            "INSERT INTO delivery_requests
               (id, host_id, identity_id, account, delivery, delivery_doc, reason, state, created_at, decided_at,
                refusal_rule, renews)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(row.id.to_string())
        .bind(row.host.to_string())
        .bind(row.identity.to_string())
        .bind(row.account)
        .bind(&row.delivery)
        .bind(row.delivery_doc)
        .bind(row.reason.as_str())
        .bind(if rule.is_some() { "refused" } else { "pending" })
        .bind(now)
        .bind(rule.map(|_| now))
        .bind(rule)
        .bind(row.renews.map(|id| id.to_string()))
        .execute(tx.conn())
        .await?;
        let kind = if rule.is_some() {
            "delivery.refused"
        } else {
            "delivery.requested"
        };
        let by = match row.renews {
            Some(_) => Actor::System,
            None => Actor::Identity(row.identity),
        };
        let mut ev = event(kind, by)
            .subject(row.id)
            .with("host", row.host.to_string())
            .with("account", row.account)
            .with("delivery", row.delivery.as_str());
        if let Some(doc) = row.delivery_doc {
            ev = ev.with("delivery_sha256", hex(&Sha256::digest(doc.as_bytes())));
        }
        if let Some(r) = rule {
            ev = ev.with("rule", r);
        }
        if let Some(old) = row.renews {
            ev = ev.with("renews", old.to_string());
        }
        tx.append_event(ev).await?;
        if flood {
            pause_identity_in(&mut tx, row.identity, Actor::System, FLOOD_PAUSE, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        if flood {
            return Err(LendError::IdentityPaused {
                at_ms: now,
                reason: FLOOD_PAUSE.into(),
            });
        }
        if let Some((rule, why)) = refused {
            return Err(LendError::RootRefused {
                rule,
                why,
                request: None,
            });
        }
        Ok(self.delivery_order(row.host, row.id).await?.0)
    }

    /// The request as it stands, and what the machine has to do now.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another machine's request or none.
    pub async fn delivery_order(
        &self,
        host: HostId,
        id: DeliveryId,
    ) -> Result<(DeliveryView, DeliveryOrder), LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let r = delivery_request(&mut conn, id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        let order = match (&r.standing, r.state) {
            (Some(s), _) if s.recalled || s.state == StandingState::Removed => {
                DeliveryOrder::Remove
            }
            (Some(_), _) => DeliveryOrder::Keep,
            (None, RootState::Pending) => DeliveryOrder::Wait,
            (None, RootState::Approved)
                if r.failed_why.is_none() && self.now() - r.created_ms <= ROOT_TTL_MS =>
            {
                match not_stopped(&mut conn).await {
                    Ok(()) => DeliveryOrder::Fetch,
                    Err(LendError::Halted(_)) => DeliveryOrder::Wait,
                    Err(e) => return Err(e),
                }
            }
            _ => DeliveryOrder::Remove,
        };
        Ok((r, order))
    }

    /// Waits up to `wait`, 30 seconds at most, for an order other than [`DeliveryOrder::Wait`].
    ///
    /// # Errors
    ///
    /// As [`Lender::delivery_order`].
    pub async fn delivery_wait(
        &self,
        host: HostId,
        id: DeliveryId,
        wait: Duration,
    ) -> Result<(DeliveryView, DeliveryOrder), LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.delivery_order(host, id).await?;
            let now = tokio::time::Instant::now();
            if r.1 != DeliveryOrder::Wait || now >= deadline {
                return Ok(r);
            }
            // A halt wakes nobody, so look again now and then.
            let _ = tokio::time::timeout_at(deadline.min(now + LOOK_AGAIN), notified).await;
        }
    }

    /// Every delivery on this machine that the machine fetched and hasn't removed, and what to do with it. Waits up to
    /// `wait`, 30 seconds at most, until there is one to remove or to make again. One that isn't in the answer is over.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn delivery_work(
        &self,
        host: HostId,
        wait: Duration,
    ) -> Result<Vec<(DeliveryId, DeliveryOrder)>, LendError> {
        let deadline = tokio::time::Instant::now() + wait.min(Duration::from_secs(30));
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut conn = self.store().pool().acquire().await?;
            let live = live_deliveries(&mut conn, None, Some(host)).await?;
            let again = to_renew(&mut conn, host, self.now()).await?;
            drop(conn);
            let work: Vec<_> = live
                .iter()
                .filter_map(|r| {
                    let order = if r.standing.as_ref()?.recalled {
                        DeliveryOrder::Remove
                    } else if again.contains(&r.id.to_string()) {
                        DeliveryOrder::Renew
                    } else {
                        DeliveryOrder::Keep
                    };
                    Some((r.id, order))
                })
                .collect();
            let quiet = work.iter().all(|(_, o)| *o == DeliveryOrder::Keep);
            if !quiet || tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Ok(work);
            }
        }
    }

    /// The agent gave up waiting. Works while paused or shut down.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn delivery_cancel(&self, host: HostId, id: DeliveryId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        if r.host != host {
            return Err(LendError::NotFound);
        }
        decide(&mut tx, id, "cancelled", None, None, self.now()).await?;
        tx.append_event(event("delivery.cancelled", Actor::Identity(r.identity)).subject(id))
            .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// A person says no. Needs no step-up. Counts towards the decline brake, together with other requests.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn delivery_decline(&self, id: DeliveryId, by: PersonId) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = pending(tx.conn(), id).await?;
        decide(&mut tx, id, "declined", Some(by), None, now).await?;
        tx.append_event(
            event("delivery.declined", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string()),
        )
        .await?;
        let who = identity_row(tx.conn(), r.identity).await?;
        if r.renews.is_none()
            && decline_brake(tx.conn(), r.identity, who.brake_from, self.config()).await?
        {
            let why = crate::DECLINE_PAUSE;
            pause_identity_in(&mut tx, r.identity, Actor::System, why, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// A person wants a delivered value gone from the machine. Needs no step-up.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when there is nothing to remove.
    pub async fn delivery_take_back(&self, id: DeliveryId, by: PersonId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        let r = delivery_request(tx.conn(), id)
            .await?
            .filter(|r| {
                r.state == RootState::Approved
                    && r.failed_why.is_none()
                    && r.standing
                        .as_ref()
                        .is_none_or(|s| s.state != StandingState::Removed && !s.recalled)
            })
            .ok_or(LendError::NotFound)?;
        stop(&mut tx, r.id, Actor::Person(by), "taken back", self.now()).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }

    /// What a person is about to approve: the request, if it can be approved now. The step-up builds its terms from
    /// this, and checks it again when the signature arrives.
    ///
    /// # Errors
    ///
    /// [`LendError::RequestDecided`] when it was decided or is over 15 minutes old; [`LendError::IdentityPaused`];
    /// [`LendError::Halted`]; [`LendError::TermsChanged`] when a newer policy was signed since, or the key is gone.
    pub async fn delivery_approvable(
        &self,
        conn: &mut SqliteConnection,
        id: DeliveryId,
    ) -> Result<(DeliveryView, DeliveryDoc), LendError> {
        let r = pending(conn, id).await?;
        if self.now() - r.created_ms >= ROOT_TTL_MS {
            return Err(LendError::RequestDecided);
        }
        if let Some(p) = identity_row(conn, r.identity).await?.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        not_stopped(conn).await?;
        let doc = allowed_doc(conn, &r).await?;
        if key_ready(conn, doc.rule.key).await?.is_some() {
            return Err(LendError::TermsChanged);
        }
        Ok((r, doc))
    }

    /// A person wants the new value of a key delivered wherever the old one is. The machines hear of it on their waiting
    /// call, look at the service again and write a new document each, which waits for a signature. Returns how many were
    /// asked for. Needs no step-up, since nothing is delivered yet.
    ///
    /// # Errors
    ///
    /// [`LendError::Halted`].
    pub async fn delivery_renew_ask(&self, key: KeyId, by: PersonId) -> Result<usize, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        not_stopped(tx.conn()).await?;
        let mut asked = 0;
        for r in outdated_deliveries(tx.conn(), key).await? {
            // One that waits for an answer, or is on its way, would only be refused as asked for already.
            let done = sqlx::query(
                "UPDATE deliveries SET renew_at = max(?2, written_at) WHERE request_id = ?1
                    AND NOT EXISTS (SELECT 1 FROM delivery_requests n
                                     WHERE n.renews = ?1 AND n.created_at > ?3 AND (n.state = 'pending'
                                        OR (n.state = 'approved' AND n.failed_at IS NULL)))",
            )
            .bind(r.id.to_string())
            .bind(now)
            .bind(now - ROOT_TTL_MS)
            .execute(tx.conn())
            .await?;
            if done.rows_affected() > 0 {
                asked += 1;
                tx.append_event(
                    event("delivery.renew_asked", Actor::Person(by))
                        .subject(r.id)
                        .with("key", key.to_string()),
                )
                .await?;
            }
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(asked)
    }

    /// What a person is about to approve with one signature: the documents of these requests, which are all for the new
    /// value of this key. Any that can't be approved now stops all of them, since the person saw them together.
    ///
    /// # Errors
    ///
    /// As [`Lender::delivery_approvable`], and [`LendError::NotFound`] for one that isn't such a request.
    pub async fn delivery_renewable(
        &self,
        conn: &mut SqliteConnection,
        key: KeyId,
        ids: &BTreeSet<DeliveryId>,
    ) -> Result<Vec<(DeliveryView, DeliveryDoc)>, LendError> {
        if ids.is_empty() || ids.len() > MAX_RENEWED {
            return Err(LendError::NotFound);
        }
        let mut all = Vec::new();
        for id in ids {
            let (r, doc) = self.delivery_approvable(conn, *id).await?;
            if r.renews.is_none() || doc.rule.key != key {
                return Err(LendError::NotFound);
            }
            all.push((r, doc));
        }
        Ok(all)
    }

    /// Approves these deliveries of a key's new value inside the step-up's transaction. Call [`Lender::root_decided`] once
    /// it is committed.
    ///
    /// # Errors
    ///
    /// As [`Lender::delivery_renewable`], and [`LendError::TermsChanged`] if the proof is not for exactly these.
    pub async fn delivery_renew_in(
        &self,
        tx: &mut WriteTx,
        key: KeyId,
        ids: &BTreeSet<DeliveryId>,
        by: PersonId,
        proof_id: &str,
    ) -> Result<(), LendError> {
        let all = self.delivery_renewable(tx.conn(), key, ids).await?;
        let texts: Vec<String> = all.iter().map(|(_, d)| d.text()).collect();
        let list = renewal_list(texts.iter().map(String::as_str));
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM step_up_proofs p, json_each(p.terms_text) t
              WHERE p.id = ? AND p.action = ? AND p.subject = ? AND p.person_id = ?
                AND json_extract(t.value, '$[0]') = 'deliveries' AND json_extract(t.value, '$[1]') = ?)",
        )
        .bind(proof_id)
        .bind(DELIVERY_RENEW_ACTION)
        .bind(key.to_string())
        .bind(by.to_string())
        .bind(&list)
        .fetch_one(tx.conn())
        .await?;
        if !proven {
            return Err(LendError::TermsChanged);
        }
        for (n, (r, _)) in all.iter().enumerate() {
            // Each request has a proof of its own. After the first they are copies, which verify like it.
            let own = if n == 0 {
                proof_id.to_owned()
            } else {
                format!("{proof_id}-{n}")
            };
            if n > 0 {
                sqlx::query(
                    "INSERT INTO step_up_proofs
                       (id, person_id, passkey_id, credential_json, action, subject, terms_text, terms_hash, nonce,
                        assertion_json, assertion_hash, user_verified, uv_required, created_at)
                     SELECT ?1, person_id, passkey_id, credential_json, action, subject, terms_text, terms_hash, nonce,
                            assertion_json, assertion_hash, user_verified, uv_required, created_at
                       FROM step_up_proofs WHERE id = ?2",
                )
                .bind(&own)
                .bind(proof_id)
                .execute(tx.conn())
                .await?;
            }
            decide(tx, r.id, "approved", Some(by), Some(&own), self.now()).await?;
            tx.append_event(
                event("delivery.approved", Actor::Person(by))
                    .subject(r.id)
                    .with("identity", r.identity.to_string())
                    .with("key", key.to_string())
                    .with("proof", own.as_str()),
            )
            .await?;
        }
        Ok(())
    }

    /// Approves a delivery inside the step-up's transaction. Call [`Lender::root_decided`] once it is committed.
    ///
    /// # Errors
    ///
    /// As [`Lender::delivery_approvable`], and [`LendError::TermsChanged`] if the proof is not for this request.
    pub async fn delivery_approve_in(
        &self,
        tx: &mut WriteTx,
        id: DeliveryId,
        by: PersonId,
        proof_id: &str,
    ) -> Result<(), LendError> {
        let (r, doc) = self.delivery_approvable(tx.conn(), id).await?;
        if r.renews.is_some() {
            // Its card is the one for all of them.
            return Err(LendError::NotFound);
        }
        let proven: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM step_up_proofs WHERE id = ? AND action = ? AND subject = ? AND person_id = ?)",
        )
        .bind(proof_id)
        .bind(DELIVERY_APPROVE_ACTION)
        .bind(id.to_string())
        .bind(by.to_string())
        .fetch_one(tx.conn())
        .await?;
        if !proven {
            return Err(LendError::TermsChanged);
        }
        decide(tx, id, "approved", Some(by), Some(proof_id), self.now()).await?;
        tx.append_event(
            event("delivery.approved", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string())
                .with("key", doc.rule.key.to_string())
                .with("proof", proof_id),
        )
        .await?;
        Ok(())
    }

    /// What the broker needs to read the value of an approved delivery and seal it for the machine. It answers once: the
    /// delivery counts as fetched before a token is made, whatever happens then.
    ///
    /// The read is an ordinary loan for one use and two minutes, held by [`DELIVERIES_IDENTITY`].
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another machine's delivery or none; [`LendError::RequestDecided`] when it isn't
    /// approved, is over 15 minutes old or was fetched before; [`LendError::IdentityPaused`]; [`LendError::Halted`];
    /// [`LendError::TermsChanged`]; [`LendError::Vault`], after which it counts as fetched.
    pub async fn delivery_fetch(
        &self,
        host: HostId,
        id: DeliveryId,
    ) -> Result<Delivery, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = delivery_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host)
            .ok_or(LendError::NotFound)?;
        let (RootState::Approved, Some(by)) = (r.state, r.decided_by) else {
            return Err(LendError::RequestDecided);
        };
        if r.standing.is_some() || r.failed_why.is_some() || now - r.created_ms > ROOT_TTL_MS {
            return Err(LendError::RequestDecided);
        }
        if let Some(p) = identity_row(tx.conn(), r.identity).await?.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        if let Some(h) = halted_in(tx.conn(), self.backend().state(), now).await? {
            return Err(LendError::Halted(h));
        }
        let doc = allowed_doc(tx.conn(), &r).await?;
        let key = find_key(tx.conn(), &doc.rule.key.to_string())
            .await?
            .ok_or(LendError::TermsChanged)?
            .facts;
        if key.canary {
            return Err(LendError::TermsChanged);
        }

        sqlx::query("INSERT INTO deliveries (request_id, fetched_at) VALUES (?, ?)")
            .bind(id.to_string())
            .bind(now)
            .execute(tx.conn())
            .await?;
        let loan = add_loan(&mut tx, &r, &key, by, now).await?;
        tx.append_event(
            event("delivery.fetched", Actor::System)
                .subject(id)
                .with("host", host.to_string())
                .with("key", key.id.to_string())
                .with("loan", loan.to_string()),
        )
        .await?;
        tx.commit().await?;

        self.issue(loan, None).await?;
        let use_id = UseId::from_ulid(ulid(now));
        let token = match self.spend(loan, use_id).await {
            Ok(t) => t,
            Err(e) => {
                self.drop_loan(loan).await?;
                return Err(e);
            }
        };
        Ok(Delivery {
            use_id,
            key: key.id,
            kind: key.kind,
            loan_token: token,
            document: doc.text(),
        })
    }

    /// Records the one use of a delivery's loan, and only then takes its token out.
    async fn spend(&self, loan: LoanId, use_id: UseId) -> Result<Secret, LendError> {
        let mut tx = self.store().begin_write().await?;
        let reason = AiText::new(TextField::Reason, READ_REASON)?;
        rows::record_use(tx.conn(), use_id, loan, 1, &reason, None, self.now()).await?;
        let accessor: Option<String> =
            sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
                .bind(loan.to_string())
                .fetch_one(tx.conn())
                .await?;
        tx.commit().await?;
        let token = self
            .backend()
            .load_token(loan, &accessor.ok_or(LendError::LoanNotUsable)?)
            .map_err(LendError::Vault)?;
        // Nothing asks for it a second time.
        let _ = self.backend().delete_token(loan);
        Ok(Secret::new(token.expose().to_owned()))
    }

    async fn drop_loan(&self, loan: LoanId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        end_in(&mut tx, loan, LoanEnd::TakenBack, Actor::System, self.now()).await?;
        tx.commit().await?;
        let _ = self.backend().delete_token(loan);
        self.drain_revocations().await?;
        Ok(())
    }

    /// Records what a machine did with a delivery. Works while paused or shut down. Sending the same report twice is
    /// fine. Returns whether the owner should hear of it.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] when `host` has no such approved request; [`LendError::RequestDecided`] when it is over;
    /// [`LendError::BadInput`].
    pub async fn delivery_report(
        &self,
        host: HostId,
        id: DeliveryId,
        report: DeliveryReport,
    ) -> Result<bool, LendError> {
        if let DeliveryReport::Removed { why } = &report
            && !is_rule(why)
        {
            return Err(LendError::BadInput("that is not a reason"));
        }
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = delivery_request(tx.conn(), id)
            .await?
            .filter(|r| r.host == host && r.state == RootState::Approved)
            .ok_or(LendError::NotFound)?;
        let removed = matches!(report, DeliveryReport::Removed { .. });
        if r.failed_why.is_some()
            || r.standing
                .as_ref()
                .is_some_and(|s| s.state == StandingState::Removed)
        {
            return if removed {
                Ok(false)
            } else {
                Err(LendError::RequestDecided)
            };
        }
        let ev = |kind| {
            event(kind, Actor::System)
                .subject(id)
                .with("host", host.to_string())
        };
        let (sql, why, news) = match (&report, &r.standing) {
            // It was approved, and the machine never asked for the value.
            (DeliveryReport::Removed { why }, None) => (
                Some("UPDATE delivery_requests SET failed_at = ?2, failed_why = ?3 WHERE id = ?1"),
                why.as_str(),
                ev("delivery.removed").with("why", why.as_str()),
            ),
            (_, None) => return Err(LendError::NotFound),
            (DeliveryReport::Removed { why }, Some(_)) => (
                Some(
                    "UPDATE deliveries SET state = 'removed', stuck_at = NULL, removed_at = ?2, removed_why = ?3
                      WHERE request_id = ?1",
                ),
                why.as_str(),
                ev("delivery.removed").with("why", why.as_str()),
            ),
            (DeliveryReport::Written { .. }, Some(s)) if s.written_ms.is_some() => {
                return Ok(false);
            }
            (DeliveryReport::Written { restarted }, Some(_)) => (
                Some(
                    "UPDATE deliveries SET state = 'written', stuck_at = NULL, written_at = max(?2, fetched_at)
                      WHERE request_id = ?1 AND ?3 = ''",
                ),
                "",
                ev("delivery.written").with("restarted", *restarted),
            ),
            (DeliveryReport::ReadByOther { uid }, Some(_)) => {
                (None, "", ev("delivery.read_by_other").with("uid", *uid))
            }
            (DeliveryReport::Stuck, Some(s)) if s.stuck => return Ok(false),
            (DeliveryReport::Stuck, Some(_)) => (
                Some("UPDATE deliveries SET stuck_at = ?2 WHERE request_id = ?1 AND ?3 = ''"),
                "",
                ev("delivery.stuck").with("why", "the machine could not remove all of it"),
            ),
        };
        if let Some(sql) = sql {
            sqlx::query(sql)
                .bind(id.to_string())
                .bind(now)
                .bind(why)
                .execute(tx.conn())
                .await?;
        }
        tx.append_event(news).await?;
        // With the old one gone, there is nothing left to replace, and a value may not come back to where it was removed.
        if let DeliveryReport::Removed { why } = &report
            && why != "replaced"
        {
            for new in coming_after(tx.conn(), id).await? {
                // One that was fetched has left the vault already, and the machine says itself what came of it.
                if new.standing.is_none() {
                    stop_one(&mut tx, &new, Actor::System, why, now).await?;
                }
            }
        }
        // The machine has read what it will read, so the key isn't out any more and its value can be changed.
        let read: Option<String> = match report {
            DeliveryReport::Written { .. } | DeliveryReport::Removed { .. } => {
                sqlx::query_scalar(
                    "SELECT l.id FROM loans l JOIN requests q ON q.id = l.request_id
                      WHERE q.delivery_id = ? AND l.state <> 'ended'",
                )
                .bind(id.to_string())
                .fetch_optional(tx.conn())
                .await?
            }
            _ => None,
        };
        let read = read
            .map(|id| LoanId::parse(&id).map_err(|_| corrupt("loan id")))
            .transpose()?;
        if let Some(loan) = read {
            end_in(&mut tx, loan, LoanEnd::Returned, Actor::System, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        if read.is_some() {
            self.drain_revocations().await?;
        }
        Ok(matches!(report, DeliveryReport::ReadByOther { .. }))
    }

    /// Expires requests that nobody answered in 15 minutes, and approvals that no machine used in that time. Notes the
    /// deliveries whose machine should have said something and didn't.
    pub(crate) async fn sweep_deliveries(&self, now: i64) -> Result<(), LendError> {
        // Looked at first without a write lock, since there is almost never anything to do.
        let old: Vec<String> = sqlx::query_scalar(
            "SELECT r.id FROM delivery_requests r
              WHERE (r.state = 'pending' OR (r.state = 'approved' AND r.failed_at IS NULL)) AND r.created_at < ?
                AND NOT EXISTS (SELECT 1 FROM deliveries d WHERE d.request_id = r.id)",
        )
        .bind(now - ROOT_TTL_MS)
        .fetch_all(self.store().pool())
        .await?;
        let silent: Vec<String> = sqlx::query_scalar(
            "SELECT request_id FROM deliveries WHERE state <> 'removed' AND stuck_at IS NULL AND due_at <= ?",
        )
        .bind(now - SILENCE_MS)
        .fetch_all(self.store().pool())
        .await?;
        if old.is_empty() && silent.is_empty() {
            return Ok(());
        }
        let mut tx = self.store().begin_write().await?;
        for id in old.iter().filter_map(|id| DeliveryId::parse(id).ok()) {
            // It may have moved on since it was read above.
            let Some(r) = delivery_request(tx.conn(), id).await? else {
                continue;
            };
            if r.standing.is_none() {
                let why = if r.state == RootState::Pending {
                    "nobody answered in time"
                } else {
                    "the machine did not fetch it in time"
                };
                stop(&mut tx, r.id, Actor::System, why, now).await?;
            }
        }
        for id in silent {
            let done = sqlx::query(
                "UPDATE deliveries SET stuck_at = ?1
                  WHERE request_id = ?2 AND state <> 'removed' AND stuck_at IS NULL AND due_at <= ?3",
            )
            .bind(now)
            .bind(&id)
            .bind(now - SILENCE_MS)
            .execute(tx.conn())
            .await?;
            if done.rows_affected() > 0 {
                tx.append_event(
                    event("delivery.stuck", Actor::System)
                        .subject(&id)
                        .with("why", "the machine did not say what it did"),
                )
                .await?;
            }
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(())
    }
}

/// The rows for the one read: a request that the owner's approval already answered, and its loan.
async fn add_loan(
    tx: &mut WriteTx,
    r: &DeliveryView,
    key: &kh_core::ceiling::KeyFacts,
    by: PersonId,
    now: i64,
) -> Result<LoanId, LendError> {
    let terms = Terms::new(TOKEN_SECS, 1).ok_or(LendError::BadInput("terms out of range"))?;
    let holder = IdentityId::parse(DELIVERIES_IDENTITY).map_err(|_| corrupt("identity id"))?;
    let request = RequestId::from_ulid(ulid(now));
    sqlx::query(
        "INSERT INTO requests
           (id, identity_id, asks, key_ref, key_id, requested_secs, requested_uses, reason, created_at, delivery_id)
         VALUES (?1, ?2, 'existing', ?3, ?3, ?4, 1, ?5, ?6, ?7)",
    )
    .bind(request.to_string())
    .bind(holder.to_string())
    .bind(key.id.to_string())
    .bind(TOKEN_SECS)
    .bind(READ_REASON)
    .bind(now)
    .bind(r.id.to_string())
    .execute(tx.conn())
    .await?;
    rows::approve_request(tx.conn(), request, by, terms, None, now).await?;
    let loan = LoanId::from_ulid(ulid(now));
    let new = NewLoan {
        id: loan,
        request,
        identity: holder,
        key: key.id,
        tier: key.tier,
        terms,
        destination: None,
    };
    rows::insert_loan(tx.conn(), &new, now).await?;
    Ok(loan)
}

async fn decide(
    tx: &mut WriteTx,
    id: DeliveryId,
    state: &str,
    by: Option<PersonId>,
    proof_id: Option<&str>,
    now: i64,
) -> Result<(), LendError> {
    let done = sqlx::query(
        "UPDATE delivery_requests SET state = ?, decided_at = max(created_at, ?), decided_by = ?, proof_id = ?
         WHERE id = ? AND state = 'pending'",
    )
    .bind(state)
    .bind(now)
    .bind(by.map(|p| p.to_string()))
    .bind(proof_id)
    .bind(id.to_string())
    .execute(tx.conn())
    .await?;
    if done.rows_affected() == 0 {
        return Err(LendError::RequestDecided);
    }
    Ok(())
}
