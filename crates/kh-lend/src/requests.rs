//! Asking: requests for existing and new keys, the ceiling verdict, canary trips, the flood
//! brakes, waiting, cancelling and declining. Spec 4.2 and 4.3.

use kh_core::ceiling::{self, Ask, Asked, Refusal, Verdict};
use kh_core::event::Actor;
use kh_core::id::{IdentityId, PersonId, RequestId};
use kh_core::model::{KeyKind, RequestState, Terms};
use kh_core::text::{AiText, TextField};
use kh_store::WriteTx;
use kh_store::rows::{self, NewRequest, RequestAsk, RequestEnd};
use sqlx::sqlite::SqliteConnection;
use std::time::Duration;

use crate::error::LendError;
use crate::retry::{OpenInvitation, is_retry, open_invitation};
use crate::views::{self, CeilingView, FolderNames, Named, RequestView, Status, WhoAmI};
use crate::{
    Backend, Config, IdentityRow, Lender, bounded_terms, event, find_key, halted_in, identity_row,
    open_loans, pause_identity_in, ulid,
};

/// `POST /api/v1/requests/key`.
#[derive(Debug, Clone)]
pub struct KeyRequest {
    /// The key, by id or name.
    pub key: String,
    /// How long.
    pub duration_secs: u32,
    /// How many uses.
    pub uses: u32,
    /// Why.
    pub reason: String,
    /// The request whose loan did not work, when a person invited this retry of it.
    pub retry_of: Option<RequestId>,
}

/// `POST /api/v1/requests/new`.
#[derive(Debug, Clone)]
pub struct NewKeyRequest {
    /// The service.
    pub service: String,
    /// The kind of key.
    pub kind: KeyKind,
    /// The access wanted.
    pub access: Option<String>,
    /// How long.
    pub duration_secs: u32,
    /// How many uses.
    pub uses: u32,
    /// Why.
    pub reason: String,
}

/// How long a refused request for a key takes at least. A canary's refusal writes a little more than another one, and
/// this hides it: both are done long before.
const REFUSAL_TIME: Duration = Duration::from_millis(50);
/// The most key names of one folder that an agent is told.
const NAMES_AT_MOST: usize = 500;

/// The reason written on a pause by a canary.
pub const CANARY_PAUSE: &str = "asked for a decoy key";
/// The reason written on a pause by the request flood brake.
pub const FLOOD_PAUSE: &str = "too many requests in a short time";
/// The reason written on a pause by the decline brake.
pub const DECLINE_PAUSE: &str = "too many declines in a row";

/// Writes down that a canary was asked for, and pauses the identity.
async fn trip_in(
    tx: &mut WriteTx,
    identity: IdentityId,
    key: kh_core::id::KeyId,
    request: Option<RequestId>,
    now: i64,
) -> Result<(), LendError> {
    let mut ev = event("canary.tripped", Actor::Identity(identity))
        .subject(identity)
        .with("key", key.to_string());
    if let Some(id) = request {
        ev = ev.with("request", id.to_string());
    }
    tx.append_event(ev).await?;
    pause_identity_in(tx, identity, Actor::System, CANARY_PAUSE, now).await?;
    Ok(())
}

impl<B: Backend> Lender<B> {
    /// Asks for an existing key.
    ///
    /// # Errors
    ///
    /// [`LendError::Refused`] when the ceiling refuses it, including for a missing key or a
    /// canary; [`LendError::IdentityPaused`]; [`LendError::Halted`]; text and input errors.
    pub async fn request_key(
        &self,
        identity: IdentityId,
        req: KeyRequest,
    ) -> Result<RequestView, LendError> {
        let key_ref = AiText::new(TextField::KeyRef, &req.key)?;
        let reason = AiText::new(TextField::Reason, &req.reason)?;
        let terms = bounded_terms(req.duration_secs, req.uses)?;
        let earliest = tokio::time::Instant::now() + REFUSAL_TIME;
        let r = self
            .ask(
                identity,
                Pending::Existing {
                    key_ref,
                    retry_of: req.retry_of,
                },
                terms,
                reason,
            )
            .await;
        if r.is_err() {
            tokio::time::sleep_until(earliest).await;
        }
        r
    }

    /// Asks for a key that doesn't exist yet.
    ///
    /// # Errors
    ///
    /// As [`Lender::request_key`].
    pub async fn request_new_key(
        &self,
        identity: IdentityId,
        req: NewKeyRequest,
    ) -> Result<RequestView, LendError> {
        let service = AiText::new(TextField::ServiceName, &req.service)?;
        let access = req
            .access
            .as_deref()
            .map(|a| AiText::new(TextField::AccessWanted, a))
            .transpose()?;
        let reason = AiText::new(TextField::Reason, &req.reason)?;
        let terms = bounded_terms(req.duration_secs, req.uses)?;
        self.ask(
            identity,
            Pending::New {
                kind: req.kind,
                service,
                access,
            },
            terms,
            reason,
        )
        .await
    }

    async fn ask(
        &self,
        identity: IdentityId,
        pending: Pending,
        terms: Terms,
        reason: AiText,
    ) -> Result<RequestView, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let who = identity_row(tx.conn(), identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        if let Some(h) = halted_in(tx.conn(), self.backend().state(), self.now()).await? {
            return Err(LendError::Halted(h));
        }

        let (asked, ask_row, key_facts, retry) = match pending {
            Pending::Existing { key_ref, retry_of } => {
                let found = find_key(tx.conn(), key_ref.as_str()).await?;
                let facts = found.as_ref().map(|k| k.facts);
                let retry = match retry_of {
                    Some(r) => open_invitation(tx.conn(), identity, r, now)
                        .await
                        .and_then(|inv| {
                            if facts.map(|f| f.id) == Some(inv.key) {
                                Ok(Some(inv))
                            } else {
                                Err(LendError::BadInput(
                                    "a retry asks for the same key as the loan that did not work",
                                ))
                            }
                        }),
                    None => Ok(None),
                };
                let retry = match (retry, facts) {
                    (Ok(r), _) => r,
                    // A canary trips here too, and the answer is the one for any other key.
                    (Err(e), Some(f)) if f.canary => {
                        trip_in(&mut tx, identity, f.id, None, now).await?;
                        tx.commit().await?;
                        self.spawn_take_everything(identity);
                        return Err(e);
                    }
                    (Err(e), _) => return Err(e),
                };
                (Asked::Existing(facts), Some(key_ref), facts, retry)
            }
            Pending::New {
                kind,
                service,
                access,
            } => {
                let id = RequestId::from_ulid(ulid(now));
                let open = open_loans(tx.conn(), identity).await?;
                let verdict = ceiling::check(
                    &who.ceiling,
                    &Ask {
                        asked: Asked::New(kind),
                        terms,
                        open_loans: open,
                        minute_of_day: self.minute(),
                    },
                );
                let ask = RequestAsk::New {
                    kind,
                    service,
                    access_wanted: access,
                };
                return self
                    .store_request(
                        tx, identity, &who, id, ask, None, None, terms, reason, verdict, now,
                    )
                    .await;
            }
        };
        let open = open_loans(tx.conn(), identity).await?;
        let verdict = ceiling::check(
            &who.ceiling,
            &Ask {
                asked,
                terms,
                open_loans: open,
                minute_of_day: self.minute(),
            },
        );
        let id = RequestId::from_ulid(ulid(now));
        let key_ref = ask_row.ok_or(LendError::BadInput("no key"))?;
        // The key is stored only when the ceiling allows it, so a refused request says nothing
        // about what exists.
        let key = match verdict {
            Verdict::Allowed => key_facts.map(|k| k.id),
            _ => None,
        };
        let canary = match verdict {
            Verdict::CanaryTripped => key_facts.map(|k| k.id),
            _ => None,
        };
        self.store_request(
            tx,
            identity,
            &who,
            id,
            RequestAsk::Existing { key_ref, key },
            canary,
            retry,
            terms,
            reason,
            verdict,
            now,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn store_request(
        &self,
        mut tx: WriteTx,
        identity: IdentityId,
        who: &IdentityRow,
        id: RequestId,
        ask: RequestAsk,
        canary: Option<kh_core::id::KeyId>,
        retry: Option<OpenInvitation>,
        terms: Terms,
        reason: AiText,
        verdict: Verdict,
        now: i64,
    ) -> Result<RequestView, LendError> {
        let actor = Actor::Identity(identity);
        // An invited retry is not counted and never trips the brake.
        let flooded = retry.is_none()
            && flooded(tx.conn(), identity, who.brake_from, self.config(), now).await?;

        let refusal = match verdict {
            Verdict::Allowed if flooded => Some("flood_brake"),
            Verdict::Allowed => None,
            other => other.agent_refusal().map(Refusal::rule),
        };
        let row = NewRequest {
            id,
            identity,
            ask,
            terms,
            reason,
            refused: refusal,
        };
        rows::insert_request(tx.conn(), &row, now).await?;
        if let Some(inv) = retry {
            let used = sqlx::query(
                "UPDATE retry_invitations SET retry_request = ?, used_at = ?
                 WHERE loan_id = ? AND retry_request IS NULL",
            )
            .bind(id.to_string())
            .bind(now)
            .bind(inv.loan.to_string())
            .execute(tx.conn())
            .await?;
            if used.rows_affected() != 1 {
                return Err(LendError::RetryNotInvited);
            }
        }
        let mut ev = event(
            if refusal.is_some() {
                "request.refused"
            } else {
                "request.created"
            },
            actor,
        )
        .subject(id)
        .with("identity", identity.to_string())
        .with("duration_secs", terms.duration_secs)
        .with("uses", terms.uses);
        match &row.ask {
            RequestAsk::Existing { key_ref, key } => {
                ev = ev.with("key_ref", key_ref.as_str());
                if let Some(k) = key {
                    ev = ev.with("key", k.to_string());
                }
            }
            RequestAsk::New { kind, service, .. } => {
                ev = ev
                    .with("new_kind", kind.as_str())
                    .with("service", service.as_str());
            }
        }
        if let Some(rule) = refusal {
            ev = ev.with("rule", rule);
        }
        if let Some(inv) = retry {
            ev = ev
                .with("retry_of", inv.retry_of.to_string())
                .with("retry_loan", inv.loan.to_string());
        }
        tx.append_event(ev).await?;

        // A canary pauses the identity in this transaction; the take-backs run after the answer
        // is formed, so the answer looks and takes the same as any other refusal.
        let mut trip = false;
        if let Some(key) = canary {
            trip_in(&mut tx, identity, key, Some(id), now).await?;
            trip = true;
        }
        if flooded && !trip {
            pause_identity_in(&mut tx, identity, Actor::System, FLOOD_PAUSE, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();

        if trip {
            self.spawn_take_everything(identity);
        }
        if flooded {
            return Err(LendError::IdentityPaused {
                at_ms: now,
                reason: FLOOD_PAUSE.into(),
            });
        }
        match verdict {
            Verdict::Allowed => {
                let mut conn = self.store().pool().acquire().await?;
                views::request(&mut conn, id)
                    .await?
                    .ok_or(LendError::NotFound)
            }
            other => Err(LendError::Refused {
                refusal: other.agent_refusal().unwrap_or(Refusal::KeyNotAllowed),
                request: id,
            }),
        }
    }

    /// A request, if it belongs to `identity`.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`] for another identity's request or none.
    pub async fn get_request(
        &self,
        identity: IdentityId,
        id: RequestId,
    ) -> Result<RequestView, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        match views::request(&mut conn, id).await? {
            Some(r) if r.identity == identity => Ok(r),
            _ => Err(LendError::NotFound),
        }
    }

    /// Waits up to `wait` for a request to leave `pending`, then answers with it.
    ///
    /// # Errors
    ///
    /// As [`Lender::get_request`].
    pub async fn wait_request(
        &self,
        identity: IdentityId,
        id: RequestId,
        wait: Duration,
    ) -> Result<RequestView, LendError> {
        let wait = wait.min(Duration::from_secs(30));
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let notified = self.inner.decided.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let r = self.get_request(identity, id).await?;
            if r.state != RequestState::Pending || tokio::time::Instant::now() >= deadline {
                return Ok(r);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.get_request(identity, id).await;
            }
        }
    }

    /// Cancels the identity's own pending request. Works while paused or halted.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn cancel_request(
        &self,
        identity: IdentityId,
        id: RequestId,
    ) -> Result<RequestView, LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = views::request(tx.conn(), id).await?;
        match r {
            Some(r) if r.identity == identity => {
                if r.state != RequestState::Pending {
                    return Err(LendError::RequestDecided);
                }
            }
            _ => return Err(LendError::NotFound),
        }
        rows::end_request(tx.conn(), id, RequestEnd::Cancelled, now).await?;
        tx.append_event(event("request.cancelled", Actor::Identity(identity)).subject(id))
            .await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        self.get_request(identity, id).await
    }

    /// A person declines a pending request. Three declines in a row pause the identity. Needs
    /// no step-up: taking access away never does.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::RequestDecided`].
    pub async fn decline(
        &self,
        id: RequestId,
        by: PersonId,
        note: Option<&str>,
    ) -> Result<RequestView, LendError> {
        if note.is_some_and(|n| n.chars().count() > 500) {
            return Err(LendError::BadInput("the note is over 500 characters"));
        }
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let r = views::request(tx.conn(), id)
            .await?
            .ok_or(LendError::NotFound)?;
        if r.state != RequestState::Pending {
            return Err(LendError::RequestDecided);
        }
        rows::end_request(tx.conn(), id, RequestEnd::Declined { by, note }, now).await?;
        tx.append_event(
            event("request.declined", Actor::Person(by))
                .subject(id)
                .with("identity", r.identity.to_string()),
        )
        .await?;
        let who = identity_row(tx.conn(), r.identity).await?;
        // An invited retry is left out of the count, and declining it never pauses.
        let retry = is_retry(tx.conn(), id).await?;
        if !retry && decline_brake(tx.conn(), r.identity, who.brake_from, self.config()).await? {
            pause_identity_in(&mut tx, r.identity, Actor::System, DECLINE_PAUSE, now).await?;
        }
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        let mut conn = self.store().pool().acquire().await?;
        views::request(&mut conn, id)
            .await?
            .ok_or(LendError::NotFound)
    }

    /// Pauses an identity. Needs no step-up.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn pause_identity(
        &self,
        identity: IdentityId,
        by: Actor,
        reason: &str,
    ) -> Result<bool, LendError> {
        if reason.is_empty() || reason.chars().count() > 200 {
            return Err(LendError::BadInput("a pause reason is 1 to 200 characters"));
        }
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        identity_row(tx.conn(), identity).await?;
        let changed = pause_identity_in(&mut tx, identity, by, reason, now).await?;
        tx.commit().await?;
        self.inner.decided.notify_waiters();
        Ok(changed)
    }

    /// Resumes a paused identity, and restarts its flood brakes from now. The server must have a
    /// fresh step-up for this.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn resume_identity(
        &self,
        identity: IdentityId,
        by: PersonId,
    ) -> Result<bool, LendError> {
        let mut tx = self.store().begin_write().await?;
        let changed = self.resume_identity_in(&mut tx, identity, by).await?;
        tx.commit().await?;
        Ok(changed)
    }

    /// [`Lender::resume_identity`] inside the caller's transaction, for a step-up's finish.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn resume_identity_in(
        &self,
        tx: &mut WriteTx,
        identity: IdentityId,
        by: PersonId,
    ) -> Result<bool, LendError> {
        let now = self.now();
        identity_row(tx.conn(), identity).await?;
        let done = sqlx::query(
            "UPDATE identities SET paused_at = NULL, paused_reason = NULL, brake_from = ?
             WHERE id = ? AND paused_at IS NOT NULL",
        )
        .bind(now)
        .bind(identity.to_string())
        .execute(tx.conn())
        .await?;
        let changed = done.rows_affected() == 1;
        if changed {
            tx.append_event(event("identity.resumed", Actor::Person(by)).subject(identity))
                .await?;
        }
        Ok(changed)
    }

    /// `GET /api/v1/whoami`.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn whoami(&self, identity: IdentityId) -> Result<WhoAmI, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        let who = identity_row(&mut conn, identity).await?;
        let mut folders = Vec::new();
        for f in &who.ceiling.scope.folders {
            let name: Option<String> = sqlx::query_scalar("SELECT name FROM folders WHERE id = ?")
                .bind(f.to_string())
                .fetch_optional(&mut *conn)
                .await?;
            if let Some(name) = name {
                // Without the canaries. Whoever asks for one hears what they hear about any key that isn't listed.
                let mut keys: Vec<String> = sqlx::query_scalar(
                    "SELECT name FROM keys WHERE folder_id = ? AND deleted_at IS NULL AND canary = 0
                      ORDER BY name LIMIT ?",
                )
                .bind(f.to_string())
                .bind(i64::try_from(NAMES_AT_MOST + 1).unwrap_or(i64::MAX))
                .fetch_all(&mut *conn)
                .await?;
                let more_keys = keys.len() > NAMES_AT_MOST;
                keys.truncate(NAMES_AT_MOST);
                folders.push(FolderNames {
                    id: f.to_string(),
                    name,
                    keys,
                    more_keys,
                });
            }
        }
        let mut keys = Vec::new();
        for k in &who.ceiling.scope.keys {
            // A canary is never shown as in scope.
            let name: Option<String> = sqlx::query_scalar(
                "SELECT name FROM keys WHERE id = ? AND deleted_at IS NULL AND canary = 0",
            )
            .bind(k.to_string())
            .fetch_optional(&mut *conn)
            .await?;
            if let Some(name) = name {
                keys.push(Named {
                    id: k.to_string(),
                    name,
                });
            }
        }
        let halted = halted_in(&mut conn, self.backend().state(), self.now()).await?;
        let all = self.config().broker_requests_per_hour;
        let requests_per_hour = who
            .ceiling
            .max_requests_per_hour
            .map_or(all, |n| n.min(all));
        let token = crate::tokens::current_token(&mut conn, identity).await?;
        Ok(WhoAmI {
            identity: Named {
                id: identity,
                name: who.name,
            },
            ceiling: CeilingView {
                ceiling: who.ceiling,
                folders,
                keys,
            },
            paused: who.paused,
            halted,
            requests_per_hour,
            token,
        })
    }

    /// `GET /api/v1/status`.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`].
    pub async fn status(&self, identity: IdentityId) -> Result<Status, LendError> {
        let now = self.now();
        let hour_ago = now - 3_600_000;
        let mut conn = self.store().pool().acquire().await?;
        let who = identity_row(&mut conn, identity).await?;
        let sql = format!(
            "SELECT {} FROM requests r LEFT JOIN keys k ON k.id = r.key_id
             WHERE r.identity_id = ? AND (r.state = 'pending' OR r.decided_at >= ?)
             ORDER BY (r.state = 'pending') DESC, r.created_at DESC LIMIT 200",
            views::REQUEST_COLUMNS
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(identity.to_string())
            .bind(hour_ago)
            .fetch_all(&mut *conn)
            .await?;
        let mut requests = Vec::with_capacity(rows.len());
        for r in &rows {
            requests.push(views::request_from_row(&mut conn, r).await?);
        }
        let sql = format!(
            "SELECT {} FROM loans l JOIN keys k ON k.id = l.key_id
             WHERE l.identity_id = ? AND (l.state <> 'ended' OR l.ended_at >= ?)
             ORDER BY (l.state <> 'ended') DESC,
                      CASE WHEN l.state <> 'ended' THEN l.expires_at ELSE -l.ended_at END
             LIMIT 200",
            views::LOAN_COLUMNS
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(identity.to_string())
            .bind(hour_ago)
            .fetch_all(&mut *conn)
            .await?;
        let loans = rows
            .iter()
            .map(views::loan_from_row)
            .collect::<Result<_, _>>()?;
        Ok(Status {
            paused: who.paused,
            halted: halted_in(&mut conn, self.backend().state(), self.now()).await?,
            requests,
            loans,
        })
    }

    /// Expires pending requests nobody answered in time.
    pub(crate) async fn expire_requests(&self, now: i64) -> Result<u32, LendError> {
        let cutoff = now - i64::from(self.config().request_ttl_secs) * 1000;
        let mut tx = self.store().begin_write().await?;
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM requests WHERE state = 'pending' AND created_at <= ?",
        )
        .bind(cutoff)
        .fetch_all(tx.conn())
        .await?;
        let mut n = 0;
        for id in ids {
            let Ok(rid) = RequestId::parse(&id) else {
                continue;
            };
            rows::end_request(tx.conn(), rid, RequestEnd::Expired, now).await?;
            tx.append_event(
                event("request.expired", Actor::System)
                    .subject(rid)
                    .with("why", "nobody answered in time"),
            )
            .await?;
            n += 1;
        }
        tx.commit().await?;
        if n > 0 {
            self.inner.decided.notify_waiters();
        }
        Ok(n)
    }
}

/// Whether one more request is one too many. Counts every request for a key or for root, refused or not, since the
/// window or the last resume, but no invited retry, and no delivery that the owner wanted again.
pub(crate) async fn flooded(
    conn: &mut SqliteConnection,
    identity: IdentityId,
    brake_from: i64,
    config: &Config,
    now: i64,
) -> Result<bool, LendError> {
    let since = (now - i64::from(config.flood_window_secs) * 1000).max(brake_from);
    let recent: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM requests WHERE identity_id = ?1 AND created_at > ?2
                 AND id NOT IN (SELECT retry_request FROM retry_invitations
                                WHERE retry_request IS NOT NULL))
              + (SELECT count(*) FROM root_requests WHERE identity_id = ?1 AND created_at > ?2)
              + (SELECT count(*) FROM folder_requests WHERE identity_id = ?1 AND created_at > ?2)
              + (SELECT count(*) FROM ssh_requests WHERE identity_id = ?1 AND created_at > ?2)
              + (SELECT count(*) FROM delivery_requests WHERE identity_id = ?1 AND created_at > ?2 AND renews IS NULL)",
    )
    .bind(identity.to_string())
    .bind(since)
    .fetch_one(conn)
    .await?;
    Ok(recent + 1 > i64::from(config.flood_requests))
}

/// Whether the newest decisions are all declines, enough of them to pause the identity. Counts requests for keys,
/// root, folders, visits and deliveries together. A root request that set off the alarm counts as a decline; an invited
/// retry and a delivery that the owner wanted again count as nothing.
pub(crate) async fn decline_brake(
    conn: &mut SqliteConnection,
    identity: IdentityId,
    brake_from: i64,
    config: &Config,
) -> Result<bool, LendError> {
    let newest: Vec<bool> = sqlx::query_scalar(
        "SELECT declined FROM (
            SELECT state = 'declined' AS declined, decided_at, created_at FROM requests
             WHERE identity_id = ?1 AND state IN ('approved', 'declined') AND created_at >= ?2
               AND id NOT IN (SELECT retry_request FROM retry_invitations
                              WHERE retry_request IS NOT NULL)
            UNION ALL
            SELECT state <> 'approved', decided_at, created_at FROM root_requests
             WHERE identity_id = ?1 AND created_at >= ?2
               AND (state IN ('approved', 'declined') OR refusal_rule = 'alarm')
            UNION ALL
            SELECT state = 'declined', decided_at, created_at FROM folder_requests
             WHERE identity_id = ?1 AND state IN ('approved', 'declined') AND created_at >= ?2
            UNION ALL
            SELECT state = 'declined', decided_at, created_at FROM ssh_requests
             WHERE identity_id = ?1 AND state IN ('approved', 'declined') AND created_at >= ?2
            UNION ALL
            SELECT state = 'declined', decided_at, created_at FROM delivery_requests
             WHERE identity_id = ?1 AND state IN ('approved', 'declined') AND created_at >= ?2 AND renews IS NULL)
         ORDER BY decided_at DESC, created_at DESC LIMIT ?3",
    )
    .bind(identity.to_string())
    .bind(brake_from)
    .bind(i64::from(config.decline_streak))
    .fetch_all(conn)
    .await?;
    let streak = usize::try_from(config.decline_streak).unwrap_or(usize::MAX);
    Ok(streak > 0 && newest.len() == streak && newest.iter().all(|d| *d))
}

enum Pending {
    Existing {
        key_ref: AiText,
        retry_of: Option<RequestId>,
    },
    New {
        kind: KeyKind,
        service: AiText,
        access: Option<AiText>,
    },
}
