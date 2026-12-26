//! Approving: the step-up fields, the approval itself with lowering, and minting the loan token.
//! Spec 4.3 and 6.1.
//!
//! Approval runs in two parts. [`Lender::approve_in`] runs inside the step-up's finish
//! transaction, after the server has rebuilt [`Lender::approval_fields`] on the same connection
//! and checked that their hash is the one the passkey signed. It writes the approval, any new
//! key, and the loan row in state `issuing`. After that transaction commits, [`Lender::issue`]
//! mints the token: the accessor is stored before the token is unwrapped, the token is checked
//! by accessor, encrypted into its file, and only then is the loan active. Any failure after a
//! token exists ends the loan as `lost` and queues its revocation.

use kh_core::broker::{Destination, Host};
use kh_core::ceiling::{self, ApprovalError, Ask, Asked};
use kh_core::event::Actor;
use kh_core::id::{FolderId, KeyId, LoanId, PersonId, RequestId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, LoanState, RequestState, Terms};
use kh_store::WriteTx;
use kh_store::rows::{self, NewKey, NewLoan};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use zeroize::Zeroizing;

use crate::backend::{FailureKind, MintTerms};
use crate::error::LendError;
use crate::views::{self, LoanView};
use crate::{
    Backend, Lender, bounded_terms, event, find_key, halted_in, identity_row, open_loans, ulid,
};

/// Where a new key's value comes from. The value itself never enters the step-up input, the
/// fields or any event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSource {
    /// The approver typed or pasted it.
    Entered,
    /// Keyholder generated it.
    Generated,
    /// An issuer mints it (phase 5).
    Issuer(String),
}

impl ValueSource {
    fn as_field(&self) -> String {
        match self {
            Self::Entered => "entered".into(),
            Self::Generated => "generated".into(),
            Self::Issuer(name) => format!("issuer:{name}"),
        }
    }
}

/// What the approver chose for a new key, saved in the same step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeyInput {
    /// The key's name.
    pub name: String,
    /// Its folder.
    pub folder: Option<FolderId>,
    /// Its tier.
    pub tier: ExposureTier,
    /// Whether it gives admin access.
    pub admin: bool,
    /// Where its value comes from.
    pub value_source: ValueSource,
    /// Where it may be sent, for a brokered key.
    pub destination: Option<Destination>,
}

/// What the approver chose: the terms, which may be lower than asked, and for a new key, the
/// key. This is the step-up's stored input, so it never holds a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalInput {
    /// The terms.
    pub terms: Terms,
    /// For a new-key request.
    pub new_key: Option<NewKeyInput>,
}

/// An approval written; the loan is `issuing` until [`Lender::issue`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approved {
    /// The request.
    pub request: RequestId,
    /// The loan.
    pub loan: LoanId,
    /// The key.
    pub key: KeyId,
}

/// The facts an approval is checked against, read from the records.
struct Facts {
    request: views::RequestView,
    identity_name: String,
    ceiling: kh_core::ceiling::Ceiling,
    asked: Asked,
    key_name: String,
    key_id: Option<KeyId>,
    kind: KeyKind,
    tier: ExposureTier,
    destination: Destination,
    open: u32,
}

impl<B: Backend> Lender<B> {
    async fn approval_facts(
        &self,
        conn: &mut SqliteConnection,
        id: RequestId,
        input: &ApprovalInput,
    ) -> Result<Facts, LendError> {
        let request = views::request(conn, id).await?.ok_or(LendError::NotFound)?;
        if request.state != RequestState::Pending {
            return Err(LendError::RequestDecided);
        }
        let who = identity_row(conn, request.identity).await?;
        if let Some(p) = who.paused {
            return Err(LendError::IdentityPaused {
                at_ms: p.at_ms,
                reason: p.reason,
            });
        }
        let open = open_loans(conn, request.identity).await?;
        let (asked, key_name, key_id, kind, tier) = match (&request.new_key, &request.key) {
            (Some(n), _) => {
                let nk = input.new_key.as_ref().ok_or(LendError::BadInput(
                    "a new key needs a name, a tier and a source",
                ))?;
                if nk.name.is_empty() || nk.name.chars().count() > 120 {
                    return Err(LendError::BadInput("a key name is 1 to 120 characters"));
                }
                if nk.tier != ExposureTier::Brokered {
                    return Err(LendError::BadInput(
                        "a key can only be lent through the broker, so say where it may be sent",
                    ));
                }
                check_destination(
                    &self.config().own_hosts,
                    n.kind,
                    nk.tier,
                    nk.destination.as_ref(),
                )?;
                (Asked::New(n.kind), nk.name.clone(), None, n.kind, nk.tier)
            }
            (None, Some(k)) => {
                if input.new_key.is_some() {
                    return Err(LendError::BadInput("this request is for an existing key"));
                }
                let found = find_key(conn, &k.id.to_string()).await?;
                let facts = found.as_ref().map(|f| f.facts);
                match found {
                    Some(f) => (
                        Asked::Existing(facts),
                        f.name,
                        Some(f.facts.id),
                        f.facts.kind,
                        f.facts.tier,
                    ),
                    // Deleted since it was asked for.
                    None => {
                        return Err(LendError::Approval(ApprovalError::Ceiling(
                            kh_core::ceiling::Refusal::KeyNotAllowed,
                        )));
                    }
                }
            }
            (None, None) => return Err(LendError::RequestDecided),
        };
        let destination = match (&input.new_key, key_id) {
            // `check_destination` refused a new key without one.
            (Some(nk), _) => nk.destination.clone(),
            // Without a destination there is nothing an agent could do with the loan.
            (None, Some(k)) => rows::current_destination(conn, k)
                .await?
                .map(|d| d.destination),
            (None, None) => None,
        }
        .ok_or(LendError::NoDestination)?;
        Ok(Facts {
            request,
            identity_name: who.name,
            ceiling: who.ceiling,
            asked,
            key_name,
            key_id,
            kind,
            tier,
            destination,
            open,
        })
    }

    /// The fields a passkey signs to approve `id` with `input`, built from the records on
    /// `conn`. The server calls this at the start of the step-up and again inside the finish
    /// transaction, and refuses if the two differ. The approver's own fields come first, added by
    /// the server.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`], [`LendError::RequestDecided`], [`LendError::IdentityPaused`],
    /// [`LendError::BadInput`].
    pub async fn approval_fields(
        &self,
        conn: &mut SqliteConnection,
        id: RequestId,
        input: &ApprovalInput,
    ) -> Result<Vec<(&'static str, String)>, LendError> {
        bounded_terms(input.terms.duration_secs, input.terms.uses)?;
        let f = self.approval_facts(conn, id, input).await?;
        let c = &f.ceiling;
        let mut out = vec![
            ("request", id.to_string()),
            ("identity", f.request.identity.to_string()),
            ("identity_name", f.identity_name.clone()),
            (
                "key",
                f.key_id.map_or_else(|| "new".to_owned(), |k| k.to_string()),
            ),
            ("key_name", f.key_name.clone()),
            ("kind", f.kind.as_str().to_owned()),
            ("tier", f.tier.as_str().to_owned()),
            ("reason", f.request.reason.clone()),
            ("requested_at", f.request.created_ms.to_string()),
            ("duration_secs", input.terms.duration_secs.to_string()),
            ("uses", input.terms.uses.to_string()),
            ("max_duration_secs", c.max_terms.duration_secs.to_string()),
            ("max_uses", c.max_terms.uses.to_string()),
            ("max_open_loans", c.max_open_loans.to_string()),
            ("open_loans", f.open.to_string()),
        ];
        out.extend(destination_fields(&f.destination)?);
        if let Some(nk) = &input.new_key {
            out.push(("new_key_name", nk.name.clone()));
            out.push((
                "new_key_folder",
                nk.folder
                    .map_or_else(|| "none".to_owned(), |f| f.to_string()),
            ));
            out.push(("new_key_admin", nk.admin.to_string()));
            out.push(("value_source", nk.value_source.as_field()));
        }
        // For an invited retry: the loan that did not work, and what changed since.
        out.extend(crate::retry::retry_fields(conn, id, input.terms).await?);
        Ok(out)
    }

    /// Approves inside the step-up's finish transaction. Checks the approver's terms against the
    /// request (lower, never higher) and the ceiling as it is now, saves a new key if there is
    /// one, and writes the loan in state `issuing`. Call [`Lender::issue`] after `tx` commits.
    ///
    /// # Errors
    ///
    /// [`LendError::TermsChanged`] unless `proof` is a stored step-up for this request by `by`
    /// whose terms are exactly the fields rebuilt now; [`LendError::Approval`] if the terms are
    /// above the request or the ceiling; [`LendError::Halted`]; and as
    /// [`Lender::approval_fields`].
    pub async fn approve_in(
        &self,
        tx: &mut WriteTx,
        id: RequestId,
        by: PersonId,
        input: &ApprovalInput,
        proof: &ProofId,
    ) -> Result<Approved, LendError> {
        let terms = bounded_terms(input.terms.duration_secs, input.terms.uses)?;
        let fields = self.approval_fields(tx.conn(), id, input).await?;
        check_proof(
            tx.conn(),
            proof,
            APPROVE_ACTION,
            &id.to_string(),
            by,
            &fields,
        )
        .await?;
        let now = self.now();
        if let Some(h) = halted_in(tx.conn(), self.backend().state(), self.now()).await? {
            return Err(LendError::Halted(h));
        }
        let f = self.approval_facts(tx.conn(), id, input).await?;
        // A new key is checked as the kind it was asked as, and its tier against the ceiling.
        let asked = match (f.asked, &input.new_key) {
            (Asked::New(kind), Some(nk)) => {
                if nk.tier > f.ceiling.max_tier {
                    return Err(LendError::Approval(ApprovalError::Ceiling(
                        kh_core::ceiling::Refusal::TierTooExposed {
                            max: f.ceiling.max_tier,
                        },
                    )));
                }
                if nk.admin && !f.ceiling.allow_admin {
                    return Err(LendError::Approval(ApprovalError::Ceiling(
                        kh_core::ceiling::Refusal::AdminNotAllowed,
                    )));
                }
                Asked::New(kind)
            }
            (a, _) => a,
        };
        ceiling::check_approval(
            &f.ceiling,
            f.request.requested,
            &Ask {
                asked,
                terms,
                open_loans: f.open,
                minute_of_day: self.minute(),
            },
        )
        .map_err(LendError::Approval)?;

        let key = match (f.key_id, &input.new_key) {
            (Some(k), _) => k,
            (None, Some(nk)) => {
                let k = KeyId::from_ulid(ulid(now));
                rows::insert_key(
                    tx.conn(),
                    &NewKey {
                        id: k,
                        name: &nk.name,
                        folder: nk.folder,
                        kind: f.kind,
                        tier: nk.tier,
                        description: "",
                        admin: nk.admin,
                        canary: false,
                    },
                    now,
                )
                .await?;
                tx.append_event(
                    event("key.created", Actor::Person(by))
                        .subject(k)
                        .with("name", nk.name.as_str())
                        .with("kind", f.kind.as_str())
                        .with("tier", nk.tier.as_str())
                        .with("for_request", id.to_string()),
                )
                .await?;
                k
            }
            (None, None) => return Err(LendError::BadInput("a new key needs its details")),
        };
        // The version the signed fields describe: they were rebuilt in this transaction.
        let destination = if input.new_key.is_some() {
            add_destination(tx, key, &f.destination, by, None, now).await?
        } else {
            rows::current_destination(tx.conn(), key)
                .await?
                .ok_or(LendError::NoDestination)?
                .id
        };
        let new_key = input.new_key.as_ref().map(|_| key);
        rows::approve_request(tx.conn(), id, by, terms, new_key, now).await?;
        let mut ev = event("request.approved", Actor::Person(by))
            .subject(id)
            .with("identity", f.request.identity.to_string())
            .with("key", key.to_string())
            .with("duration_secs", terms.duration_secs)
            .with("uses", terms.uses)
            .with("lowered", terms != f.request.requested);
        ev = ev.with("step_up", proof.as_str());
        tx.append_event(ev).await?;

        let loan = LoanId::from_ulid(ulid(now));
        rows::insert_loan(
            tx.conn(),
            &NewLoan {
                id: loan,
                request: id,
                identity: f.request.identity,
                key,
                tier: f.tier,
                terms,
                destination: Some(destination),
            },
            now,
        )
        .await?;
        tx.append_event(
            event("loan.created", Actor::Person(by))
                .subject(loan)
                .with("request", id.to_string())
                .with("identity", f.request.identity.to_string())
                .with("key", key.to_string())
                .with("tier", f.tier.as_str())
                .with("duration_secs", terms.duration_secs)
                .with("uses", terms.uses),
        )
        .await?;
        self.inner.decided.notify_waiters();
        Ok(Approved {
            request: id,
            loan,
            key,
        })
    }

    /// Mints and checks the token of an `issuing` loan, after the approval has committed. For a
    /// new key, `new_value` is written to the vault first.
    ///
    /// # Errors
    ///
    /// [`LendError::Vault`] when the vault fails; the loan is then ended as `lost`, and any
    /// token that exists is queued for revocation.
    pub async fn issue(
        &self,
        loan: LoanId,
        new_value: Option<Zeroizing<String>>,
    ) -> Result<LoanView, LendError> {
        let view = {
            let mut conn = self.store().pool().acquire().await?;
            views::loan(&mut conn, loan)
                .await?
                .ok_or(LendError::NotFound)?
        };
        if view.state != LoanState::Issuing {
            return Err(LendError::LoanNotUsable);
        }
        self.inner.decided.notify_waiters();
        // A value is written only for a key saved by this approval, never over an existing key.
        let asks_new: bool = sqlx::query_scalar("SELECT asks = 'new' FROM requests WHERE id = ?")
            .bind(view.request.to_string())
            .fetch_one(self.store().pool())
            .await?;
        match (asks_new, new_value) {
            (false, None) => {}
            (false, Some(_)) => {
                self.lose(loan, None, "a value was given for an existing key")
                    .await?;
                return Err(LendError::BadInput(
                    "a value can only be given for a new key",
                ));
            }
            (true, None) => {
                self.lose(loan, None, "the new key had no value").await?;
                self.valueless(view.key.id).await?;
                return Err(LendError::BadInput("the new key needs a value"));
            }
            (true, Some(v)) => {
                let written = if v.is_empty() {
                    Err(None)
                } else {
                    self.backend()
                        .write_value(view.key.id, v.as_str())
                        .await
                        .map_err(Some)
                };
                drop(v);
                if let Err(e) = written {
                    self.lose(loan, None, "the new key's value could not be written")
                        .await?;
                    self.valueless(view.key.id).await?;
                    return Err(match e {
                        Some(e) => LendError::Vault(e),
                        None => LendError::BadInput("the new key's value is empty"),
                    });
                }
            }
        }
        // The token never outlives the loan's row: its TTL is what is left, but at least the
        // vault's minimum. The expiry sweep revokes it when the row runs out.
        let left_ms = view.expires_ms - self.now();
        let ttl_secs = u32::try_from(left_ms / 1000)
            .unwrap_or(0)
            .max(crate::MIN_DURATION_SECS)
            .min(view.terms.duration_secs);
        let terms = MintTerms {
            key: view.key.id,
            loan,
            uses: view.terms.uses,
            ttl_secs,
        };
        let minted = match self.backend().mint(terms).await {
            Ok(m) => m,
            Err(e) => {
                // No accessor came back. If the vault minted anyway, the audit match flags a
                // `kh-loan` token with no active loan.
                self.lose(loan, None, "the vault did not mint a token")
                    .await?;
                return Err(LendError::Vault(e));
            }
        };
        // The accessor goes into the database before the token is unwrapped, so a crash from
        // here on leaves something that can be revoked.
        let stored = async {
            let mut tx = self.store().begin_write().await?;
            let done = sqlx::query(
                "UPDATE loans SET token_accessor = ? WHERE id = ? AND state = 'issuing'",
            )
            .bind(&minted.accessor)
            .bind(loan.to_string())
            .execute(tx.conn())
            .await?;
            if done.rows_affected() != 1 {
                return Err(LendError::LoanNotUsable);
            }
            tx.append_event(event("loan.minted", Actor::System).subject(loan))
                .await?;
            tx.commit().await?;
            Ok::<(), LendError>(())
        }
        .await;
        if let Err(e) = stored {
            // Taken back while issuing, or the database failed: revoke what was minted.
            self.revoke_orphan(loan, &minted.accessor).await;
            return Err(e);
        }
        let token = match self
            .backend()
            .unwrap_checked(terms, &minted.accessor, minted.wrapped)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                let already = matches!(e.kind, FailureKind::Mismatch { revoked: true });
                self.lose(
                    loan,
                    (!already).then_some(minted.accessor.as_str()),
                    "the issued token did not match the approval, or could not be checked",
                )
                .await?;
                self.drain_revocations().await?;
                return Err(LendError::Vault(e));
            }
        };
        if let Err(e) = self.backend().store_token(loan, &minted.accessor, &token) {
            drop(token);
            self.lose(
                loan,
                Some(&minted.accessor),
                "the token file could not be written",
            )
            .await?;
            self.drain_revocations().await?;
            return Err(LendError::Vault(e));
        }
        drop(token);
        let mut tx = self.store().begin_write().await?;
        match rows::activate_loan(tx.conn(), loan, &minted.accessor).await {
            Ok(()) => {
                tx.append_event(event("loan.active", Actor::System).subject(loan))
                    .await?;
                tx.commit().await?;
            }
            Err(_) => {
                // Ended while issuing: its take-back queued the accessor already.
                drop(tx);
                let _ = self.backend().delete_token(loan);
                self.drain_revocations().await?;
                return Err(LendError::LoanNotUsable);
            }
        }
        self.inner.decided.notify_waiters();
        let mut conn = self.store().pool().acquire().await?;
        views::loan(&mut conn, loan)
            .await?
            .ok_or(LendError::NotFound)
    }

    /// Ends an issuing loan as lost, queuing `accessor` for revocation if a token exists.
    async fn lose(
        &self,
        loan: LoanId,
        accessor: Option<&str>,
        why: &'static str,
    ) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        if rows::end_loan(tx.conn(), loan, LoanEnd::Lost, Actor::System, now)
            .await
            .is_ok()
        {
            // With no accessor, a token may still exist in the vault that Keyholder cannot
            // revoke (issue 8); the alert points at the audit match, which flags it.
            let known: Option<String> =
                sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
                    .bind(loan.to_string())
                    .fetch_optional(tx.conn())
                    .await?
                    .flatten();
            let accessor = accessor.map(str::to_owned).or(known);
            tx.append_event(
                event("loan.lost", Actor::System)
                    .subject(loan)
                    .with("why", why)
                    .with("token_may_exist_unrevocable", accessor.is_none()),
            )
            .await?;
            if let Some(a) = &accessor {
                crate::takeback::queue_revocation(&mut tx, loan, a, now).await?;
            }
        }
        tx.commit().await?;
        let _ = self.backend().delete_token(loan);
        Ok(())
    }

    /// Soft-deletes a new key whose value never reached the vault, so it is never lent empty.
    async fn valueless(&self, key: KeyId) -> Result<(), LendError> {
        let mut tx = self.store().begin_write().await?;
        sqlx::query("UPDATE keys SET deleted_at = ? WHERE id = ? AND deleted_at IS NULL")
            .bind(self.now())
            .bind(key.to_string())
            .execute(tx.conn())
            .await?;
        tx.append_event(event("key.valueless", Actor::System).subject(key).with(
            "why",
            "its value was not written to the vault; it was removed",
        ))
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Ends every loan still `issuing` as lost, queuing a revocation for any whose accessor was
    /// stored. Run once at start-up, before anything else is lent: an issuing loan then can only
    /// be left over from a crash or a failed mint, and is never retried into a second token.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn recover_issuing(&self) -> Result<u32, LendError> {
        let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM loans WHERE state = 'issuing'")
            .fetch_all(self.store().pool())
            .await?;
        let mut n = 0;
        for id in ids {
            if let Ok(l) = LoanId::parse(&id) {
                self.lose(l, None, "left issuing when Keyholder stopped")
                    .await?;
                n += 1;
            }
        }
        if n > 0 {
            self.drain_revocations().await?;
        }
        Ok(n)
    }

    /// Revokes a token minted for a loan that was ended while it issued. The take-back that ended
    /// it could not know the accessor if it ran before the accessor was stored.
    async fn revoke_orphan(&self, loan: LoanId, accessor: &str) {
        let now = self.now();
        let queued = async {
            let mut tx = self.store().begin_write().await?;
            let known: Option<String> =
                sqlx::query_scalar("SELECT token_accessor FROM loans WHERE id = ?")
                    .bind(loan.to_string())
                    .fetch_optional(tx.conn())
                    .await?
                    .flatten();
            if known.as_deref() == Some(accessor) {
                crate::takeback::queue_revocation(&mut tx, loan, accessor, now).await?;
            }
            tx.commit().await?;
            Ok::<bool, LendError>(known.as_deref() == Some(accessor))
        }
        .await;
        if !matches!(queued, Ok(true)) {
            // Not recorded against the loan: revoke directly, and leave the audit match to flag
            // it if that fails too.
            let _ = self.backend().revoke(accessor).await;
        }
        let _ = self.drain_revocations().await;
    }
}

/// Checks that a key of `kind` and `tier` has a destination exactly when it is brokered, and one
/// that fits it and is none of `own_hosts`.
pub(crate) fn check_destination(
    own_hosts: &[String],
    kind: KeyKind,
    tier: ExposureTier,
    destination: Option<&Destination>,
) -> Result<(), LendError> {
    match (tier, destination) {
        (ExposureTier::Brokered, Some(d)) => {
            if d.hosts().iter().any(|h| is_own(own_hosts, h)) {
                return Err(LendError::BadInput(
                    "a key may not be sent to Keyholder, its broker or its vault",
                ));
            }
            d.attach().check_kind(kind).map_err(LendError::Destination)
        }
        (ExposureTier::Brokered, None) => Err(LendError::BadInput(
            "a brokered key needs the hosts it may be sent to",
        )),
        (_, Some(_)) => Err(LendError::BadInput("only a brokered key has a destination")),
        (_, None) => Ok(()),
    }
}

/// Whether `host` names Keyholder itself, its broker or its vault, at any port.
pub(crate) fn is_own(own_hosts: &[String], host: &Host) -> bool {
    own_hosts
        .iter()
        .any(|o| o.eq_ignore_ascii_case(host.name()))
}

/// What a passkey signs about a destination: each part in words, and the hash of all of it.
pub(crate) fn destination_fields(
    d: &Destination,
) -> Result<Vec<(&'static str, String)>, LendError> {
    let mut out = d.describe();
    out.push(("one_use", "one request, which is one vault read".to_owned()));
    out.push(("destination_sha256", destination_sha256(d)?));
    Ok(out)
}

/// The hash of all of a destination, as a passkey signs it.
///
/// # Errors
///
/// If it can't be written as JSON.
pub fn destination_sha256(d: &Destination) -> Result<String, LendError> {
    let json = serde_json::to_string(d).map_err(kh_store::StoreError::from)?;
    Ok(crate::hex(&Sha256::digest(json.as_bytes())))
}

/// Adds the next version of a key's destination, with its event. Returns its row id.
pub(crate) async fn add_destination(
    tx: &mut WriteTx,
    key: KeyId,
    d: &Destination,
    by: PersonId,
    proof: Option<&ProofId>,
    now: i64,
) -> Result<i64, LendError> {
    let row = rows::insert_destination(tx.conn(), key, d, by, now).await?;
    let mut ev = event("key.destination_set", Actor::Person(by))
        .subject(key)
        .with("version", row.version)
        .with("sha256", crate::hex(&row.sha256));
    for (k, v) in d.describe() {
        // An event's data is bounded; the whole destination is in its own row.
        ev = ev.with(k, v.chars().take(1000).collect::<String>());
    }
    if let Some(p) = proof {
        ev = ev.with("step_up", p.as_str());
    }
    tx.append_event(ev).await?;
    Ok(row.id)
}

/// The step-up action that approves a request.
pub const APPROVE_ACTION: &str = "request.approve";

/// The fields the step-up adds before the action's own, which the check skips.
const BASE_FIELDS: &[&str] = &["action", "person", "person_name"];

/// The id of a stored step-up proof (`step_up_proofs.id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofId(String);

impl ProofId {
    /// A proof id, as the step-up returned it.
    ///
    /// # Errors
    ///
    /// [`LendError::BadInput`] for an empty or overlong id.
    pub fn new(id: impl Into<String>) -> Result<Self, LendError> {
        let id = id.into();
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(LendError::BadInput(
                "a step-up proof id is 1 to 64 visible characters",
            ));
        }
        Ok(Self(id))
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Checks, inside the caller's transaction, that `proof` is a step-up by `by` for `action` on
/// `subject`, that its stored terms hash matches its stored terms, and that those terms are the
/// fields as they are now.
pub(crate) async fn check_proof(
    conn: &mut SqliteConnection,
    proof: &ProofId,
    expected_action: &str,
    subject_id: &str,
    by: PersonId,
    fields: &[(&'static str, String)],
) -> Result<(), LendError> {
    let row = sqlx::query(
        "SELECT action, subject, person_id, terms_text, terms_hash FROM step_up_proofs WHERE id = ?",
    )
    .bind(proof.as_str())
    .fetch_optional(conn)
    .await?
    .ok_or(LendError::TermsChanged)?;
    let action: String = row.try_get("action")?;
    let subject: Option<String> = row.try_get("subject")?;
    let person: String = row.try_get("person_id")?;
    let text: String = row.try_get("terms_text")?;
    let hash: Vec<u8> = row.try_get("terms_hash")?;
    if action != expected_action
        || subject.as_deref() != Some(subject_id)
        || person != by.to_string()
    {
        return Err(LendError::TermsChanged);
    }
    let mut h = Sha256::new();
    h.update(b"keyholder.terms.v1\0");
    h.update(text.as_bytes());
    if h.finalize().as_slice() != hash.as_slice() {
        return Err(LendError::TermsChanged);
    }
    let pairs: Vec<(String, String)> =
        serde_json::from_str(&text).map_err(|_| LendError::TermsChanged)?;
    let signed_action = pairs
        .iter()
        .find(|(k, _)| k == "action")
        .map(|(_, v)| v.as_str());
    let signed_person = pairs
        .iter()
        .find(|(k, _)| k == "person")
        .map(|(_, v)| v.clone());
    if signed_action != Some(expected_action) || signed_person != Some(by.to_string()) {
        return Err(LendError::TermsChanged);
    }
    let own: Vec<(&str, &str)> = pairs
        .iter()
        .filter(|(k, _)| !BASE_FIELDS.contains(&k.as_str()))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let now: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
    if own != now {
        return Err(LendError::TermsChanged);
    }
    Ok(())
}
