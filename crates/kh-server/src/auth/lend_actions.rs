//! Step-up actions over the lending core: approving a request, and setting an identity's ceiling.
//!
//! Approving runs in three parts. The fields come from [`kh_lend::Lender::approval_fields`] (at
//! start, and again inside the finish transaction); `apply` is
//! [`kh_lend::Lender::approve_in`], which checks the proof row the finish just wrote; and once the
//! transaction commits, `after_commit` mints the token with [`kh_lend::Lender::issue`]. A new
//! key's value arrives only with the finish, goes straight to `issue`, and is never stored.

use std::sync::Arc;

use kh_core::broker::{Attach, Destination};
use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, RequestId};
use kh_core::model::{ExposureTier, Terms};
use kh_lend::{ApprovalInput, KeyFolder, LendError, NewKeyInput, ProofId, ValueSource};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row as _, SqliteConnection};
use zeroize::Zeroizing;

use super::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{WriteTx, ev};
use crate::lending::Lending;
use crate::screens::destination::DestinationForm;
use crate::web::error::{AppError, AppResult};

fn lending(ctx: &StepUpCtx) -> AppResult<&Arc<dyn Lending>> {
    ctx.lending
        .as_ref()
        .ok_or_else(|| AppError::Conflict("No vault is configured, so nothing can be lent.".into()))
}

/// The lending core's error for a person approving.
pub fn app_error(e: LendError) -> AppError {
    match e {
        LendError::Store(err) => AppError::Internal(err.into()),
        LendError::NotFound => AppError::NotFound,
        LendError::Vault(f) => {
            tracing::warn!(error = %f, "the vault failed while lending");
            AppError::Conflict(
                "The vault failed, so the loan was not issued. Its token, if any, is revoked."
                    .into(),
            )
        }
        LendError::BadInput(m) => AppError::bad(crate::screens::keys::sentence(m)),
        e
        @ (LendError::Destination(_) | LendError::Approval(_) | LendError::InvalidText { .. }) => {
            AppError::bad(e.to_string())
        }
        e => AppError::Conflict(e.to_string()),
    }
}

/// What the approver chose, as the browser sends it at start.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveBody {
    duration_secs: u32,
    uses: u32,
    #[serde(default)]
    new_key: Option<NewKeyBody>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKeyBody {
    name: String,
    #[serde(default)]
    folder: Option<FolderId>,
    tier: ExposureTier,
    #[serde(default)]
    admin: bool,
    /// Where it may be sent, and for what.
    destination: DestinationForm,
    /// `entered` (the approver gives the value with the finish) or `generated`.
    value_source: String,
}

fn approval_input(input: &Value) -> AppResult<ApprovalInput> {
    let b: ApproveBody = serde_json::from_value(input.clone())
        .map_err(|_| AppError::bad("The approval's terms are not valid."))?;
    let terms = Terms::new(b.duration_secs, b.uses)
        .ok_or_else(|| AppError::bad("A loan needs at least one second and one use."))?;
    let new_key = match b.new_key {
        None => None,
        Some(n) => {
            let value_source = match n.value_source.as_str() {
                "entered" => ValueSource::Entered,
                "generated" => ValueSource::Generated,
                _ => return Err(AppError::bad("A new key's value is entered or generated.")),
            };
            let destination = n.destination.read(None).map_err(AppError::bad)?;
            if value_source == ValueSource::Generated
                && matches!(destination.attach(), Attach::Basic { username: None })
            {
                return Err(AppError::bad(
                    "Give the username and password. Keyholder cannot generate a username.",
                ));
            }
            let name = crate::util::clean_line(&n.name, 120)
                .ok_or_else(|| AppError::bad("Give the new key a name, up to 120 characters."))?;
            Some(NewKeyInput {
                name,
                destination: Some(destination),
                folder: n.folder,
                tier: n.tier,
                admin: n.admin,
                value_source,
            })
        }
    };
    Ok(ApprovalInput { terms, new_key })
}

fn input_json(a: &ApprovalInput) -> Value {
    let mut v = json!({ "duration_secs": a.terms.duration_secs, "uses": a.terms.uses });
    if let Some(n) = &a.new_key {
        v["new_key"] = json!({
            "name": n.name,
            "folder": n.folder.map(|f| f.to_string()),
            "tier": n.tier.as_str(),
            "admin": n.admin,
            "destination": n.destination.as_ref().map(DestinationForm::of),
            "value_source": match n.value_source {
                ValueSource::Entered => "entered",
                _ => "generated",
            },
        });
    }
    v
}

fn request_id(ctx: &StepUpCtx) -> AppResult<RequestId> {
    ctx.subject
        .as_deref()
        .and_then(|s| RequestId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

/// Approve a pending request, perhaps with lower terms, and for a new key, save it.
#[derive(Debug)]
pub struct RequestApprove;

impl StepUpAction for RequestApprove {
    fn name(&self) -> &'static str {
        kh_lend::APPROVE_ACTION
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| RequestId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which request?"))?;
        let a = approval_input(&input)?;
        Ok((Some(id.to_string()), input_json(&a)))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let input = approval_input(&ctx.input)?;
            l.approval_fields(conn, request_id(ctx)?, &input)
                .await
                .map_err(app_error)
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let input = approval_input(&ctx.input)?;
            let proof = ProofId::new(proof_id).map_err(app_error)?;
            let a = l
                .approve_in(tx, request_id(ctx)?, ctx.person, &input, &proof)
                .await
                .map_err(app_error)?;
            Ok(json!({
                "request": a.request.to_string(),
                "loan": a.loan.to_string(),
                "key": a.key.to_string(),
            }))
        })
    }

    fn takes_value(&self, ctx: &StepUpCtx) -> bool {
        approval_input(&ctx.input).is_ok_and(|a| {
            a.new_key
                .is_some_and(|n| n.value_source == ValueSource::Entered)
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        mut reply: Value,
        value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let input = approval_input(&ctx.input)?;
            let loan = reply["loan"]
                .as_str()
                .and_then(|s| LoanId::parse(s).ok())
                .ok_or_else(|| AppError::Internal(anyhow::anyhow!("approval gave no loan")))?;
            // The finish already checked that a value came exactly when one is entered.
            let value = match input.new_key.as_ref().map(|n| &n.value_source) {
                Some(ValueSource::Generated) => Some(Zeroizing::new(crate::util::b64url(
                    &crate::util::random_bytes::<32>(),
                ))),
                _ => value,
            };
            // A failure here has already ended the loan as lost (and removed a valueless new
            // key); the approval itself stands in the records.
            let issued = l.issue(loan, value).await;
            match issued {
                Ok(v) => {
                    reply["state"] = json!(v.state.as_str());
                    Ok(reply)
                }
                Err(e) => Err(app_error(e)),
            }
        })
    }
}

/// The limits a ceiling may hold, the vault's own.
pub(crate) fn check_ceiling(c: &Ceiling) -> AppResult<()> {
    let t = c.max_terms;
    if !(kh_lend::MIN_DURATION_SECS..=kh_lend::MAX_DURATION_SECS).contains(&t.duration_secs)
        || !(1..=kh_lend::MAX_USES).contains(&t.uses)
    {
        return Err(AppError::bad(
            "A ceiling's longest loan is 1 minute to 24 hours, and its uses 1 to 1000.",
        ));
    }
    let rates = [c.max_requests_per_hour, c.max_refusals_per_hour];
    if rates
        .into_iter()
        .flatten()
        .any(|n| !(1..=100_000).contains(&n))
    {
        return Err(AppError::bad(
            "An hourly limit is 1 or more, or empty for Keyholder's own.",
        ));
    }
    if c.max_open_loans > 100 {
        return Err(AppError::bad("A ceiling allows at most 100 open loans."));
    }
    Ok(())
}

pub(super) fn identity_id(ctx: &StepUpCtx) -> AppResult<IdentityId> {
    ctx.subject
        .as_deref()
        .and_then(|s| IdentityId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

/// Set an identity's ceiling. The signed terms hold the ceiling now and the one it becomes.
#[derive(Debug)]
pub struct IdentityCeiling;

impl StepUpAction for IdentityCeiling {
    fn name(&self) -> &'static str {
        "identity.ceiling"
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| IdentityId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which identity?"))?;
        let c: Ceiling = serde_json::from_value(input)
            .map_err(|_| AppError::bad("That ceiling is not valid."))?;
        check_ceiling(&c)?;
        Ok((Some(id.to_string()), serde_json::to_value(&c)?))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = identity_id(ctx)?;
            let row: Option<(String, String)> =
                sqlx::query_as("SELECT name, ceiling FROM identities WHERE id = ? AND id <> ?")
                    .bind(id.to_string())
                    .bind(kh_store::DELIVERIES_IDENTITY)
                    .fetch_optional(&mut *conn)
                    .await?;
            let (name, was) = row.ok_or(AppError::NotFound)?;
            // Both in canonical form, so the same ceiling always signs the same.
            let was: Ceiling = serde_json::from_str(&was)?;
            let to: Ceiling = serde_json::from_value(ctx.input.clone())?;
            Ok(vec![
                ("identity", id.to_string()),
                ("identity_name", name),
                ("ceiling_was", serde_json::to_string(&was)?),
                ("ceiling", serde_json::to_string(&to)?),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let id = identity_id(ctx)?;
            let to: Ceiling = serde_json::from_value(ctx.input.clone())?;
            sqlx::query("UPDATE identities SET ceiling = ? WHERE id = ?")
                .bind(serde_json::to_string(&to)?)
                .bind(id.to_string())
                .execute(tx.conn())
                .await?;
            tx.append_event(ev(
                "identity.ceiling_set",
                Actor::Person(ctx.person),
                Some(id.to_string()),
                json!({ "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "identity": id.to_string() }))
        })
    }
}

/// Let lending start again after "Shut it all down". It gives access back, so it needs a passkey.
/// Identities stay paused; each is resumed on its own.
#[derive(Debug)]
pub struct LendingReopen;

impl StepUpAction for LendingReopen {
    fn name(&self) -> &'static str {
        "lending.reopen"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        _ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let row: Option<(Option<i64>, Option<String>)> =
                sqlx::query_as("SELECT shut_down_at, shut_down_by FROM lending_state WHERE id = 1")
                    .fetch_optional(&mut *conn)
                    .await?;
            match row {
                Some((Some(at), Some(by))) => Ok(vec![
                    ("shut_down_at_ms", at.to_string()),
                    ("shut_down_by", by),
                ]),
                _ => Err(AppError::Conflict("Lending is not shut down.".into())),
            }
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        _proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let reopened = l.reopen_in(tx, ctx.person).await.map_err(app_error)?;
            Ok(json!({ "reopened": reopened }))
        })
    }
}

/// Acknowledge vault drift: the person has checked the vault, and lending may start again. It gives access back,
/// so it needs a passkey. The next drift check, within a minute, halts again if the difference is still there.
#[derive(Debug)]
pub struct VaultDriftAck;

impl StepUpAction for VaultDriftAck {
    fn name(&self) -> &'static str {
        "vault.drift_ack"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        _ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let row: Option<(Option<i64>, Option<String>)> =
                sqlx::query_as("SELECT drift_at, drift_summary FROM lending_state WHERE id = 1")
                    .fetch_optional(&mut *conn)
                    .await?;
            match row {
                Some((Some(at), summary)) => Ok(vec![
                    ("drift_at_ms", at.to_string()),
                    ("drift", summary.unwrap_or_default()),
                ]),
                _ => Err(AppError::Conflict("No vault drift is waiting.".into())),
            }
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let done = sqlx::query(
                "UPDATE lending_state SET drift_at = NULL, drift_summary = NULL
                 WHERE id = 1 AND drift_at IS NOT NULL",
            )
            .execute(tx.conn())
            .await?
            .rows_affected();
            if done == 0 {
                return Err(AppError::Conflict("No vault drift is waiting.".into()));
            }
            tx.append_event(ev(
                "vault.drift_acknowledged",
                Actor::Person(ctx.person),
                None,
                json!({ "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "acknowledged": true }))
        })
    }
}

/// Acknowledge what the audit match found: the person has looked into each finding, and lending may start again.
#[derive(Debug)]
pub struct AuditAck;

impl StepUpAction for AuditAck {
    fn name(&self) -> &'static str {
        "audit.ack"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        _ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let open = kh_lend::audit::open_findings(conn).await?;
            let Some(last) = open.last() else {
                return Err(AppError::Conflict("No audit finding is waiting.".into()));
            };
            // The newest number is signed too, so a finding that came in after the page was read is never
            // acknowledged unseen, even when the list is cut short.
            Ok(vec![
                ("findings", open.len().to_string()),
                ("last_finding", last.id.to_string()),
                ("found_utc", crate::audit::describe(&open, 0)),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let n = kh_lend::audit::acknowledge_in(tx, ctx.person, proof_id, kh_store::now_ms())
                .await
                .map_err(app_error)?;
            if n == 0 {
                return Err(AppError::Conflict("No audit finding is waiting.".into()));
            }
            Ok(json!({ "acknowledged": n }))
        })
    }
}

/// Say that a person has seen which parts of the vault's audit log were missed. Lending was never halted by it; the
/// notice on Now goes away. It takes a passkey so that a stolen session can't hide it.
#[derive(Debug)]
pub struct AuditGapSeen;

impl StepUpAction for AuditGapSeen {
    fn name(&self) -> &'static str {
        "audit.gap_seen"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        _ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let gaps = kh_lend::audit::unseen_gaps(conn).await?;
            let Some(last) = gaps.last() else {
                return Err(AppError::Conflict(NO_GAP.into()));
            };
            // As for findings: one that came in after the page was read is not signed away unseen.
            Ok(vec![
                ("parts_missed", gaps.len().to_string()),
                ("last_event", last.id.to_string()),
                ("missed_utc", crate::audit::describe(&gaps, 0)),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let n = kh_lend::audit::gaps_seen_in(tx, ctx.person, proof_id)
                .await
                .map_err(app_error)?;
            if n == 0 {
                return Err(AppError::Conflict(NO_GAP.into()));
            }
            Ok(json!({ "seen": n }))
        })
    }
}

const NO_GAP: &str = "Nothing in the vault's log is waiting to be seen.";

/// Accept that the event log and its outside copy differ, as after restoring a backup, and let lending go on. The outside
/// copy keeps what it had, and this approval is what later checks look for.
#[derive(Debug)]
pub struct AnchorAck;

impl StepUpAction for AnchorAck {
    fn name(&self) -> &'static str {
        "anchor.ack"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        _ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let s = crate::anchor::state(conn).await?;
            match (s.halted_at, s.finding, s.next_from) {
                (Some(at), Some(finding), Some(from)) => Ok(vec![
                    ("halted_at_ms", at.to_string()),
                    ("finding", finding),
                    ("log_agrees_up_to_event", from.to_string()),
                ]),
                _ => Err(AppError::Conflict("No log mismatch is waiting.".into())),
            }
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let s = crate::anchor::state(tx.conn()).await?;
            let (Some(finding), Some(epoch), Some(from)) = (s.finding, s.next_epoch, s.next_from)
            else {
                return Err(AppError::Conflict("No log mismatch is waiting.".into()));
            };
            sqlx::query(
                "UPDATE anchor_state SET epoch = ?, from_seq = ?, confirmed_seq = NULL, confirmed_at = NULL,
                     halted_at = NULL, finding = NULL, next_epoch = NULL, next_from = NULL
                 WHERE id = 1",
            )
            .bind(epoch)
            .bind(from)
            .execute(tx.conn())
            .await?;
            tx.append_event(ev(
                "anchor.restarted",
                Actor::Person(ctx.person),
                None,
                json!({ "epoch": epoch, "from": from, "finding": finding, "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "acknowledged": true }))
        })
    }
}

/// Resume a paused identity. It gives access back, so it needs a passkey.
#[derive(Debug)]
pub struct IdentityResume;

impl StepUpAction for IdentityResume {
    fn name(&self) -> &'static str {
        "identity.resume"
    }

    fn prepare(
        &self,
        subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| IdentityId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which identity?"))?;
        Ok((Some(id.to_string()), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = identity_id(ctx)?;
            let row: Option<(String, Option<i64>, Option<String>)> = sqlx::query_as(
                "SELECT name, paused_at, paused_reason FROM identities WHERE id = ? AND id <> ?",
            )
            .bind(id.to_string())
            .bind(kh_store::DELIVERIES_IDENTITY)
            .fetch_optional(&mut *conn)
            .await?;
            let (name, at, reason) = row.ok_or(AppError::NotFound)?;
            let at = at.ok_or_else(|| AppError::Conflict("This identity is not paused.".into()))?;
            Ok(vec![
                ("identity", id.to_string()),
                ("identity_name", name),
                ("paused_at_ms", at.to_string()),
                ("paused_reason", reason.unwrap_or_default()),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        _proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let id = identity_id(ctx)?;
            let resumed = l
                .resume_identity_in(tx, id, ctx.person)
                .await
                .map_err(app_error)?;
            Ok(json!({ "identity": id.to_string(), "resumed": resumed }))
        })
    }
}

/// Replace a key's value after it was rotated at its service. A swapped value can send an agent
/// somewhere else (a webhook secret, say), so it needs a passkey. The terms are the key's facts
/// now, including when it was last rotated; the value arrives only with the finish and goes
/// straight to the vault in `after_commit`. Refused while the key is out on a loan.
#[derive(Debug)]
pub struct KeyReplaceValue;

fn key_id(ctx: &StepUpCtx) -> AppResult<KeyId> {
    ctx.subject
        .as_deref()
        .and_then(|s| KeyId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

impl StepUpAction for KeyReplaceValue {
    fn name(&self) -> &'static str {
        kh_lend::REPLACE_ACTION
    }

    fn prepare(
        &self,
        subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| KeyId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which key?"))?;
        Ok((Some(id.to_string()), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            l.replace_value_fields(conn, key_id(ctx)?)
                .await
                .map_err(app_error)
        })
    }

    fn apply<'a>(
        &'a self,
        _tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        // Nothing changes here: the value is written, and the key marked rotated, only once the
        // vault has it, in `after_commit`.
        Box::pin(async move { Ok(json!({ "key": key_id(ctx)?.to_string(), "proof": proof_id })) })
    }

    fn takes_value(&self, _ctx: &StepUpCtx) -> bool {
        true
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let key = key_id(ctx)?;
            let proof = reply["proof"]
                .as_str()
                .ok_or_else(|| AppError::Internal(anyhow::anyhow!("the step-up gave no proof")))
                .and_then(|p| ProofId::new(p).map_err(app_error))?;
            let value = value.ok_or_else(|| AppError::bad("Give the new value."))?;
            l.replace_value(key, ctx.person, &proof, value)
                .await
                .map_err(|e| match e {
                    LendError::Vault(f) => {
                        tracing::warn!(error = %f, "the vault failed to take a replaced value");
                        AppError::Conflict(
                            "The vault did not take the new value, so nothing changed. Try again."
                                .into(),
                        )
                    }
                    e => app_error(e),
                })?;
            // The services that have the old value: their machines are asked now, and the owner sees what they would do.
            // The value is changed whether this works or not, and the page can ask again.
            let mut reply = json!({ "key": key.to_string(), "replaced": true });
            let asked = l.delivery_renew_ask(key, ctx.person).await;
            if let Err(e) = &asked {
                tracing::warn!(error = %e, "the machines weren't asked to deliver a changed value");
            }
            if !matches!(asked, Ok(0)) {
                reply["next"] = json!(format!("/keys/{key}/deliveries"));
            }
            Ok(reply)
        })
    }
}

/// Set where a key may be sent, how, and for what. The signed terms name every part of it and the
/// version it replaces. Loans already out keep the version they were approved for.
#[derive(Debug)]
pub struct KeyDestination;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationBody {
    destination: DestinationForm,
}

fn destination_input(input: &Value) -> AppResult<Destination> {
    let b: DestinationBody = serde_json::from_value(input.clone())
        .map_err(|_| AppError::bad("That destination is not valid."))?;
    b.destination.read(None).map_err(AppError::bad)
}

impl StepUpAction for KeyDestination {
    fn name(&self) -> &'static str {
        kh_lend::DESTINATION_ACTION
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| KeyId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which key?"))?;
        let d = destination_input(&input)?;
        let input = json!({ "destination": DestinationForm::of(&d) });
        Ok((Some(id.to_string()), input))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let to = destination_input(&ctx.input)?;
            l.destination_fields(conn, key_id(ctx)?, &to)
                .await
                .map_err(app_error)
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let to = destination_input(&ctx.input)?;
            let proof = ProofId::new(proof_id).map_err(app_error)?;
            let key = key_id(ctx)?;
            l.set_destination_in(tx, key, ctx.person, &to, &proof)
                .await
                .map_err(app_error)?;
            Ok(json!({ "key": key.to_string() }))
        })
    }
}

/// Move a key to another folder, an existing or a new one. An AI may be allowed to ask for all that is in a folder, so
/// this can widen what an AI may ask for. The signed terms name the AIs that gain or lose the key, and the loans that end.
#[derive(Debug)]
pub struct KeyMove;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MoveBody {
    /// An id, `new` for a new folder, or empty for none.
    folder: String,
    #[serde(default)]
    new_folder: String,
}

fn move_input(input: &Value) -> AppResult<KeyFolder> {
    let b: MoveBody =
        serde_json::from_value(input.clone()).map_err(|_| AppError::bad("Choose a folder."))?;
    crate::screens::keys::folder_choice(&b.folder, &b.new_folder).map_err(AppError::bad)
}

impl StepUpAction for KeyMove {
    fn name(&self) -> &'static str {
        kh_lend::MOVE_ACTION
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| KeyId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which key?"))?;
        move_input(&input)?;
        Ok((Some(id.to_string()), input))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let to = move_input(&ctx.input)?;
            l.move_fields(conn, key_id(ctx)?, &to)
                .await
                .map_err(app_error)
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let to = move_input(&ctx.input)?;
            let proof = ProofId::new(proof_id).map_err(app_error)?;
            let key = key_id(ctx)?;
            let ended = l
                .move_key_in(tx, key, ctx.person, &to, &proof)
                .await
                .map_err(app_error)?;
            Ok(json!({ "key": key.to_string(), "ended": ended }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let ended: Vec<LoanId> = serde_json::from_value(reply["ended"].clone())
                .map_err(|e| AppError::Internal(e.into()))?;
            lending(ctx)?.moved(&ended).await.map_err(app_error)?;
            Ok(reply)
        })
    }
}

/// Let a loan go on after it paused at one of its hourly limits. It gives access back, so it
/// needs a passkey. The loan keeps the terms it was approved with.
#[derive(Debug)]
pub struct LoanResume;

fn loan_id(ctx: &StepUpCtx) -> AppResult<LoanId> {
    ctx.subject
        .as_deref()
        .and_then(|s| LoanId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

impl StepUpAction for LoanResume {
    fn name(&self) -> &'static str {
        "loan.resume"
    }

    fn prepare(
        &self,
        subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| LoanId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which loan?"))?;
        Ok((Some(id.to_string()), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = loan_id(ctx)?;
            let row = sqlx::query(
                "SELECT i.name AS who, k.name AS key_name, l.state, l.paused_reason, l.uses_made,
                        l.max_uses, l.expires_at
                   FROM loans l
                   JOIN identities i ON i.id = l.identity_id
                   JOIN keys k ON k.id = l.key_id
                  WHERE l.id = ?",
            )
            .bind(id.to_string())
            .fetch_optional(&mut *conn)
            .await?
            .ok_or(AppError::NotFound)?;
            if row.try_get::<String, _>("state")? != "paused" {
                return Err(AppError::Conflict("This loan is not paused.".into()));
            }
            Ok(vec![
                ("loan", id.to_string()),
                ("identity_name", row.try_get("who")?),
                ("key_name", row.try_get("key_name")?),
                (
                    "paused_reason",
                    row.try_get::<Option<String>, _>("paused_reason")?
                        .unwrap_or_default(),
                ),
                ("max_uses", row.try_get::<i64, _>("max_uses")?.to_string()),
                ("uses_made", row.try_get::<i64, _>("uses_made")?.to_string()),
                (
                    "expires_at_ms",
                    row.try_get::<i64, _>("expires_at")?.to_string(),
                ),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        _proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let l = lending(ctx)?;
            let id = loan_id(ctx)?;
            l.resume_loan_in(tx, id, ctx.person)
                .await
                .map_err(app_error)?;
            Ok(json!({ "loan": id.to_string() }))
        })
    }
}
