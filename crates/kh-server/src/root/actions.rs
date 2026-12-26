//! The step-ups for root, folders, visits and deliveries on a machine. A machine's helper checks each of these signatures itself, so they are for owners
//! only, always need the passkey's PIN or fingerprint, and name nothing in their terms that a helper can't know.

use std::collections::{BTreeMap, BTreeSet};

use kh_core::id::{DeliveryId, FolderLoanId, HostId, KeyId, RootRunId, SshVisitId};
use kh_lend::LendError;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqliteConnection;

use super::{Rules, add_host, check_name_free, check_newest, next_policy, owner_keys, save_policy};
use crate::auth::lend_actions::app_error;
use crate::auth::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, WriteTx, ev};
use crate::util::clean_line;
use crate::web::error::{AppError, AppResult};

/// Name a machine and get its enrolment code.
#[derive(Debug)]
pub struct HostEnrol;

fn host_name(input: &Value) -> AppResult<String> {
    input
        .get("name")
        .and_then(Value::as_str)
        .and_then(|s| clean_line(s, 120))
        .ok_or_else(|| AppError::bad("Give the machine a name, up to 120 characters."))
}

impl StepUpAction for HostEnrol {
    fn name(&self) -> &'static str {
        "host.enrol"
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, _: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        Ok((None, json!({ "name": host_name(&input)? })))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let name = host_name(&ctx.input)?;
            check_name_free(conn, &name).await?;
            Ok(vec![("machine", name)])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let name = host_name(&ctx.input)?;
            let (id, code) = add_host(tx, &name, ctx.person, proof_id).await?;
            Ok(json!({ "host": id.to_string(), "code": code.shown().as_str() }))
        })
    }
}

/// Vouch for a passkey added after machines were enrolled.
#[derive(Debug)]
pub struct HostTrust;

impl StepUpAction for HostTrust {
    fn name(&self) -> &'static str {
        "host.trust"
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, _: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .filter(|s| s.len() <= 64)
            .ok_or_else(|| AppError::bad("Which passkey?"))?;
        Ok((Some(id), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = ctx.subject.as_deref().unwrap_or_default();
            let key = owner_keys(conn)
                .await?
                .into_iter()
                .find(|k| k.id == id)
                .ok_or(AppError::NotFound)?;
            Ok(vec![
                ("passkey", key.id.clone()),
                ("belongs_to", key.person.to_string()),
                ("fingerprint", key.fingerprint()),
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
            let id = ctx.subject.clone().unwrap_or_default();
            let signer: String =
                sqlx::query_scalar("SELECT passkey_id FROM step_up_proofs WHERE id = ?")
                    .bind(proof_id)
                    .fetch_one(tx.conn())
                    .await?;
            if signer == id {
                return Err(AppError::Conflict(
                    "A passkey can't vouch for itself. Use one that your machines already trust."
                        .into(),
                ));
            }
            sqlx::query(
                "INSERT INTO host_trusts (proof_id, passkey_id, created_at) VALUES (?, ?, ?)",
            )
            .bind(proof_id)
            .bind(&id)
            .bind(kh_store::now_ms())
            .execute(tx.conn())
            .await?;
            tx.append_event(ev(
                "host.trusted",
                Actor::Person(ctx.person),
                Some(id),
                json!({ "proof": proof_id, "vouched_by": signer }),
            ))
            .await?;
            Ok(json!({ "next": "/machines" }))
        })
    }
}

/// Sign the root policy for every machine.
#[derive(Debug)]
pub struct RootPolicy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyInput {
    /// The new rules, for each machine that changes. The others keep theirs.
    machines: BTreeMap<String, Rules>,
    /// The serial of the policy that the owner's page started from, so that two open pages can't undo each other.
    #[serde(default)]
    after: Option<i64>,
}

fn policy_input(input: &Value) -> AppResult<PolicyInput> {
    serde_json::from_value(input.clone())
        .map_err(|_| AppError::bad("The root policy is not in the expected form."))
}

fn changes(input: &Value) -> AppResult<BTreeMap<HostId, Rules>> {
    policy_input(input)?
        .machines
        .into_iter()
        .map(|(id, r)| {
            HostId::parse(&id)
                .map(|h| (h, r))
                .map_err(|_| AppError::NotFound)
        })
        .collect()
}

impl StepUpAction for RootPolicy {
    fn name(&self) -> &'static str {
        "root.policy"
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, _: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        changes(&input)?;
        Ok((None, input))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            if let Some(after) = policy_input(&ctx.input)?.after {
                check_newest(conn, after).await?;
            }
            let sections = next_policy(conn, &changes(&ctx.input)?).await?;
            let Some((_, first)) = sections.first() else {
                return Err(AppError::Conflict("Add a machine first.".into()));
            };
            let mut out = vec![("serial", first.serial.to_string())];
            // One for each machine. A helper looks for its own id, and learns no other machine's name.
            for (_, s) in &sections {
                out.push(("section", format!("{} {}", s.host, hex::encode(s.hash()))));
            }
            Ok(out)
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let sections = next_policy(tx.conn(), &changes(&ctx.input)?).await?;
            let serial = save_policy(tx, &sections, ctx.person, proof_id).await?;
            Ok(json!({ "serial": serial }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            // Helpers waiting for news hear of the new policy.
            if let Some(l) = &ctx.lending {
                l.root_decided();
            }
            Ok(reply)
        })
    }
}

/// Approve one run.
#[derive(Debug)]
pub struct RootApprove;

fn run_id(s: Option<&str>) -> AppResult<RootRunId> {
    s.and_then(|s| RootRunId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

fn lending(ctx: &StepUpCtx) -> AppResult<&dyn crate::lending::Lending> {
    ctx.lending
        .as_deref()
        .ok_or_else(|| AppError::Conflict("Keyholder isn't ready to approve this yet.".into()))
}

/// A refusal to approve a run, in words for the owner.
pub(crate) fn root_error(e: LendError) -> AppError {
    match e {
        LendError::TermsChanged => AppError::Conflict(
            "The root policy changed since this was asked for. The AI has to ask again.".into(),
        ),
        LendError::RequestDecided => {
            AppError::Conflict("This was already decided, or is over 15 minutes old.".into())
        }
        e => app_error(e),
    }
}

impl StepUpAction for RootApprove {
    fn name(&self) -> &'static str {
        kh_lend::ROOT_APPROVE_ACTION
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, _: Value) -> AppResult<(Option<String>, Value)> {
        Ok((Some(run_id(subject.as_deref())?.to_string()), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = run_id(ctx.subject.as_deref())?;
            let (_, doc) = lending(ctx)?
                .root_approvable(conn, id)
                .await
                .map_err(root_error)?;
            Ok(vec![("run", doc.text())])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let id = run_id(ctx.subject.as_deref())?;
            lending(ctx)?
                .root_approve_in(tx, id, ctx.person, proof_id)
                .await
                .map_err(root_error)?;
            Ok(json!({ "request": id.to_string(), "state": "approved" }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            lending(ctx)?.root_decided();
            Ok(reply)
        })
    }
}

/// Approve one folder loan, for as long as was asked or less.
#[derive(Debug)]
pub struct FolderApprove;

fn folder_id(s: Option<&str>) -> AppResult<FolderLoanId> {
    s.and_then(|s| FolderLoanId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

fn minutes(input: &Value) -> AppResult<u32> {
    input
        .get("minutes")
        .and_then(Value::as_u64)
        .and_then(|m| u32::try_from(m).ok())
        .ok_or_else(|| AppError::bad("For how many minutes?"))
}

impl StepUpAction for FolderApprove {
    fn name(&self) -> &'static str {
        kh_lend::FOLDER_APPROVE_ACTION
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        Ok((
            Some(folder_id(subject.as_deref())?.to_string()),
            json!({ "minutes": minutes(&input)? }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = folder_id(ctx.subject.as_deref())?;
            let minutes = minutes(&ctx.input)?;
            let (_, doc) = lending(ctx)?
                .folder_approvable(conn, id, minutes)
                .await
                .map_err(root_error)?;
            Ok(vec![
                ("folder", doc.text()),
                ("minutes", minutes.to_string()),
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
            let id = folder_id(ctx.subject.as_deref())?;
            lending(ctx)?
                .folder_approve_in(tx, id, minutes(&ctx.input)?, ctx.person, proof_id)
                .await
                .map_err(root_error)?;
            Ok(json!({ "request": id.to_string(), "state": "approved" }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            lending(ctx)?.root_decided();
            Ok(reply)
        })
    }
}

/// Let an AI into a machine over SSH, for as long as it asked or less.
#[derive(Debug)]
pub struct SshApprove;

fn visit_id(s: Option<&str>) -> AppResult<SshVisitId> {
    s.and_then(|s| SshVisitId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

impl StepUpAction for SshApprove {
    fn name(&self) -> &'static str {
        kh_lend::SSH_APPROVE_ACTION
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        Ok((
            Some(visit_id(subject.as_deref())?.to_string()),
            json!({ "minutes": minutes(&input)? }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = visit_id(ctx.subject.as_deref())?;
            let minutes = minutes(&ctx.input)?;
            let (_, doc) = lending(ctx)?
                .visit_approvable(conn, id, minutes)
                .await
                .map_err(root_error)?;
            Ok(vec![
                ("visit", doc.text()),
                ("minutes", minutes.to_string()),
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
            let id = visit_id(ctx.subject.as_deref())?;
            lending(ctx)?
                .visit_approve_in(tx, id, minutes(&ctx.input)?, ctx.person, proof_id)
                .await
                .map_err(root_error)?;
            Ok(json!({ "request": id.to_string(), "state": "approved" }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            lending(ctx)?.root_decided();
            Ok(reply)
        })
    }
}

/// Deliver one key's value to one service on a machine.
#[derive(Debug)]
pub struct DeliveryApprove;

fn delivery_id(s: Option<&str>) -> AppResult<DeliveryId> {
    s.and_then(|s| DeliveryId::parse(s).ok())
        .ok_or(AppError::NotFound)
}

impl StepUpAction for DeliveryApprove {
    fn name(&self) -> &'static str {
        kh_core::root::delivery::DELIVERY_APPROVE_ACTION
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, _: Value) -> AppResult<(Option<String>, Value)> {
        Ok((
            Some(delivery_id(subject.as_deref())?.to_string()),
            json!({}),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = delivery_id(ctx.subject.as_deref())?;
            let (_, doc) = lending(ctx)?
                .delivery_approvable(conn, id)
                .await
                .map_err(root_error)?;
            Ok(vec![("delivery", doc.text())])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let id = delivery_id(ctx.subject.as_deref())?;
            lending(ctx)?
                .delivery_approve_in(tx, id, ctx.person, proof_id)
                .await
                .map_err(root_error)?;
            Ok(json!({ "request": id.to_string(), "state": "approved" }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            lending(ctx)?.root_decided();
            Ok(reply)
        })
    }
}

/// Deliver a key's new value wherever the old one stands, with one signature for all of it.
#[derive(Debug)]
pub struct DeliveryRenew;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewBody {
    deliveries: BTreeSet<String>,
}

fn renewed(ctx: &StepUpCtx) -> AppResult<(KeyId, BTreeSet<DeliveryId>)> {
    let key = ctx.subject.as_deref().and_then(|s| KeyId::parse(s).ok());
    let b: RenewBody = serde_json::from_value(ctx.input.clone())
        .map_err(|_| AppError::bad("Which deliveries?"))?;
    let ids = b.deliveries.iter().map(|id| delivery_id(Some(id)));
    Ok((
        key.ok_or(AppError::NotFound)?,
        ids.collect::<AppResult<_>>()?,
    ))
}

impl StepUpAction for DeliveryRenew {
    fn name(&self) -> &'static str {
        kh_core::root::delivery::DELIVERY_RENEW_ACTION
    }

    fn for_root(&self) -> bool {
        true
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        Ok((subject, input))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let (key, ids) = renewed(ctx)?;
            let all = lending(ctx)?
                .delivery_renewable(conn, key, &ids)
                .await
                .map_err(root_error)?;
            let texts: Vec<String> = all.iter().map(|(_, d)| d.text()).collect();
            let list = kh_core::root::delivery::renewal_list(texts.iter().map(String::as_str));
            Ok(vec![("key", key.to_string()), ("deliveries", list)])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let (key, ids) = renewed(ctx)?;
            lending(ctx)?
                .delivery_renew_in(tx, key, &ids, ctx.person, proof_id)
                .await
                .map_err(root_error)?;
            Ok(json!({ "key": key.to_string(), "state": "approved" }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            lending(ctx)?.root_decided();
            Ok(reply)
        })
    }
}
