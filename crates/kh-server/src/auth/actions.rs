//! The actions that need a step-up. Add one by implementing [`StepUpAction`] and listing it in [`ALL`].

use serde_json::{Value, json};
use sqlx::SqliteConnection;
use time::Duration;

use super::people;
use super::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, WriteTx, ev};
use crate::screens::removed;
use crate::util::clean_line;
use crate::web::error::{AppError, AppResult};
use crate::web::session;

pub static ALL: &[&dyn StepUpAction] = &[
    &PasskeyAdd,
    &PasskeyRemove,
    &RecoveryRotate,
    &super::alert_actions::ChannelAdd,
    &super::alert_actions::ChannelRemove,
    &super::alert_actions::ChannelScope,
    &super::lend_actions::RequestApprove,
    &super::lend_actions::IdentityCeiling,
    &super::lend_actions::LendingReopen,
    &super::lend_actions::VaultDriftAck,
    &super::lend_actions::AuditAck,
    &super::lend_actions::AuditGapSeen,
    &super::lend_actions::AnchorAck,
    &super::vault_actions::VaultUnseal,
    &super::lend_actions::IdentityResume,
    &super::lend_actions::KeyReplaceValue,
    &super::lend_actions::KeyDestination,
    &super::lend_actions::KeyMove,
    &super::lend_actions::LoanResume,
    &super::token_actions::TokenIssue,
    &crate::root::actions::HostEnrol,
    &crate::root::actions::HostTrust,
    &crate::root::actions::RootPolicy,
    &crate::root::actions::RootApprove,
    &crate::root::actions::FolderApprove,
    &crate::root::actions::SshApprove,
    &crate::root::actions::DeliveryApprove,
    &crate::root::actions::DeliveryRenew,
    &crate::root::looks::ActivityShow,
    &crate::root::looks::ActivityGapSeen,
    &crate::watch::actions::WatchExpect,
    &crate::watch::actions::WatchConnect,
    &crate::watch::actions::WatchDisconnect,
];

pub fn find(name: &str) -> Option<&'static dyn StepUpAction> {
    ALL.iter().copied().find(|a| a.name() == name)
}

/// Add another passkey for the signed-in person. Approval yields a two-minute grant for one registration.
#[derive(Debug)]
pub struct PasskeyAdd;

impl StepUpAction for PasskeyAdd {
    fn name(&self) -> &'static str {
        "passkey.add"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let nick = input
            .get("nickname")
            .and_then(Value::as_str)
            .and_then(|s| clean_line(s, 64))
            .ok_or_else(|| {
                AppError::bad("Give the new passkey a short name, up to 64 characters.")
            })?;
        Ok((None, json!({ "nickname": nick })))
    }

    fn fields<'a>(
        &'a self,
        _conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let nick = ctx
                .input
                .get("nickname")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(vec![("nickname", nick)])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let nick = ctx
                .input
                .get("nickname")
                .and_then(Value::as_str)
                .unwrap_or("Passkey");
            let grant = people::save_ceremony(
                tx.conn(),
                &ctx.session_hash,
                "grant.passkey_add",
                Some(nick),
                proof_id,
                None,
                None,
                Duration::minutes(2),
            )
            .await?;
            Ok(json!({ "grant": grant }))
        })
    }
}

/// Remove one of the signed-in person's passkeys, never the last one.
#[derive(Debug)]
pub struct PasskeyRemove;

impl StepUpAction for PasskeyRemove {
    fn name(&self) -> &'static str {
        "passkey.remove"
    }

    fn prepare(
        &self,
        subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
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
            let keys = people::passkeys_for(conn, &ctx.person).await?;
            if keys.len() < 2 {
                return Err(AppError::Conflict(
                    "You can't remove your only passkey. Add another one first.".into(),
                ));
            }
            let k = keys.iter().find(|k| k.id == id).ok_or(AppError::NotFound)?;
            Ok(vec![
                ("passkey", k.id.clone()),
                ("nickname", k.nickname.clone()),
                ("created_at", k.created_at.clone()),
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
            let nickname: Option<String> =
                sqlx::query_scalar("SELECT nickname FROM passkeys WHERE id = ?")
                    .bind(&id)
                    .fetch_optional(tx.conn())
                    .await?;
            let out = removed::ids(tx.conn(), &ctx.person, Some(&id)).await?;
            if !people::delete_passkey(tx.conn(), &ctx.person, &id).await? {
                return Err(AppError::NotFound);
            }
            // The passkey may be in someone else's hands, so nothing it opened may outlive it. This session
            // stays only if a different passkey approved the removal.
            let signer: String =
                sqlx::query_scalar("SELECT passkey_id FROM step_up_proofs WHERE id = ?")
                    .bind(proof_id)
                    .fetch_one(tx.conn())
                    .await?;
            let keep = (signer != id).then_some(&ctx.session_hash);
            let ended = session::end_for_person(tx.conn(), &ctx.person, keep).await?;
            tx.append_event(ev(
                "auth.passkey_removed",
                Actor::Person(ctx.person),
                Some(id),
                json!({
                    "proof": proof_id,
                    "sessions_ended": ended,
                    "loans_out": out.keys.len(),
                    "folders_out": out.folders.len(),
                    "visits_out": out.visits.len(),
                    "deliveries_out": out.deliveries.len(),
                }),
            ))
            .await?;
            let out = out.keys.len() + out.folders.len() + out.visits.len() + out.deliveries.len();
            // Settings lists what is still out.
            let next = if keep.is_some() {
                "/settings"
            } else {
                "/login"
            };
            Ok(json!({ "next": next, "nickname": nickname, "out": out }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _value: Option<zeroize::Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            // Someone holding one passkey could remove the owner's others.
            let name = reply["nickname"].as_str().unwrap_or("without a name");
            let out = match reply["out"].as_u64() {
                None | Some(0) => String::new(),
                Some(1) => {
                    " One key or folder that it lent is still out: look at it under Settings."
                        .into()
                }
                Some(n) => format!(
                    " {n} keys or folders that it lent are still out: look at them under Settings."
                ),
            };
            crate::alerts::notify_soon(
                &ctx.app,
                crate::alerts::Weight::Important,
                "Keyholder: passkey removed",
                format!(
                    "The passkey {name} no longer works, and every other browser was logged out.{out} If this was not \
                     you and you can't log in, stop Keyholder and run keyholder recover on its machine."
                ),
            );
            Ok(json!({ "next": reply["next"] }))
        })
    }
}

/// Replace the recovery code. The new one is returned once and never stored.
#[derive(Debug)]
pub struct RecoveryRotate;

impl StepUpAction for RecoveryRotate {
    fn name(&self) -> &'static str {
        "recovery.rotate"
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
            let current = crate::recovery::current_code_id(conn)
                .await?
                .unwrap_or_else(|| "none".into());
            Ok(vec![("replaces", current)])
        })
    }

    fn apply<'a>(
        &'a self,
        tx: &'a mut WriteTx,
        ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let code = crate::recovery::replace_code(tx.conn(), true).await?;
            tx.append_event(ev(
                "recovery.code_replaced",
                Actor::Person(ctx.person),
                None,
                json!({ "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "recovery_code": code }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_valid_event_style() {
        let mut seen = std::collections::BTreeSet::new();
        for a in ALL {
            assert!(kh_core::EventKind::new(a.name()).is_some(), "{}", a.name());
            assert!(seen.insert(a.name()), "duplicate {}", a.name());
            assert!(find(a.name()).is_some());
        }
        assert!(find("request.approve").is_some());
        assert!(find("request.unknown").is_none());
    }
}
