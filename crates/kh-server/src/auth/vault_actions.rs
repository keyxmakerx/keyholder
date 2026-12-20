//! Step-up actions on the vault itself: entering one unseal share.
//!
//! A share is the finish's secret value, like a new key's: it is never part of the stored input, the terms or any
//! event, it lives in a `Zeroizing` string, and it goes to `sys/unseal` in one request after the proof commits.
//! The passkey signs the vault's address and the unseal progress it was shown, so a share typed into a page
//! that was pointed elsewhere, or that went stale, is refused. The event says only "share accepted, k of t".

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use kh_vault::unseal::{SealProgress, UnsealShare};
use kh_vault::{VaultClient, VaultError};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use zeroize::Zeroizing;

use super::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, WriteTx, ev};
use crate::web::error::{AppError, AppResult};
use crate::web::ratelimit::RateLimiter;

/// Wrong or malformed shares allowed per [`REFUSAL_WINDOW`], for the whole server: the vault is one.
pub const MAX_REFUSALS: usize = 5;
pub const REFUSAL_WINDOW: Duration = Duration::from_secs(15 * 60);
const BUCKET: &str = "vault-unseal-refused";
/// The limiter is global, so one fixed address stands for every caller.
const EVERYONE: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

fn refusals() -> &'static RateLimiter {
    static R: OnceLock<RateLimiter> = OnceLock::new();
    R.get_or_init(RateLimiter::default)
}

fn vault(ctx: &StepUpCtx) -> AppResult<&Arc<VaultClient>> {
    ctx.vault
        .as_ref()
        .ok_or_else(|| AppError::Conflict("No vault is configured.".into()))
}

fn refused_too_often() -> AppError {
    AppError::Conflict(
        "Too many wrong unseal keys. Wait 15 minutes, then check the key sheet and try again."
            .into(),
    )
}

fn progress_line(p: &SealProgress) -> String {
    format!("{} of {}", p.progress, p.threshold)
}

/// Enter one unseal share. Opening the vault gives access back, so it needs a passkey.
#[derive(Debug)]
pub struct VaultUnseal;

impl StepUpAction for VaultUnseal {
    fn name(&self) -> &'static str {
        "vault.unseal"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        if refusals().exhausted(BUCKET, EVERYONE, MAX_REFUSALS, REFUSAL_WINDOW) {
            return Err(refused_too_often());
        }
        Ok((None, json!({})))
    }

    fn fields<'a>(
        &'a self,
        _conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let v = vault(ctx)?;
            let p = v.seal_progress().await.map_err(|e| {
                tracing::warn!(error = %e, "could not read the vault's seal status");
                AppError::Conflict("The vault cannot be reached.".into())
            })?;
            if !p.initialized {
                return Err(AppError::Conflict(
                    "The vault has not been set up yet.".into(),
                ));
            }
            if !p.sealed {
                return Err(AppError::Conflict("The vault is already unsealed.".into()));
            }
            Ok(vec![
                ("vault", v.address().to_owned()),
                ("unseal_progress", progress_line(&p)),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        _tx: &'a mut WriteTx,
        _ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        // The share goes to the vault only once the proof has committed, in `after_commit`.
        Box::pin(async move { Ok(json!({ "proof": proof_id })) })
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
            let v = vault(ctx)?;
            let proof = reply["proof"].as_str().unwrap_or_default().to_owned();
            let refuse = |reason: &'static str| {
                ev(
                    "vault.unseal_refused",
                    Actor::Person(ctx.person),
                    None,
                    json!({ "proof": proof, "reason": reason }),
                )
            };
            let store = ctx
                .store
                .as_ref()
                .ok_or_else(|| AppError::Internal(anyhow::anyhow!("no store in the step-up")))?;
            let Some(typed) = value else {
                return Err(AppError::bad("Type one unseal key."));
            };
            let share = match UnsealShare::parse(typed) {
                Ok(s) => s,
                Err(e) => {
                    refusals().allow(BUCKET, EVERYONE, usize::MAX, REFUSAL_WINDOW);
                    store.append_event(refuse("not an unseal key")).await?;
                    return Err(AppError::bad(e.to_string()));
                }
            };
            if refusals().exhausted(BUCKET, EVERYONE, MAX_REFUSALS, REFUSAL_WINDOW) {
                return Err(refused_too_often());
            }
            let result = v.submit_unseal_share(&share).await;
            drop(share);
            match result {
                Ok(p) => {
                    store
                        .append_event(ev(
                            "vault.unseal_share",
                            Actor::Person(ctx.person),
                            None,
                            json!({
                                "proof": proof,
                                "progress": p.progress,
                                "threshold": p.threshold,
                                "unsealed": !p.sealed,
                            }),
                        ))
                        .await?;
                    Ok(json!({
                        "progress": p.progress,
                        "threshold": p.threshold,
                        "unsealed": !p.sealed,
                    }))
                }
                Err(VaultError::Status { status: 400, .. }) => {
                    // A wrong set of shares: the vault refuses at the threshold and starts the attempt over.
                    refusals().allow(BUCKET, EVERYONE, usize::MAX, REFUSAL_WINDOW);
                    store
                        .append_event(refuse("the vault refused the keys"))
                        .await?;
                    Err(AppError::Conflict(
                        "The vault refused these unseal keys and started over. Enter them again from the key sheet."
                            .into(),
                    ))
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the vault did not take an unseal key");
                    Err(AppError::Conflict(
                        "The vault did not answer. Nothing was entered; try again.".into(),
                    ))
                }
            }
        })
    }
}
