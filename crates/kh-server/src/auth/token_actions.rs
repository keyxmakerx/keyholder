//! The step-up that gives an AI identity a bearer token, or replaces the one it has.

use kh_core::id::IdentityId;
use kh_core::net::Net;
use kh_lend::TokenTerms;
use kh_lend::tokens;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqliteConnection;

use super::lend_actions::{app_error, identity_id};
use super::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::WriteTx;
use crate::web::error::{AppError, AppResult};

/// Issue a token. The signed terms name how long it lasts, where it works from and which token it
/// ends. The token is in the finish's answer once, and only its hash is stored.
#[derive(Debug)]
pub struct TokenIssue;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    days: u32,
    /// An address, or an IPv6 /64. Empty or absent: the first address that uses the token.
    #[serde(default)]
    machine: Option<String>,
}

fn terms(input: &Value) -> AppResult<TokenTerms> {
    let i: Input = serde_json::from_value(input.clone())
        .map_err(|_| AppError::bad("Those token settings are not valid."))?;
    let machine = match i.machine.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(m) => Some(Net::parse(m).ok_or_else(|| {
            AppError::bad("Give the machine's IP address, such as 10.0.0.5, or leave it empty.")
        })?),
    };
    let t = TokenTerms {
        days: i.days,
        machine,
    };
    t.check().map_err(app_error)?;
    Ok(t)
}

impl StepUpAction for TokenIssue {
    fn name(&self) -> &'static str {
        "token.issue"
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .as_deref()
            .and_then(|s| IdentityId::parse(s).ok())
            .ok_or_else(|| AppError::bad("Which identity?"))?;
        let t = terms(&input)?;
        Ok((
            Some(id.to_string()),
            json!({ "days": t.days, "machine": t.machine.map(|m| m.to_string()) }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            let id = identity_id(ctx)?;
            let t = terms(&ctx.input)?;
            let name: Option<String> =
                sqlx::query_scalar("SELECT name FROM identities WHERE id = ? AND id <> ?")
                    .bind(id.to_string())
                    .bind(kh_store::DELIVERIES_IDENTITY)
                    .fetch_optional(&mut *conn)
                    .await?;
            let name = name.ok_or(AppError::NotFound)?;
            let old = tokens::current_token(conn, id).await.map_err(app_error)?;
            Ok(vec![
                ("identity", id.to_string()),
                ("identity_name", name),
                ("lasts_days", t.days.to_string()),
                (
                    "works_from",
                    t.machine.map_or_else(
                        || "the first address that uses it, within an hour".into(),
                        |m| m.to_string(),
                    ),
                ),
                ("replaces", old.map_or_else(|| "none".into(), |o| o.id)),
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
            let token = tokens::issue_token_in(
                tx,
                id,
                ctx.person,
                terms(&ctx.input)?,
                Some(proof_id),
                kh_store::now_ms(),
            )
            .await
            .map_err(app_error)?;
            Ok(json!({ "identity": id.to_string(), "token": token.as_str() }))
        })
    }
}
