//! Alert channels after setup: adding one, removing one and choosing what it gets each need a passkey, and sending a test
//! doesn't.
//!
//! A channel's URL is a credential, so it is never part of the signed terms, the ceremony or an event. The terms name
//! the server it is on. The URL itself comes with the finish, like a key's new value, and must be on that server.

use axum::Form;
use axum::extract::State;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use zeroize::Zeroizing;

use super::people;
use super::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::alerts::{self, ChannelKind, Weight};
use crate::events::{Actor, PersonId, WriteTx, ev};
use crate::util::clean_line;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, ClientIp, see_other};

/// Channels are the instance's, not one person's.
async fn owner_only(conn: &mut SqliteConnection, person: &PersonId) -> AppResult<()> {
    match people::get(conn, person).await? {
        Some(p) if p.role == "owner" => Ok(()),
        _ => Err(AppError::forbidden(
            "Only an owner can change alert channels.",
        )),
    }
}

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// Add an alert channel. The finish carries its URL.
#[derive(Debug)]
pub struct ChannelAdd;

impl StepUpAction for ChannelAdd {
    fn name(&self) -> &'static str {
        "alerts.add"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let kind = ChannelKind::parse(text(&input, "kind"))
            .ok_or_else(|| AppError::bad("Pick webhook or ntfy."))?;
        let name = clean_line(text(&input, "name"), 64)
            .ok_or_else(|| AppError::bad("Give the channel a short name."))?;
        let server = alerts::validate_url(text(&input, "server")).map_err(AppError::bad)?;
        Ok((
            None,
            json!({
                "kind": kind.as_str(),
                "name": name,
                "server": alerts::safe_url(server.as_str()),
            }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            owner_only(conn, &ctx.person).await?;
            if ctx.app.alert_key.is_none() {
                return Err(AppError::Conflict(alerts::NO_KEY.into()));
            }
            Ok(["kind", "name", "server"]
                .map(|f| (f, text(&ctx.input, f).to_owned()))
                .into())
        })
    }

    fn apply<'a>(
        &'a self,
        _tx: &'a mut WriteTx,
        _ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        // The URL comes only after the proof is stored.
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
            let app = &ctx.app;
            let value = value.ok_or_else(|| AppError::bad("Give the channel's URL."))?;
            let url = alerts::validate_url(&value).map_err(AppError::bad)?;
            if alerts::safe_url(url.as_str()) != text(&ctx.input, "server") {
                return Err(AppError::bad(
                    "That URL is not on the server you approved. Try again.",
                ));
            }
            let kind = ChannelKind::parse(text(&ctx.input, "kind")).ok_or(AppError::NotFound)?;
            let name = text(&ctx.input, "name");
            let key = app
                .alert_key
                .as_ref()
                .ok_or_else(|| AppError::Conflict(alerts::NO_KEY.into()))?;
            let mut tx = app.store.begin_write().await?;
            let id = alerts::add(tx.conn(), key, kind, name, &url).await?;
            tx.append_event(ev(
                "alerts.channel_added",
                Actor::Person(ctx.person),
                Some(id.clone()),
                json!({ "kind": kind.as_str(), "name": name, "host": url.host_str(), "proof": reply["proof"] }),
            ))
            .await?;
            tx.commit().await?;
            // To the others because someone may be adding a place to read alerts, and to the new one to show it works.
            alerts::notify_soon(
                app,
                Weight::Important,
                "Keyholder: alert channel added",
                format!(
                    "The channel {name} now gets every alert. If this was not you, remove it in Settings."
                ),
            );
            Ok(json!({ "next": "/settings" }))
        })
    }
}

/// Remove an alert channel, and say so on all of them. It needs a passkey although it gives nothing away: without
/// alerts, everything else someone does goes unseen.
#[derive(Debug)]
pub struct ChannelRemove;

impl StepUpAction for ChannelRemove {
    fn name(&self) -> &'static str {
        "alerts.remove"
    }

    fn prepare(
        &self,
        subject: Option<String>,
        _input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .filter(|s| s.len() <= 64)
            .ok_or_else(|| AppError::bad("Which channel?"))?;
        Ok((Some(id), json!({})))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            owner_only(conn, &ctx.person).await?;
            let id = ctx.subject.as_deref().unwrap_or_default();
            let ch = alerts::get(conn, None, id)
                .await?
                .ok_or(AppError::NotFound)?;
            Ok(vec![
                ("channel", ch.id.clone()),
                ("kind", ch.kind.clone()),
                ("name", ch.name.clone()),
                ("server", ch.safe_url()),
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
            let app = &ctx.app;
            let id = ctx.subject.clone().unwrap_or_default();
            let ch = alerts::get(tx.conn(), app.alert_key.as_ref(), &id)
                .await?
                .ok_or(AppError::NotFound)?;
            alerts::remove(tx.conn(), &id).await?;
            tx.append_event(ev(
                "alerts.channel_removed",
                Actor::Person(ctx.person),
                Some(id),
                json!({ "name": ch.name, "proof": proof_id }),
            ))
            .await?;
            // The removed channel hears it as well: it may be the only one.
            let (http, name) = (app.http.clone(), ch.name.clone());
            tokio::spawn(async move {
                let _ = alerts::send(&http, &ch, REMOVED, &removed_message(&ch.name)).await;
            });
            Ok(json!({ "name": name }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            alerts::notify_soon(
                &ctx.app,
                Weight::Important,
                REMOVED,
                removed_message(text(&reply, "name")),
            );
            Ok(json!({ "next": "/settings" }))
        })
    }
}

const REMOVED: &str = "Keyholder: alert channel removed";

fn removed_message(name: &str) -> String {
    format!(
        "The channel {name} gets no more alerts. If this was not you, someone has one of your passkeys: remove it in \
         Settings now."
    )
}

/// Choose whether a channel gets every alert or only the important ones. It needs a passkey, and every channel hears of
/// it, for the same reason as removing one: it can hide what someone does.
#[derive(Debug)]
pub struct ChannelScope;

fn important_only(input: &Value) -> bool {
    input["important_only"] == true
}

impl StepUpAction for ChannelScope {
    fn name(&self) -> &'static str {
        "alerts.scope"
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .filter(|s| s.len() <= 64)
            .ok_or_else(|| AppError::bad("Which channel?"))?;
        let only = input["important_only"]
            .as_bool()
            .ok_or_else(|| AppError::bad("Pick every alert or only the important ones."))?;
        Ok((Some(id), json!({ "important_only": only })))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            owner_only(conn, &ctx.person).await?;
            let id = ctx.subject.as_deref().unwrap_or_default();
            let ch = alerts::get(conn, None, id)
                .await?
                .ok_or(AppError::NotFound)?;
            let gets = if important_only(&ctx.input) {
                "important alerts only"
            } else {
                "every alert"
            };
            Ok(vec![
                ("channel", ch.id.clone()),
                ("kind", ch.kind.clone()),
                ("name", ch.name.clone()),
                ("server", ch.safe_url()),
                ("gets", gets.to_owned()),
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
            let ch = alerts::get(tx.conn(), None, &id)
                .await?
                .ok_or(AppError::NotFound)?;
            let only = important_only(&ctx.input);
            alerts::set_important_only(tx.conn(), &id, only).await?;
            tx.append_event(ev(
                "alerts.channel_scope",
                Actor::Person(ctx.person),
                Some(id),
                json!({ "name": ch.name, "important_only": only, "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "name": ch.name }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let gets = if important_only(&ctx.input) {
                "only important alerts"
            } else {
                "every alert"
            };
            alerts::notify_soon(
                &ctx.app,
                Weight::Important,
                "Keyholder: alert channel changed",
                format!(
                    "The channel {} now gets {gets}. If this was not you, someone has one of your passkeys: remove it \
                     in Settings now.",
                    text(&reply, "name")
                ),
            );
            Ok(json!({ "next": "/settings" }))
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct ChannelForm {
    id: String,
}

/// `POST /settings/alerts/test`: sends a test to one channel. How it went shows on the page.
pub async fn test(
    State(app): State<AppState>,
    s: Session,
    ip: ClientIp,
    Form(f): Form<ChannelForm>,
) -> AppResult<Response> {
    let person = super::routes::require_person(&s)?;
    if !app
        .limiter
        .allow("alert_test", ip.0, 10, std::time::Duration::from_secs(300))
    {
        return Err(AppError::TooMany);
    }
    owner_only(&mut *app.store.pool().acquire().await?, &person).await?;
    let (_, _) = alerts::test(
        &app,
        person,
        &f.id,
        "This is a test from Keyholder's Settings page. Real alerts will look like this.",
    )
    .await?;
    Ok(see_other("/settings#alerts"))
}
