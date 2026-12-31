//! What needs a passkey: saying that something is normal, since the watcher sees less after it, and connecting and
//! disconnecting the AI service that reviews.

use kh_core::desk::Secret;
use kh_core::id::FindingId;
use kh_core::watch::Rule;
use kh_core::watch::wire::{Connect, Format};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use url::Url;
use zeroize::Zeroizing;

use crate::auth::people;
use crate::auth::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, PersonId, WriteTx, ev};
use crate::util::random_bytes;
use crate::web::App;
use crate::web::error::{AppError, AppResult};

/// The most days something can be expected.
const MOST_DAYS: i64 = 90;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

async fn owner_only(conn: &mut SqliteConnection, person: &PersonId) -> AppResult<()> {
    match people::get(conn, person).await? {
        Some(p) if p.role == "owner" => Ok(()),
        _ => Err(AppError::forbidden(
            "Only an owner can change what is watched.",
        )),
    }
}

/// A rule's finding is normal for one AI and one program.
#[derive(Debug)]
pub struct WatchExpect;

struct Asked {
    identity: String,
    name: String,
    rule: Rule,
    program: String,
    days: i64,
}

/// The finding, if the program is one that it points at.
async fn asked(conn: &mut SqliteConnection, ctx: &StepUpCtx) -> AppResult<Asked> {
    let id = ctx.subject.as_deref().unwrap_or_default();
    let program = ctx.input["program"].as_str().unwrap_or_default();
    let (identity, name, kind): (String, String, String) = sqlx::query_as(
        "SELECT i.id, i.name, f.kind FROM watch_findings f JOIN identities i ON i.id = f.identity_id
          WHERE f.id = ? AND f.found_by = 'rule'",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(AppError::NotFound)?;
    let named: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM watch_lines l JOIN activity_programs p ON l.source = 'program' AND p.id = l.ref
                         WHERE l.finding_id = ?1 AND p.program = ?2)
             OR EXISTS (SELECT 1 FROM watch_lines l JOIN activity_files f ON l.source = 'file' AND f.id = l.ref
                         WHERE l.finding_id = ?1 AND f.program = ?2)",
    )
    .bind(id)
    .bind(program)
    .fetch_one(conn)
    .await?;
    if !named {
        return Err(AppError::bad("Pick a program that this finding names."));
    }
    Ok(Asked {
        identity,
        name,
        rule: Rule::parse(&kind).ok_or(AppError::NotFound)?,
        program: program.to_owned(),
        days: ctx.input["days"].as_i64().unwrap_or(1),
    })
}

impl StepUpAction for WatchExpect {
    fn name(&self) -> &'static str {
        "watch.expect"
    }

    fn prepare(&self, subject: Option<String>, input: Value) -> AppResult<(Option<String>, Value)> {
        let id = subject
            .and_then(|s| FindingId::parse(&s).ok())
            .ok_or_else(|| AppError::bad("Which finding?"))?;
        let program = input["program"]
            .as_str()
            .filter(|p| !p.is_empty() && p.chars().count() <= 300)
            .ok_or_else(|| AppError::bad("Which program?"))?;
        let days = input["days"]
            .as_i64()
            .filter(|d| (1..=MOST_DAYS).contains(d))
            .ok_or_else(|| AppError::bad("Give 1 to 90 days."))?;
        Ok((
            Some(id.to_string()),
            json!({ "program": program, "days": days }),
        ))
    }

    fn fields<'a>(
        &'a self,
        conn: &'a mut SqliteConnection,
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            owner_only(conn, &ctx.person).await?;
            let a = asked(conn, ctx).await?;
            Ok(vec![
                ("ai", a.name),
                ("ai_id", a.identity),
                ("no_longer_told_that_it", a.rule.words().to_owned()),
                ("rule", a.rule.as_str().to_owned()),
                ("with", a.program),
                ("days", a.days.to_string()),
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
            let a = asked(tx.conn(), ctx).await?;
            let now = kh_store::now_ms();
            // A newer answer takes the place of an older one.
            sqlx::query(
                "UPDATE watch_expected SET ended_at = ?1
                  WHERE identity_id = ?2 AND rule = ?3 AND program = ?4 AND ended_at IS NULL AND until > ?1",
            )
            .bind(now)
            .bind(&a.identity)
            .bind(a.rule.as_str())
            .bind(&a.program)
            .execute(tx.conn())
            .await?;
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO watch_expected (identity_id, rule, program, person_id, proof_id, created_at, until)
                 VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
            )
            .bind(&a.identity)
            .bind(a.rule.as_str())
            .bind(&a.program)
            .bind(ctx.person.to_string())
            .bind(proof_id)
            .bind(now)
            .bind(now + a.days * DAY_MS)
            .fetch_one(tx.conn())
            .await?;
            tx.append_event(ev(
                "watch.expected",
                Actor::Person(ctx.person),
                Some(a.identity),
                json!({ "expected": id, "kind": a.rule.as_str(), "days": a.days, "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "next": "/findings#expected" }))
        })
    }
}

/// Where Claude Code sends what it is given.
pub const CLAUDE_CODE_URL: &str = "https://api.anthropic.com";

/// Claude Code signs in by itself, in its own container. Keyholder neither asks for that login nor gets it.
fn has_key(input: &Value) -> bool {
    input["format"] != Format::ClaudeCode.as_str()
}

/// The address of a service: https, a host by its name, and maybe a path. Not one of Keyholder's own.
fn service_url(app: &App, s: &str) -> AppResult<Url> {
    let bad = |why: &str| AppError::bad(why.to_owned());
    let url = Url::parse(s.trim().trim_end_matches('/'))
        .ok()
        .filter(|u| s.len() <= 300 && u.scheme() == "https")
        .ok_or_else(|| bad("Give the service's address, beginning with https://."))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(bad(
            "Give the address alone. The key has a field of its own.",
        ));
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return Err(bad("Give the service's name, not an IP address."));
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some((whose, _)) = app.cfg.own_hosts().iter().find(|(_, h)| *h == host) {
        return Err(AppError::bad(format!(
            "That is the address of {whose}. Nothing is sent there."
        )));
    }
    Ok(url)
}

/// Connect the AI service that reviews, or another one in its place. The finish carries its key, which goes to
/// `kh-watcher` and is kept nowhere else.
#[derive(Debug)]
pub struct WatchConnect;

impl StepUpAction for WatchConnect {
    fn name(&self) -> &'static str {
        "watch.connect"
    }

    fn prepare(
        &self,
        _subject: Option<String>,
        input: Value,
    ) -> AppResult<(Option<String>, Value)> {
        let format = input["format"]
            .as_str()
            .and_then(Format::parse)
            .ok_or_else(|| AppError::bad("Pick how the service is asked."))?;
        let model = input["model"]
            .as_str()
            .map(str::trim)
            .filter(|m| {
                (1..=100).contains(&m.len())
                    && m.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.:/@".contains(c))
            })
            .ok_or_else(|| AppError::bad("Give the model's name as the service writes it."))?;
        let reviews = input["reviews_a_day"]
            .as_i64()
            .filter(|n| (1..=1000).contains(n))
            .ok_or_else(|| AppError::bad("Give 1 to 1,000 reviews a day."))?;
        let tokens = input["tokens_a_day"]
            .as_i64()
            .filter(|n| (10_000..=1_000_000_000).contains(n))
            .ok_or_else(|| AppError::bad("Give at least 10,000 tokens a day."))?;
        Ok((
            None,
            json!({
                "format": format.as_str(),
                "url": if format == Format::ClaudeCode {
                    CLAUDE_CODE_URL
                } else {
                    input["url"].as_str().unwrap_or_default()
                },
                "model": model,
                "reviews_a_day": reviews,
                "tokens_a_day": tokens,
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
            if !ctx.app.watcher.is_here() {
                return Err(AppError::Conflict(NOT_HERE.into()));
            }
            let i = &ctx.input;
            let url = service_url(&ctx.app, i["url"].as_str().unwrap_or_default())?;
            Ok(vec![
                ("service", url.host_str().unwrap_or_default().to_owned()),
                ("address", url.to_string()),
                (
                    "asked_as",
                    i["format"].as_str().unwrap_or_default().to_owned(),
                ),
                ("model", i["model"].as_str().unwrap_or_default().to_owned()),
                (
                    "gets",
                    "what your AIs do from now on, in the stricter form".to_owned(),
                ),
                ("reviews_a_day", i["reviews_a_day"].to_string()),
                ("tokens_a_day", i["tokens_a_day"].to_string()),
            ])
        })
    }

    fn apply<'a>(
        &'a self,
        _tx: &'a mut WriteTx,
        _ctx: &'a StepUpCtx,
        proof_id: &'a str,
    ) -> BoxFut<'a, AppResult<Value>> {
        // The key comes only after the proof is stored.
        Box::pin(async move { Ok(json!({ "proof": proof_id })) })
    }

    fn takes_value(&self, ctx: &StepUpCtx) -> bool {
        has_key(&ctx.input)
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            let app = &ctx.app;
            let key = value
                .or_else(|| (!has_key(&ctx.input)).then(Zeroizing::default))
                .map(|v| Zeroizing::new(v.trim().to_owned()))
                .filter(|v| {
                    !has_key(&ctx.input)
                        || (8..=4096).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_graphic())
                })
                .ok_or_else(|| AppError::bad("Give the service's key."))?;
            let i = &ctx.input;
            let url = service_url(app, i["url"].as_str().unwrap_or_default())?;
            let format = i["format"]
                .as_str()
                .and_then(Format::parse)
                .ok_or(AppError::NotFound)?;
            let model = i["model"].as_str().unwrap_or_default();
            let id = hex::encode(random_bytes::<16>());
            // Held until the connection is in the database.
            let _offered = app
                .watcher
                .offer(Connect {
                    id: id.clone(),
                    format,
                    url: url.to_string(),
                    model: model.to_owned(),
                    key: Secret::new(key.to_string()),
                })
                .await
                .map_err(|t| {
                    AppError::bad(format!("{} Nothing was connected or changed.", t.words()))
                })?;
            let now = kh_store::now_ms();
            let mut tx = app.store.begin_write().await?;
            super::reviews::disconnected(&mut tx, now).await?;
            sqlx::query("UPDATE watch_services SET ended_at = ? WHERE ended_at IS NULL")
                .bind(now)
                .execute(tx.conn())
                .await?;
            sqlx::query(
                "INSERT INTO watch_services (id, format, url, model, reviews_a_day, tokens_a_day, after_seq,
                                             connected_at, connected_by, proof_id)
                 SELECT ?, ?, ?, ?, ?, ?, coalesce(max(seq), 0), ?, ?, ? FROM events",
            )
            .bind(&id)
            .bind(format.as_str())
            .bind(url.as_str())
            .bind(model)
            .bind(i["reviews_a_day"].as_i64())
            .bind(i["tokens_a_day"].as_i64())
            .bind(now)
            .bind(ctx.person.to_string())
            .bind(reply["proof"].as_str())
            .execute(tx.conn())
            .await?;
            let host = url.host_str().unwrap_or_default().to_owned();
            tx.append_event(ev(
                "watch.connected",
                Actor::Person(ctx.person),
                Some(id),
                json!({ "service": host, "asked_as": format.as_str(), "model": model, "proof": reply["proof"],
                        "reviews_a_day": i["reviews_a_day"], "tokens_a_day": i["tokens_a_day"] }),
            ))
            .await?;
            tx.commit().await?;
            crate::alerts::notify_soon(
                app,
                crate::alerts::Weight::Important,
                "Keyholder: an AI service was connected",
                format!(
                    "{host} now gets what your AIs do, without names and values, to review it. If this was not you, \
                     someone has one of your passkeys: disconnect it and remove that passkey now. {}/watcher",
                    app.origin
                ),
            );
            Ok(json!({ "next": "/watcher" }))
        })
    }
}

/// What the owner reads if `kh-watcher` doesn't run.
pub const NOT_HERE: &str = "The watcher's own service isn't running, so there is nothing to connect to. Start it first. \
                            \"The AI review\" in deploy/README.md says how.";

/// Disconnect the AI service. It needs a passkey, since a stolen session must not turn the Watcher off.
#[derive(Debug)]
pub struct WatchDisconnect;

impl StepUpAction for WatchDisconnect {
    fn name(&self) -> &'static str {
        "watch.disconnect"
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
        ctx: &'a StepUpCtx,
    ) -> BoxFut<'a, AppResult<Vec<(&'static str, String)>>> {
        Box::pin(async move {
            owner_only(&mut *conn, &ctx.person).await?;
            let (url, model): (String, String) =
                sqlx::query_as("SELECT url, model FROM watch_services WHERE ended_at IS NULL")
                    .fetch_optional(conn)
                    .await?
                    .ok_or(AppError::NotFound)?;
            Ok(vec![
                ("service", super::reviews::host_of(&url)),
                ("model", model),
                ("after_this", "no AI reviews what your AIs do".to_owned()),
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
            let now = kh_store::now_ms();
            super::reviews::disconnected(tx, now).await?;
            let (id, url): (String, String) = sqlx::query_as(
                "UPDATE watch_services SET ended_at = ? WHERE ended_at IS NULL RETURNING id, url",
            )
            .bind(now)
            .fetch_optional(tx.conn())
            .await?
            .ok_or(AppError::NotFound)?;
            let host = super::reviews::host_of(&url);
            tx.append_event(ev(
                "watch.disconnected",
                Actor::Person(ctx.person),
                Some(id),
                json!({ "service": host, "proof": proof_id }),
            ))
            .await?;
            Ok(json!({ "host": host }))
        })
    }

    fn after_commit<'a>(
        &'a self,
        ctx: &'a StepUpCtx,
        reply: Value,
        _value: Option<Zeroizing<String>>,
    ) -> BoxFut<'a, AppResult<Value>> {
        Box::pin(async move {
            crate::alerts::notify_soon(
                &ctx.app,
                crate::alerts::Weight::Important,
                "Keyholder: the AI service was disconnected",
                format!(
                    "{} no longer reviews what your AIs do. The fixed rules go on. If this was not you, someone has \
                     one of your passkeys: remove it in Settings now.",
                    reply["host"].as_str().unwrap_or_default()
                ),
            );
            Ok(json!({ "next": "/watcher" }))
        })
    }
}
