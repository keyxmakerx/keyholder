//! What needs a passkey: saying that something is normal, since the watcher sees less after it.

use kh_core::id::FindingId;
use kh_core::watch::Rule;
use serde_json::{Value, json};
use sqlx::SqliteConnection;

use crate::auth::people;
use crate::auth::stepup::{BoxFut, StepUpAction, StepUpCtx};
use crate::events::{Actor, PersonId, WriteTx, ev};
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
