//! Read-only queries (the only dynamic SQL here joins fixed column lists; every value is bound) for the person's screens. Every write goes through the lending core or a
//! step-up; nothing here changes a row.
//!
//! Loans and uses move under the sweep and under reads, so each row a screen shows comes from a
//! single statement: a card never mixes `uses_made` from one moment with `state` from another.

use kh_core::ceiling::Ceiling;
use kh_core::model::{ExposureTier, KeyKind};
use kh_lend::TokenFacts;
use kh_store::DELIVERIES_IDENTITY;
use sqlx::{Row, SqlitePool};

use crate::web::error::AppResult;

fn tier(s: &str) -> ExposureTier {
    ExposureTier::parse(s).unwrap_or(ExposureTier::Exposed)
}

fn kind(s: &str) -> KeyKind {
    KeyKind::parse(s).unwrap_or(KeyKind::Text)
}

/// A request waiting for a person, or one decided recently.
#[derive(Debug, Clone)]
pub struct RequestRow {
    pub id: String,
    pub identity: String,
    pub state: String,
    /// The key's name, for an existing key that exists.
    pub key: Option<String>,
    /// The key as the agent named it.
    pub key_ref: Option<String>,
    pub key_tier: Option<ExposureTier>,
    /// For a new key: the service and kind the agent asked for.
    pub service: Option<String>,
    pub new_kind: Option<KeyKind>,
    pub secs: i64,
    pub uses: i64,
    pub reason: String,
    pub created_ms: i64,
    pub decided_ms: Option<i64>,
}

const REQUEST_COLS: &str = "r.id, i.name AS identity, r.state, k.name AS key_name, r.key_ref, k.tier AS key_tier,
     r.service, r.new_kind, r.requested_secs, r.requested_uses, r.reason, r.created_at, r.decided_at";

fn request_row(r: &sqlx::sqlite::SqliteRow) -> Result<RequestRow, sqlx::Error> {
    Ok(RequestRow {
        id: r.try_get("id")?,
        identity: r.try_get("identity")?,
        state: r.try_get("state")?,
        key: r.try_get("key_name")?,
        key_ref: r.try_get("key_ref")?,
        key_tier: r
            .try_get::<Option<String>, _>("key_tier")?
            .map(|s| tier(&s)),
        service: r.try_get("service")?,
        new_kind: r
            .try_get::<Option<String>, _>("new_kind")?
            .map(|s| kind(&s)),
        secs: r.try_get("requested_secs")?,
        uses: r.try_get("requested_uses")?,
        reason: r.try_get("reason")?,
        created_ms: r.try_get("created_at")?,
        decided_ms: r.try_get("decided_at")?,
    })
}

/// Pending requests, oldest first, so the longest wait is answered first.
pub async fn pending_requests(pool: &SqlitePool) -> AppResult<Vec<RequestRow>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {REQUEST_COLS} FROM requests r
           JOIN identities i ON i.id = r.identity_id
           LEFT JOIN keys k ON k.id = r.key_id
          WHERE r.state = 'pending'
          ORDER BY r.created_at ASC LIMIT 100"
    )))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(request_row).collect::<Result<_, _>>()?)
}

/// Requests decided since `since_ms`, newest first. Refused ones never reached a person and are
/// left out.
pub async fn decided_requests(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<RequestRow>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {REQUEST_COLS} FROM requests r
           JOIN identities i ON i.id = r.identity_id
           LEFT JOIN keys k ON k.id = r.key_id
          WHERE r.state IN ('approved', 'declined', 'cancelled', 'expired') AND r.created_at >= ?
            AND r.delivery_id IS NULL
          ORDER BY coalesce(r.decided_at, r.created_at) DESC LIMIT 100"
    )))
    .bind(since_ms)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(request_row).collect::<Result<_, _>>()?)
}

/// A loan, open or recently ended, with its request's reason.
#[derive(Debug, Clone)]
pub struct LoanRow {
    pub id: String,
    pub identity: String,
    pub key: String,
    pub tier: ExposureTier,
    pub state: String,
    pub secs: i64,
    pub max_uses: i64,
    pub uses_made: i64,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub ended_ms: Option<i64>,
    pub end_reason: Option<String>,
    pub paused_reason: Option<String>,
    pub reason: String,
    /// The key was read since it was last rotated.
    pub key_used_since_rotation: bool,
    pub key_id: String,
    /// The agent's "didn't work" note, when it reported the loan.
    pub report_note: Option<String>,
    /// When the one retry invitation closes, if a person invited one.
    pub retry_expires_ms: Option<i64>,
    /// The request that used the invitation.
    pub retry_used_by: Option<String>,
}

const LOAN_COLS: &str =
    "l.id, i.name AS identity, k.name AS key_name, l.tier, l.state, l.duration_secs,
     l.max_uses, l.uses_made, l.created_at, l.expires_at, l.ended_at, l.end_reason, l.paused_reason,
     r.reason, k.used_since_rotation, l.key_id, rp.note AS report_note,
     ri.expires_at AS retry_expires, ri.retry_request AS retry_used";

fn loan_row(r: &sqlx::sqlite::SqliteRow) -> Result<LoanRow, sqlx::Error> {
    Ok(LoanRow {
        id: r.try_get("id")?,
        identity: r.try_get("identity")?,
        key: r.try_get("key_name")?,
        tier: tier(&r.try_get::<String, _>("tier")?),
        state: r.try_get("state")?,
        secs: r.try_get("duration_secs")?,
        max_uses: r.try_get("max_uses")?,
        uses_made: r.try_get("uses_made")?,
        created_ms: r.try_get("created_at")?,
        expires_ms: r.try_get("expires_at")?,
        ended_ms: r.try_get("ended_at")?,
        end_reason: r.try_get("end_reason")?,
        paused_reason: r.try_get("paused_reason")?,
        reason: r.try_get("reason")?,
        key_used_since_rotation: r.try_get::<i64, _>("used_since_rotation")? != 0,
        key_id: r.try_get("key_id")?,
        report_note: r.try_get("report_note")?,
        retry_expires_ms: r.try_get("retry_expires")?,
        retry_used_by: r.try_get("retry_used")?,
    })
}

/// How many keys the vault holds.
pub async fn key_count(pool: &SqlitePool) -> AppResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT count(*) FROM keys WHERE deleted_at IS NULL")
            .fetch_one(pool)
            .await?,
    )
}

/// Loans not ended, soonest to expire first.
pub async fn open_loans(pool: &SqlitePool) -> AppResult<Vec<LoanRow>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {LOAN_COLS} FROM loans l
           JOIN identities i ON i.id = l.identity_id
           JOIN keys k ON k.id = l.key_id
           JOIN requests r ON r.id = l.request_id
           LEFT JOIN loan_reports rp ON rp.loan_id = l.id
           LEFT JOIN retry_invitations ri ON ri.loan_id = l.id
          WHERE l.state <> 'ended' AND r.delivery_id IS NULL
          ORDER BY l.expires_at ASC LIMIT 200"
    )))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(loan_row).collect::<Result<_, _>>()?)
}

/// Loans that ended since `since_ms`, newest first.
pub async fn ended_loans(pool: &SqlitePool, since_ms: i64) -> AppResult<Vec<LoanRow>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {LOAN_COLS} FROM loans l
           JOIN identities i ON i.id = l.identity_id
           JOIN keys k ON k.id = l.key_id
           JOIN requests r ON r.id = l.request_id
           LEFT JOIN loan_reports rp ON rp.loan_id = l.id
           LEFT JOIN retry_invitations ri ON ri.loan_id = l.id
          WHERE l.state = 'ended' AND l.ended_at >= ? AND r.delivery_id IS NULL
          ORDER BY l.ended_at DESC LIMIT 50"
    )))
    .bind(since_ms)
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(loan_row).collect::<Result<_, _>>()?)
}

/// One use of a loan, for the "what the AIs touched" rail.
#[derive(Debug, Clone)]
pub struct UseRow {
    pub at_ms: i64,
    pub identity: String,
    pub key: String,
    pub reason: String,
}

/// The latest uses, newest first.
pub async fn recent_uses(pool: &SqlitePool, limit: i64) -> AppResult<Vec<UseRow>> {
    let rows = sqlx::query(
        "SELECT u.at, i.name AS identity, k.name AS key_name, u.reason FROM uses u
           JOIN loans l ON l.id = u.loan_id
           JOIN identities i ON i.id = l.identity_id
           JOIN keys k ON k.id = l.key_id
          WHERE l.identity_id <> ?
          ORDER BY u.at DESC LIMIT ?",
    )
    .bind(DELIVERIES_IDENTITY)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(UseRow {
                at_ms: r.try_get("at")?,
                identity: r.try_get("identity")?,
                key: r.try_get("key_name")?,
                reason: r.try_get("reason")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

/// Everything the request card shows, read in one go.
#[derive(Debug, Clone)]
pub struct RequestCard {
    pub row: RequestRow,
    pub identity_id: String,
    pub ceiling: Ceiling,
    pub identity_paused: bool,
    /// For an existing key.
    pub key: Option<KeyFacts>,
    /// For a new key: the access the agent says it needs.
    pub access_wanted: Option<String>,
    pub decision_note: Option<String>,
    /// Loans of this key to this identity before.
    pub lent_to_this_before: i64,
    /// Loans of this key to anyone, and to how many identities.
    pub lent_before: i64,
    pub lent_to_identities: i64,
    /// The most uses this identity asked for in any earlier request.
    pub most_uses_before: Option<i64>,
    /// When this identity made its earlier requests (the latest 50).
    pub earlier_ms: Vec<i64>,
    pub open_loans: i64,
    /// When this request is a retry a person invited: the loan that did not work.
    pub retry: Option<RetryFacts>,
}

/// The loan a retry follows.
#[derive(Debug, Clone)]
pub struct RetryFacts {
    pub loan: String,
    pub secs: i64,
    pub max_uses: i64,
    pub uses_made: i64,
    pub note: String,
}

/// What the store says about an existing key.
#[derive(Debug, Clone)]
pub struct KeyFacts {
    pub id: String,
    pub name: String,
    pub folder: Option<String>,
    pub kind: KeyKind,
    pub tier: ExposureTier,
    pub description: String,
    pub admin: bool,
    pub canary: bool,
    pub rotated_ms: Option<i64>,
    pub used_since_rotation: bool,
}

/// The request card for `id`, or `None` when there is no such request.
pub async fn request_card(pool: &SqlitePool, id: &str) -> AppResult<Option<RequestCard>> {
    let mut conn = pool.acquire().await?;
    let Some(r) = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {REQUEST_COLS}, r.identity_id, r.key_id, r.access_wanted, r.decision_note,
                i.ceiling, i.paused_at,
                k.kind AS k_kind, k.description AS k_description, k.admin AS k_admin,
                k.canary AS k_canary, k.rotated_at AS k_rotated_at,
                k.used_since_rotation AS k_used, f.name AS k_folder
           FROM requests r
           JOIN identities i ON i.id = r.identity_id
           LEFT JOIN keys k ON k.id = r.key_id
           LEFT JOIN folders f ON f.id = k.folder_id
          WHERE r.id = ? AND r.delivery_id IS NULL"
    )))
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let row = request_row(&r)?;
    let identity_id: String = r.try_get("identity_id")?;
    let key_id: Option<String> = r.try_get("key_id")?;
    let ceiling: Ceiling = serde_json::from_str(&r.try_get::<String, _>("ceiling")?)?;
    let key = match (&row.key, &row.key_tier) {
        (Some(name), Some(t)) => Some(KeyFacts {
            id: r.try_get("key_id")?,
            name: name.clone(),
            folder: r.try_get("k_folder")?,
            kind: kind(&r.try_get::<String, _>("k_kind")?),
            tier: *t,
            description: r.try_get("k_description")?,
            admin: r.try_get::<i64, _>("k_admin")? != 0,
            canary: r.try_get::<i64, _>("k_canary")? != 0,
            rotated_ms: r.try_get("k_rotated_at")?,
            used_since_rotation: r.try_get::<i64, _>("k_used")? != 0,
        }),
        _ => None,
    };
    let (lent_to_this_before, lent_before, lent_to_identities) = match &key_id {
        Some(k) => {
            let c = sqlx::query(
                "SELECT count(*) FILTER (WHERE identity_id = ?) AS mine, count(*) AS all_loans,
                        count(DISTINCT identity_id) AS who
                   FROM loans WHERE key_id = ? AND request_id <> ?",
            )
            .bind(&identity_id)
            .bind(k)
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
            (
                c.try_get("mine")?,
                c.try_get("all_loans")?,
                c.try_get("who")?,
            )
        }
        None => (0, 0, 0),
    };
    let most_uses_before: Option<i64> = sqlx::query_scalar(
        "SELECT max(requested_uses) FROM requests WHERE identity_id = ? AND id <> ? AND created_at < ?",
    )
    .bind(&identity_id)
    .bind(id)
    .bind(row.created_ms)
    .fetch_one(&mut *conn)
    .await?;
    let earlier_ms: Vec<i64> = sqlx::query_scalar(
        "SELECT created_at FROM requests WHERE identity_id = ? AND id <> ? AND created_at < ?
          ORDER BY created_at DESC LIMIT 50",
    )
    .bind(&identity_id)
    .bind(id)
    .bind(row.created_ms)
    .fetch_all(&mut *conn)
    .await?;
    let open_loans: i64 =
        sqlx::query_scalar("SELECT count(*) FROM loans WHERE identity_id = ? AND state <> 'ended'")
            .bind(&identity_id)
            .fetch_one(&mut *conn)
            .await?;
    let retry = sqlx::query(
        "SELECT l.id, l.duration_secs, l.max_uses, l.uses_made, rp.note
           FROM retry_invitations ri
           JOIN loans l ON l.id = ri.loan_id
           JOIN loan_reports rp ON rp.loan_id = ri.loan_id
          WHERE ri.retry_request = ?",
    )
    .bind(id)
    .fetch_optional(&mut *conn)
    .await?
    .map(|x| -> Result<RetryFacts, sqlx::Error> {
        Ok(RetryFacts {
            loan: x.try_get("id")?,
            secs: x.try_get("duration_secs")?,
            max_uses: x.try_get("max_uses")?,
            uses_made: x.try_get("uses_made")?,
            note: x.try_get("note")?,
        })
    })
    .transpose()?;
    Ok(Some(RequestCard {
        retry,
        row,
        identity_id,
        ceiling,
        identity_paused: r.try_get::<Option<i64>, _>("paused_at")?.is_some(),
        key,
        access_wanted: r.try_get("access_wanted")?,
        decision_note: r.try_get("decision_note")?,
        lent_to_this_before,
        lent_before,
        lent_to_identities,
        most_uses_before,
        earlier_ms,
        open_loans,
    }))
}

/// A key, for the Keys list and the ceiling editor.
#[derive(Debug, Clone)]
pub struct KeyRow {
    pub id: String,
    pub name: String,
    pub folder_id: Option<String>,
    pub folder: Option<String>,
    pub kind: KeyKind,
    pub tier: ExposureTier,
    pub description: String,
    pub admin: bool,
    pub canary: bool,
    pub rotated_ms: Option<i64>,
    pub used_since_rotation: bool,
    pub last_lent_ms: Option<i64>,
    pub out_now: bool,
    pub created_ms: i64,
}

/// Every key not deleted, by folder name then key name; keys with no folder last.
pub async fn keys(pool: &SqlitePool) -> AppResult<Vec<KeyRow>> {
    let rows = sqlx::query(
        "SELECT k.id, k.name, k.folder_id, f.name AS folder, k.kind, k.tier, k.description, k.admin,
                k.canary, k.rotated_at, k.used_since_rotation, k.created_at,
                (SELECT max(created_at) FROM loans WHERE key_id = k.id) AS last_lent,
                EXISTS (SELECT 1 FROM loans WHERE key_id = k.id AND state <> 'ended') AS out_now
           FROM keys k LEFT JOIN folders f ON f.id = k.folder_id
          WHERE k.deleted_at IS NULL
          ORDER BY f.name IS NULL, f.name, k.name",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            Ok(KeyRow {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
                folder_id: r.try_get("folder_id")?,
                folder: r.try_get("folder")?,
                kind: kind(&r.try_get::<String, _>("kind")?),
                tier: tier(&r.try_get::<String, _>("tier")?),
                description: r.try_get("description")?,
                admin: r.try_get::<i64, _>("admin")? != 0,
                canary: r.try_get::<i64, _>("canary")? != 0,
                rotated_ms: r.try_get("rotated_at")?,
                used_since_rotation: r.try_get::<i64, _>("used_since_rotation")? != 0,
                last_lent_ms: r.try_get("last_lent")?,
                out_now: r.try_get::<i64, _>("out_now")? != 0,
                created_ms: r.try_get("created_at")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

/// The names of the identities that have a key now. A value on its way to a service has none.
pub async fn holders(conn: &mut sqlx::SqliteConnection, key: &str) -> AppResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT DISTINCT i.name FROM loans l JOIN identities i ON i.id = l.identity_id
          WHERE l.key_id = ? AND l.state <> 'ended' ORDER BY i.name",
    )
    .bind(key)
    .fetch_all(conn)
    .await?)
}

/// A folder, for the new-key form and the ceiling editor.
#[derive(Debug, Clone)]
pub struct FolderRow {
    pub id: String,
    pub name: String,
}

/// Every folder, by name.
pub async fn folders(pool: &SqlitePool) -> AppResult<Vec<FolderRow>> {
    let rows = sqlx::query("SELECT id, name FROM folders ORDER BY name")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|r| {
            Ok(FolderRow {
                id: r.try_get("id")?,
                name: r.try_get("name")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(Into::into)
}

/// An AI identity with its counts.
#[derive(Debug, Clone)]
pub struct IdentityRow {
    pub id: String,
    pub name: String,
    pub ceiling: Ceiling,
    pub paused_ms: Option<i64>,
    pub paused_reason: Option<String>,
    pub created_ms: i64,
    pub last_seen_ms: Option<i64>,
    pub open_loans: i64,
    pub pending: i64,
    pub loans_30d: i64,
    /// Its current token, if it has one. It may have expired.
    pub token: Option<TokenFacts>,
}

impl IdentityRow {
    /// Whether it can call Keyholder at `now`.
    #[must_use]
    pub fn has_live_token(&self, now: i64) -> bool {
        self.token.as_ref().is_some_and(|t| t.is_live(now))
    }
}

const IDENTITY_SQL: &str =
    "SELECT i.id, i.name, i.ceiling, i.paused_at, i.paused_reason, i.created_at, i.last_seen_at,
        (SELECT count(*) FROM loans WHERE identity_id = i.id AND state <> 'ended') AS open_loans,
        (SELECT count(*) FROM requests WHERE identity_id = i.id AND state = 'pending') AS pending,
        (SELECT count(*) FROM loans WHERE identity_id = i.id AND created_at >= ?) AS loans_30d,
        t.id AS token_id, t.issued_at AS token_issued, t.expires_at AS token_expires, t.bound_to, t.claim_by
   FROM identities i
   LEFT JOIN identity_tokens t ON t.identity_id = i.id AND t.ended_at IS NULL";

fn identity_row(r: &sqlx::sqlite::SqliteRow) -> AppResult<IdentityRow> {
    Ok(IdentityRow {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        ceiling: serde_json::from_str(&r.try_get::<String, _>("ceiling")?)?,
        paused_ms: r.try_get("paused_at")?,
        paused_reason: r.try_get("paused_reason")?,
        created_ms: r.try_get("created_at")?,
        last_seen_ms: r.try_get("last_seen_at")?,
        open_loans: r.try_get("open_loans")?,
        pending: r.try_get("pending")?,
        loans_30d: r.try_get("loans_30d")?,
        token: match r.try_get::<Option<String>, _>("token_id")? {
            None => None,
            Some(id) => {
                let bound_to: Option<String> = r.try_get("bound_to")?;
                Some(TokenFacts {
                    id,
                    issued_ms: r.try_get("token_issued")?,
                    expires_ms: r.try_get("token_expires")?,
                    claim_by_ms: r
                        .try_get::<Option<i64>, _>("claim_by")?
                        .filter(|_| bound_to.is_none()),
                    bound_to,
                })
            }
        },
    })
}

/// Addresses that tried an identity's current token from the wrong machine: address, tries, last.
pub async fn token_refusals(pool: &SqlitePool, token: &str) -> AppResult<Vec<(String, i64, i64)>> {
    Ok(sqlx::query_as(
        "SELECT address, tries, last_at FROM identity_token_refusals
         WHERE token_id = ? ORDER BY last_at DESC LIMIT 10",
    )
    .bind(token)
    .fetch_all(pool)
    .await?)
}

/// Identities that cannot call Keyholder until they get a token: never had one, or it ran out.
/// One whose token the owner revoked is left out, because that was the point. Id and name.
pub async fn tokenless(pool: &SqlitePool, now_ms: i64) -> AppResult<Vec<(String, String)>> {
    Ok(sqlx::query_as(
        "SELECT i.id, i.name FROM identities i
         WHERE i.id <> ?2 AND NOT EXISTS (
                 SELECT 1 FROM identity_tokens t
                 WHERE t.identity_id = i.id AND t.ended_at IS NULL AND t.expires_at > ?1
                   AND (t.bound_to IS NOT NULL OR t.claim_by > ?1))
           AND coalesce((SELECT t.end_reason FROM identity_tokens t WHERE t.identity_id = i.id
                         ORDER BY t.issued_at DESC, t.id DESC LIMIT 1), '') <> 'revoked'
         ORDER BY i.name",
    )
    .bind(now_ms)
    .bind(DELIVERIES_IDENTITY)
    .fetch_all(pool)
    .await?)
}

/// Every identity, by name.
pub async fn identities(pool: &SqlitePool, now_ms: i64) -> AppResult<Vec<IdentityRow>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{IDENTITY_SQL} WHERE i.id <> ? ORDER BY i.name"
    )))
    .bind(now_ms - 30 * 86_400_000)
    .bind(DELIVERIES_IDENTITY)
    .fetch_all(pool)
    .await?;
    rows.iter().map(identity_row).collect()
}

/// One identity.
pub async fn identity(pool: &SqlitePool, id: &str, now_ms: i64) -> AppResult<Option<IdentityRow>> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{IDENTITY_SQL} WHERE i.id = ? AND i.id <> ?"
    )))
    .bind(now_ms - 30 * 86_400_000)
    .bind(id)
    .bind(DELIVERIES_IDENTITY)
    .fetch_optional(pool)
    .await?;
    row.as_ref().map(identity_row).transpose()
}
