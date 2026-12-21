//! Typed writes for the core tables.
//!
//! These functions only write rows; the rules about when to write them live
//! in the lending core. Each takes the connection of a [`crate::WriteTx`], so
//! the row and its event commit together. The schema's triggers refuse any
//! write that would change history, whatever the caller does.

use kh_core::broker::Destination;
use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderId, IdentityId, KeyId, LoanId, PersonId, RequestId, UseId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, Terms};
use kh_core::text::AiText;
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;

use crate::StoreError;

/// Adds a folder.
///
/// # Errors
///
/// Fails on a database error, such as a duplicate name.
pub async fn insert_folder(
    conn: &mut SqliteConnection,
    id: FolderId,
    name: &str,
    now_ms: i64,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO folders (id, name, created_at) VALUES (?, ?, ?)")
        .bind(id.to_string())
        .bind(name)
        .bind(now_ms)
        .execute(conn)
        .await?;
    Ok(())
}

/// A key to add. The value goes to the vault, never here.
#[derive(Debug, Clone)]
pub struct NewKey<'a> {
    /// Its id, which is also its vault path and entity alias.
    pub id: KeyId,
    /// Its name.
    pub name: &'a str,
    /// Its folder.
    pub folder: Option<FolderId>,
    /// Its kind.
    pub kind: KeyKind,
    /// Its exposure tier.
    pub tier: ExposureTier,
    /// A description.
    pub description: &'a str,
    /// Whether it gives admin access.
    pub admin: bool,
    /// Whether it is a canary.
    pub canary: bool,
}

/// Adds a key.
///
/// # Errors
///
/// Fails on a database error, such as a duplicate name.
pub async fn insert_key(
    conn: &mut SqliteConnection,
    key: &NewKey<'_>,
    now_ms: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO keys (id, name, folder_id, kind, tier, description, admin, canary, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(key.id.to_string())
    .bind(key.name)
    .bind(key.folder.map(|f| f.to_string()))
    .bind(key.kind.as_str())
    .bind(key.tier.as_str())
    .bind(key.description)
    .bind(key.admin)
    .bind(key.canary)
    .bind(now_ms)
    .execute(conn)
    .await?;
    Ok(())
}

/// One stored version of a key's destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRow {
    /// The row, which a loan points at.
    pub id: i64,
    /// The version, from 1.
    pub version: u32,
    /// SHA-256 of the stored bytes.
    pub sha256: [u8; 32],
    /// The destination.
    pub destination: Destination,
}

/// Adds the next version of a brokered key's destination.
///
/// # Errors
///
/// Fails on a database error, or if the key is not a live brokered key.
pub async fn insert_destination(
    conn: &mut SqliteConnection,
    key: KeyId,
    destination: &Destination,
    by: PersonId,
    now_ms: i64,
) -> Result<DestinationRow, StoreError> {
    let json = serde_json::to_string(destination)?;
    let sha256: [u8; 32] = Sha256::digest(json.as_bytes()).into();
    let row = sqlx::query(
        "INSERT INTO key_destinations (key_id, version, destination, sha256, created_at, created_by)
         VALUES (?1, (SELECT coalesce(max(version), 0) + 1 FROM key_destinations WHERE key_id = ?1),
                 ?2, ?3, ?4, ?5)
         RETURNING id, version",
    )
    .bind(key.to_string())
    .bind(json)
    .bind(&sha256[..])
    .bind(now_ms)
    .bind(by.to_string())
    .fetch_one(conn)
    .await?;
    Ok(DestinationRow {
        id: row.try_get("id")?,
        version: row.try_get("version")?,
        sha256,
        destination: destination.clone(),
    })
}

fn destination_row(row: &sqlx::sqlite::SqliteRow) -> Result<DestinationRow, StoreError> {
    let json: String = row.try_get("destination")?;
    let stored: Vec<u8> = row.try_get("sha256")?;
    let sha256: [u8; 32] = Sha256::digest(json.as_bytes()).into();
    // The passkey signed this hash, so a row that no longer matches it is not what was approved.
    if stored != sha256 {
        return Err(StoreError::Corrupt("destination hash"));
    }
    Ok(DestinationRow {
        id: row.try_get("id")?,
        version: row.try_get("version")?,
        sha256,
        destination: serde_json::from_str(&json).map_err(|_| StoreError::Corrupt("destination"))?,
    })
}

/// A key's destination now: its newest version, if it has one.
///
/// # Errors
///
/// Fails on a database error, or if the stored row does not match its hash.
pub async fn current_destination(
    conn: &mut SqliteConnection,
    key: KeyId,
) -> Result<Option<DestinationRow>, StoreError> {
    sqlx::query(
        "SELECT id, version, destination, sha256 FROM key_destinations
         WHERE key_id = ? ORDER BY version DESC LIMIT 1",
    )
    .bind(key.to_string())
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(destination_row)
    .transpose()
}

/// The destination a loan was approved for, if it has one.
///
/// # Errors
///
/// Fails on a database error, or if the stored row does not match its hash.
pub async fn loan_destination(
    conn: &mut SqliteConnection,
    loan: LoanId,
) -> Result<Option<DestinationRow>, StoreError> {
    sqlx::query(
        "SELECT d.id, d.version, d.destination, d.sha256
         FROM loans l JOIN key_destinations d ON d.id = l.destination_id
         WHERE l.id = ?",
    )
    .bind(loan.to_string())
    .fetch_optional(conn)
    .await?
    .as_ref()
    .map(destination_row)
    .transpose()
}

/// Adds an AI identity.
///
/// # Errors
///
/// Fails on a database error, such as a duplicate name.
pub async fn insert_identity(
    conn: &mut SqliteConnection,
    id: IdentityId,
    name: &str,
    ceiling: &Ceiling,
    now_ms: i64,
) -> Result<(), StoreError> {
    sqlx::query("INSERT INTO identities (id, name, ceiling, created_at) VALUES (?, ?, ?, ?)")
        .bind(id.to_string())
        .bind(name)
        .bind(serde_json::to_string(ceiling)?)
        .bind(now_ms)
        .execute(conn)
        .await?;
    Ok(())
}

/// What a request asks for.
#[derive(Debug, Clone)]
pub enum RequestAsk {
    /// An existing key, as the AI named it, and the key it resolved to if
    /// the ceiling allows it.
    Existing {
        /// The reference as written.
        key_ref: AiText,
        /// The key, or `None` if it matched nothing or is outside the ceiling.
        key: Option<KeyId>,
    },
    /// A key that doesn't exist yet.
    New {
        /// Its kind.
        kind: KeyKind,
        /// The service.
        service: AiText,
        /// The access wanted.
        access_wanted: Option<AiText>,
    },
}

/// A request to add.
#[derive(Debug, Clone)]
pub struct NewRequest {
    /// Its id.
    pub id: RequestId,
    /// Who asks.
    pub identity: IdentityId,
    /// What for.
    pub ask: RequestAsk,
    /// The terms asked for.
    pub terms: Terms,
    /// The reason.
    pub reason: AiText,
    /// `Some(rule)` if the ceiling refused it; it is then stored as refused.
    pub refused: Option<&'static str>,
}

/// Adds a request, pending or refused.
///
/// # Errors
///
/// Fails on a database error.
pub async fn insert_request(
    conn: &mut SqliteConnection,
    r: &NewRequest,
    now_ms: i64,
) -> Result<(), StoreError> {
    let (asks, key_ref, key_id, new_kind, service, access) = match &r.ask {
        RequestAsk::Existing { key_ref, key } => (
            "existing",
            Some(key_ref.as_str()),
            key.map(|k| k.to_string()),
            None,
            None,
            None,
        ),
        RequestAsk::New {
            kind,
            service,
            access_wanted,
        } => (
            "new",
            None,
            None,
            Some(kind.as_str()),
            Some(service.as_str()),
            access_wanted.as_ref().map(AiText::as_str),
        ),
    };
    let (state, decided_at) = match r.refused {
        Some(_) => ("refused", Some(now_ms)),
        None => ("pending", None),
    };
    sqlx::query(
        "INSERT INTO requests (id, identity_id, asks, key_ref, key_id, new_kind, service,
             access_wanted, requested_secs, requested_uses, reason, state, created_at,
             decided_at, refusal_rule)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(r.id.to_string())
    .bind(r.identity.to_string())
    .bind(asks)
    .bind(key_ref)
    .bind(key_id)
    .bind(new_kind)
    .bind(service)
    .bind(access)
    .bind(i64::from(r.terms.duration_secs))
    .bind(i64::from(r.terms.uses))
    .bind(r.reason.as_str())
    .bind(state)
    .bind(now_ms)
    .bind(decided_at)
    .bind(r.refused)
    .execute(conn)
    .await?;
    Ok(())
}

/// Approves a pending request with the given terms. For a new-key request,
/// `new_key` is the key that was saved in the same step.
///
/// # Errors
///
/// Fails if the request is not pending, or the terms are above the request.
pub async fn approve_request(
    conn: &mut SqliteConnection,
    id: RequestId,
    by: PersonId,
    terms: Terms,
    new_key: Option<KeyId>,
    now_ms: i64,
) -> Result<(), StoreError> {
    let done = sqlx::query(
        "UPDATE requests SET state = 'approved', decided_at = ?, decided_by = ?,
             approved_secs = ?, approved_uses = ?, key_id = coalesce(?, key_id)
         WHERE id = ? AND state = 'pending'",
    )
    .bind(now_ms)
    .bind(by.to_string())
    .bind(i64::from(terms.duration_secs))
    .bind(i64::from(terms.uses))
    .bind(new_key.map(|k| k.to_string()))
    .bind(id.to_string())
    .execute(conn)
    .await?;
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::NotPending)
    }
}

/// Ends a pending request without a loan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestEnd<'a> {
    /// A person declined it, with an optional note.
    Declined {
        /// Who.
        by: PersonId,
        /// The note.
        note: Option<&'a str>,
    },
    /// The identity cancelled it.
    Cancelled,
    /// Nobody answered in time, or "shut it all down" swept it.
    Expired,
}

/// Declines, cancels or expires a pending request.
///
/// # Errors
///
/// Fails if the request is not pending.
pub async fn end_request(
    conn: &mut SqliteConnection,
    id: RequestId,
    end: RequestEnd<'_>,
    now_ms: i64,
) -> Result<(), StoreError> {
    let (state, by, note) = match end {
        RequestEnd::Declined { by, note } => ("declined", Some(by.to_string()), note),
        RequestEnd::Cancelled => ("cancelled", None, None),
        RequestEnd::Expired => ("expired", None, None),
    };
    let done = sqlx::query(
        "UPDATE requests SET state = ?, decided_at = ?, decided_by = ?, decision_note = ?
         WHERE id = ? AND state = 'pending'",
    )
    .bind(state)
    .bind(now_ms)
    .bind(by)
    .bind(note)
    .bind(id.to_string())
    .execute(conn)
    .await?;
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::NotPending)
    }
}

/// A loan to add, in the `issuing` state.
#[derive(Debug, Clone, Copy)]
pub struct NewLoan {
    /// Its id.
    pub id: LoanId,
    /// The approved request.
    pub request: RequestId,
    /// Who it is for.
    pub identity: IdentityId,
    /// The key.
    pub key: KeyId,
    /// The key's tier now.
    pub tier: ExposureTier,
    /// The terms; at most the approved terms.
    pub terms: Terms,
    /// For a brokered key, the approved version of its destination ([`DestinationRow::id`]).
    pub destination: Option<i64>,
}

/// Adds a loan. Write it, and its event, before the token is minted.
///
/// # Errors
///
/// Fails unless it matches an approved request.
pub async fn insert_loan(
    conn: &mut SqliteConnection,
    l: &NewLoan,
    now_ms: i64,
) -> Result<(), StoreError> {
    let expires = now_ms + i64::from(l.terms.duration_secs) * 1000;
    sqlx::query(
        "INSERT INTO loans (id, request_id, identity_id, key_id, tier, duration_secs, max_uses,
             created_at, expires_at, destination_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(l.id.to_string())
    .bind(l.request.to_string())
    .bind(l.identity.to_string())
    .bind(l.key.to_string())
    .bind(l.tier.as_str())
    .bind(i64::from(l.terms.duration_secs))
    .bind(i64::from(l.terms.uses))
    .bind(now_ms)
    .bind(expires)
    .bind(l.destination)
    .execute(conn)
    .await?;
    Ok(())
}

/// Marks an issuing loan active, with its checked token's accessor.
///
/// # Errors
///
/// Fails if the loan is not issuing.
pub async fn activate_loan(
    conn: &mut SqliteConnection,
    id: LoanId,
    accessor: &str,
) -> Result<(), StoreError> {
    let done = sqlx::query(
        "UPDATE loans SET state = 'active', token_accessor = ? WHERE id = ? AND state = 'issuing'",
    )
    .bind(accessor)
    .bind(id.to_string())
    .execute(conn)
    .await?;
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::NotPending)
    }
}

/// Records one use, which also counts it on the loan. Call before the read.
///
/// `n` is which use this is, from 1. The schema refuses it unless the loan is
/// active, has a use left, has not expired at `now_ms`, and `n` is next.
///
/// # Errors
///
/// Fails if the use is not allowed.
pub async fn record_use(
    conn: &mut SqliteConnection,
    id: UseId,
    loan: LoanId,
    n: u32,
    reason: &AiText,
    command_line: Option<&AiText>,
    now_ms: i64,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO uses (id, loan_id, n, reason, command_line, at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(loan.to_string())
    .bind(i64::from(n))
    .bind(reason.as_str())
    .bind(command_line.map(AiText::as_str))
    .bind(now_ms)
    .execute(conn)
    .await?;
    Ok(())
}

/// Ends a loan that has not ended.
///
/// # Errors
///
/// Fails if the loan has already ended.
pub async fn end_loan(
    conn: &mut SqliteConnection,
    id: LoanId,
    reason: LoanEnd,
    by: Actor,
    now_ms: i64,
) -> Result<(), StoreError> {
    let done = sqlx::query(
        "UPDATE loans SET state = 'ended', ended_at = ?, end_reason = ?, ended_by = ?,
             paused_reason = NULL
         WHERE id = ? AND state <> 'ended'",
    )
    .bind(now_ms)
    .bind(reason.as_str())
    .bind(by.to_string())
    .bind(id.to_string())
    .execute(conn)
    .await?;
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::NotPending)
    }
}
