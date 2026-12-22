//! People, their passkeys, and pending WebAuthn ceremonies.

use sqlx::SqliteExecutor;
use time::Duration;
use webauthn_rs_core::proto::Credential;

use crate::events::PersonId;
use crate::util::{b64url, new_id, now, now_rfc3339, parse_rfc3339, random_bytes, rfc3339};

#[derive(Clone, Debug)]
pub struct Person {
    pub id: PersonId,
    pub display_name: String,
    pub role: String,
    pub handle: Vec<u8>,
}

type PersonRow = (String, String, String, Vec<u8>);

fn person_from(row: PersonRow) -> Option<Person> {
    Some(Person {
        id: crate::events::parse_person(&row.0)?,
        display_name: row.1,
        role: row.2,
        handle: row.3,
    })
}

pub async fn owner_exists<'e, E: SqliteExecutor<'e>>(db: E) -> sqlx::Result<bool> {
    sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM persons WHERE role = 'owner' AND removed_at IS NULL",
    )
    .fetch_one(db)
    .await
    .map(|n| n > 0)
}

/// Every owner still here.
pub async fn owners<'e, E: SqliteExecutor<'e>>(db: E) -> sqlx::Result<Vec<PersonId>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM persons WHERE role = 'owner' AND removed_at IS NULL ORDER BY created_at",
    )
    .fetch_all(db)
    .await?;
    Ok(ids.iter().filter_map(|i| PersonId::parse(i).ok()).collect())
}

pub async fn by_handle<'e, E: SqliteExecutor<'e>>(
    db: E,
    handle: &[u8],
) -> sqlx::Result<Option<Person>> {
    let row: Option<PersonRow> = sqlx::query_as(
        "SELECT id, display_name, role, webauthn_handle FROM persons WHERE webauthn_handle = ? AND removed_at IS NULL",
    )
    .bind(handle)
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(person_from))
}

pub async fn get<'e, E: SqliteExecutor<'e>>(db: E, id: &PersonId) -> sqlx::Result<Option<Person>> {
    let row: Option<PersonRow> =
        sqlx::query_as("SELECT id, display_name, role, webauthn_handle FROM persons WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(db)
            .await?;
    Ok(row.and_then(person_from))
}

pub async fn all<'e, E: SqliteExecutor<'e>>(db: E) -> sqlx::Result<Vec<Person>> {
    let rows: Vec<PersonRow> = sqlx::query_as(
        "SELECT id, display_name, role, webauthn_handle FROM persons WHERE removed_at IS NULL ORDER BY created_at",
    )
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().filter_map(person_from).collect())
}

/// A new person value with a fresh id and WebAuthn user handle. Nothing is written until [`insert`].
pub fn new_person(display_name: &str, role: &str) -> Person {
    Person {
        id: crate::events::new_person_id(),
        display_name: display_name.to_owned(),
        role: role.to_owned(),
        handle: random_bytes::<32>().to_vec(),
    }
}

pub async fn insert<'e, E: SqliteExecutor<'e>>(db: E, p: &Person) -> sqlx::Result<()> {
    sqlx::query("INSERT INTO persons (id, display_name, role, webauthn_handle, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(p.id.to_string())
        .bind(&p.display_name)
        .bind(&p.role)
        .bind(&p.handle)
        .bind(now_rfc3339())
        .execute(db)
        .await
        .map(|_| ())
}

#[derive(Clone, Debug)]
pub struct StoredPasskey {
    pub id: String,
    pub nickname: String,
    pub cred: Credential,
    pub registered_with_uv: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

type PasskeyRow = (String, String, String, i64, String, Option<String>);

pub async fn passkeys_for<'e, E: SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
) -> sqlx::Result<Vec<StoredPasskey>> {
    let rows: Vec<PasskeyRow> = sqlx::query_as(
        "SELECT id, nickname, credential_json, registered_with_uv, created_at, last_used_at
         FROM passkeys WHERE person_id = ? ORDER BY created_at",
    )
    .bind(person.to_string())
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|(id, nickname, json, uv, created_at, last_used_at)| {
            let cred = serde_json::from_str(&json).ok()?;
            Some(StoredPasskey {
                id,
                nickname,
                cred,
                registered_with_uv: uv == 1,
                created_at,
                last_used_at,
            })
        })
        .collect())
}

pub async fn insert_passkey<'e, E: SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
    nickname: &str,
    cred: &Credential,
    registered_with_uv: bool,
) -> anyhow::Result<String> {
    let id = new_id("pk");
    sqlx::query(
        "INSERT INTO passkeys (id, person_id, credential_id, credential_json, nickname, registered_with_uv, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(person.to_string())
    .bind(cred.cred_id.as_slice())
    .bind(serde_json::to_string(cred)?)
    .bind(nickname)
    .bind(i64::from(registered_with_uv))
    .bind(now_rfc3339())
    .execute(db)
    .await?;
    Ok(id)
}

/// Saves the new counter and backup state after a successful assertion.
pub async fn record_use<'e, E: SqliteExecutor<'e>>(
    db: E,
    id: &str,
    cred: &Credential,
) -> anyhow::Result<()> {
    sqlx::query("UPDATE passkeys SET credential_json = ?, last_used_at = ? WHERE id = ?")
        .bind(serde_json::to_string(cred)?)
        .bind(now_rfc3339())
        .bind(id)
        .execute(db)
        .await?;
    Ok(())
}

/// Whether a passkey is still registered to a person.
pub async fn has_passkey<'e, E: SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
    id: &str,
) -> sqlx::Result<bool> {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM passkeys WHERE id = ? AND person_id = ?")
        .bind(id)
        .bind(person.to_string())
        .fetch_one(db)
        .await
        .map(|n| n > 0)
}

/// Deletes one of a person's passkeys. Returns whether it existed and was theirs.
pub async fn delete_passkey<'e, E: SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
    id: &str,
) -> sqlx::Result<bool> {
    let r = sqlx::query("DELETE FROM passkeys WHERE id = ? AND person_id = ?")
        .bind(id)
        .bind(person.to_string())
        .execute(db)
        .await?;
    Ok(r.rows_affected() == 1)
}

/// A ceremony that was started and must be finished in the same session, once, within its lifetime.
#[derive(Debug)]
pub struct Ceremony {
    pub id: String,
    pub purpose: String,
    pub subject: Option<String>,
    pub state_json: String,
    pub terms_hash: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    /// For step-up: the approver's checked input, as JSON.
    pub input_json: Option<String>,
}

#[allow(clippy::too_many_arguments)]
pub async fn save_ceremony<'e, E: SqliteExecutor<'e>>(
    db: E,
    session_hash: &[u8; 32],
    purpose: &str,
    subject: Option<&str>,
    state_json: &str,
    terms_hash: Option<&[u8; 32]>,
    nonce: Option<&[u8; 32]>,
    ttl: Duration,
) -> sqlx::Result<String> {
    let id = format!("c_{}", b64url(&random_bytes::<18>()));
    sqlx::query(
        "INSERT INTO ceremonies (id, session_hash, purpose, subject, state_json, terms_hash, nonce, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(session_hash.as_slice())
    .bind(purpose)
    .bind(subject)
    .bind(state_json)
    .bind(terms_hash.map(|h| h.to_vec()))
    .bind(nonce.map(|n| n.to_vec()))
    .bind(rfc3339(now() + ttl))
    .execute(db)
    .await?;
    Ok(id)
}

/// Starts a step-up ceremony: two minutes, bound to the terms hash, nonce and the approver's input.
#[allow(clippy::too_many_arguments)]
pub async fn save_step_up<'e, E: SqliteExecutor<'e>>(
    db: E,
    session_hash: &[u8; 32],
    action: &str,
    subject: Option<&str>,
    input: &serde_json::Value,
    state_json: &str,
    terms_hash: &[u8; 32],
    nonce: &[u8; 32],
) -> sqlx::Result<String> {
    let id = format!("c_{}", b64url(&random_bytes::<18>()));
    sqlx::query(
        "INSERT INTO ceremonies (id, session_hash, purpose, subject, state_json, terms_hash, nonce, input_json, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(session_hash.as_slice())
    .bind(format!("step_up.{action}"))
    .bind(subject)
    .bind(state_json)
    .bind(terms_hash.as_slice())
    .bind(nonce.as_slice())
    .bind(input.to_string())
    .bind(rfc3339(now() + Duration::minutes(2)))
    .execute(db)
    .await?;
    Ok(id)
}

/// Takes a ceremony out of the table. It is deleted whether or not what follows succeeds, so it is never
/// used twice.
pub async fn take_ceremony<'e, E: SqliteExecutor<'e>>(
    db: E,
    id: &str,
    session_hash: &[u8; 32],
    purpose: &str,
) -> sqlx::Result<Option<Ceremony>> {
    type Row = (
        String,
        String,
        Option<String>,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
        String,
    );
    let row: Option<Row> = sqlx::query_as(
        "DELETE FROM ceremonies WHERE id = ? AND session_hash = ? AND purpose = ?
         RETURNING id, purpose, subject, state_json, terms_hash, nonce, input_json, expires_at",
    )
    .bind(id)
    .bind(session_hash.as_slice())
    .bind(purpose)
    .fetch_optional(db)
    .await?;
    Ok(row.and_then(
        |(id, purpose, subject, state_json, terms_hash, nonce, input_json, exp)| {
            (parse_rfc3339(&exp)? > now()).then_some(Ceremony {
                id,
                purpose,
                subject,
                state_json,
                terms_hash,
                nonce,
                input_json,
            })
        },
    ))
}

pub async fn purge_expired(db: &sqlx::SqlitePool) -> sqlx::Result<()> {
    let t = now_rfc3339();
    sqlx::query("DELETE FROM ceremonies WHERE expires_at < ?")
        .bind(&t)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
        .bind(&t)
        .execute(db)
        .await?;
    Ok(())
}
