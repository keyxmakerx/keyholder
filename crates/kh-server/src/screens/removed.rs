//! What a passkey lent that was removed since, as long as it is still out. Whoever held the passkey may have approved
//! it, so the owner looks at each once more.

use std::collections::BTreeSet;

use serde::Deserialize;
use sqlx::{SqliteConnection, SqlitePool};

use super::deliveries::Standing;
use super::folders::{self, Lent};
use super::now::Out;
use super::visits::Open;
use super::{fmt, query};
use crate::events::PersonId;
use crate::web::error::AppResult;

/// Where on Settings the list is.
const HREF: &str = "/settings#removed-lent";

/// The keys, folders, visits and delivered values that are still out.
#[derive(Debug, Default)]
pub struct StillOut {
    pub keys: Vec<Out>,
    pub folders: Vec<Lent>,
    pub visits: Vec<Open>,
    pub deliveries: Vec<Standing>,
}

impl StillOut {
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
            && self.folders.is_empty()
            && self.visits.is_empty()
            && self.deliveries.is_empty()
    }

    /// What this person's removed passkeys approved.
    pub async fn load(pool: &SqlitePool, person: &PersonId, offset: i32) -> AppResult<Self> {
        let Ids {
            keys: loans,
            folders: lent,
            visits,
            deliveries,
        } = ids(&mut *pool.acquire().await?, person, None).await?;
        let now = fmt::now_ms();
        let mut found = Self::default();
        if !loans.is_empty() {
            let open = query::open_loans(pool).await?;
            let mine = open.iter().filter(|l| loans.contains(&l.id));
            found.keys = mine.map(|l| Out::new(l, now)).collect();
        }
        if !lent.is_empty() {
            let open = folders::out(pool).await?;
            let mine = open.iter().filter(|f| lent.contains(&f.id));
            found.folders = mine.map(|f| Lent::new(f, now)).collect();
        }
        if !visits.is_empty() {
            found.visits = Open::all(pool, now, |r| visits.contains(&r.id)).await?;
        }
        if !deliveries.is_empty() {
            found.deliveries =
                Standing::all(pool, (now, offset), |r| deliveries.contains(&r.id)).await?;
        }
        Ok(found)
    }
}

/// What one passkey, or the removed ones, approved and is still out, by id.
#[derive(Debug)]
pub struct Ids {
    pub keys: BTreeSet<String>,
    pub folders: BTreeSet<String>,
    pub visits: BTreeSet<String>,
    pub deliveries: BTreeSet<String>,
}

/// The open loans, folder loans, visits and delivered values that this person approved with one passkey, or with any that was removed.
pub async fn ids(
    conn: &mut SqliteConnection,
    person: &PersonId,
    passkey: Option<&str>,
) -> sqlx::Result<Ids> {
    const BY: &str = "p.person_id = ?1 AND (p.passkey_id = ?2
        OR (?2 IS NULL AND p.passkey_id NOT IN (SELECT id FROM passkeys)))";
    let keys: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT l.id FROM loans l JOIN step_up_proofs p
             ON (p.action = 'request.approve' AND p.subject = l.request_id)
             OR (p.action = 'loan.resume' AND p.subject = l.id)
          WHERE l.state <> 'ended' AND {BY}"
    )))
    .bind(person.to_string())
    .bind(passkey)
    .fetch_all(&mut *conn)
    .await?;
    // One that was approved and not opened yet can't be taken back, and it opens within minutes or never.
    let folders: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT r.id FROM folder_requests r JOIN folder_loans l ON l.request_id = r.id
           JOIN step_up_proofs p ON p.id = r.proof_id JOIN hosts h ON h.id = r.host_id
          WHERE l.state <> 'ended' AND h.removed_at IS NULL AND {BY}"
    )))
    .bind(person.to_string())
    .bind(passkey)
    .fetch_all(&mut *conn)
    .await?;
    // A visit can be taken back before the machine opens it, so that counts too.
    let visits: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT r.id FROM ssh_requests r LEFT JOIN ssh_visits v ON v.request_id = r.id
           JOIN step_up_proofs p ON p.id = r.proof_id JOIN hosts h ON h.id = r.host_id
          WHERE h.removed_at IS NULL AND r.failed_at IS NULL
            AND iif(v.state IS NULL, r.created_at >= ?3, v.state <> 'ended') AND {BY}"
    )))
    .bind(person.to_string())
    .bind(passkey)
    .bind(fmt::now_ms() - kh_lend::ROOT_TTL_MS)
    .fetch_all(&mut *conn)
    .await?;
    // The same for a delivery that the machine hasn't fetched.
    let deliveries: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT r.id FROM delivery_requests r LEFT JOIN deliveries d ON d.request_id = r.id
           JOIN step_up_proofs p ON p.id = r.proof_id JOIN hosts h ON h.id = r.host_id
          WHERE h.removed_at IS NULL AND r.failed_at IS NULL
            AND iif(d.state IS NULL, r.created_at >= ?3, d.state <> 'removed') AND {BY}"
    )))
    .bind(person.to_string())
    .bind(passkey)
    .bind(fmt::now_ms() - kh_lend::ROOT_TTL_MS)
    .fetch_all(&mut *conn)
    .await?;
    Ok(Ids {
        keys: keys.into_iter().collect(),
        folders: folders.into_iter().collect(),
        visits: visits.into_iter().collect(),
        deliveries: deliveries.into_iter().collect(),
    })
}

/// Which page a "Take back" was pressed on.
#[derive(Debug, Deserialize)]
pub struct From {
    #[serde(default)]
    from: String,
}

impl From {
    /// The page to go back to.
    pub fn href(&self) -> &'static str {
        if self.from == "settings" { HREF } else { "/" }
    }
}
