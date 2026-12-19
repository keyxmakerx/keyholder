//! The first-run setup wizard and its one-time setup code.
//!
//! The code is single use, lives 15 minutes, and is never written to the server log or the log stack
//! (threat model, rule 6). The server only says how to get one; `keyholder setup-code`, run inside the
//! container, prints it to the terminal that asked. Issuing a code revokes any earlier one. Five wrong
//! guesses revoke the live code.

pub mod routes;

use sqlx::SqlitePool;
use subtle::ConstantTimeEq as _;
use time::Duration;

use crate::auth::people;
use crate::db::settings;
use crate::util::{human_code, new_id, normalise_code, now, now_rfc3339, rfc3339, sha256};

pub const CODE_TTL: Duration = Duration::minutes(15);
pub const MAX_WRONG_GUESSES: i64 = 5;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CodeError {
    #[error("Keyholder already has an owner, so setup codes are switched off.")]
    AlreadySetUp,
    #[error("There is no live setup code. Run keyholder setup-code in the container to get one.")]
    NoLiveCode,
    #[error("That setup code is wrong.")]
    Wrong,
}

/// Issues a new code, revoking any earlier one, and returns it.
pub async fn issue_code(db: &SqlitePool) -> anyhow::Result<String> {
    if people::owner_exists(db).await? {
        return Err(CodeError::AlreadySetUp.into());
    }
    let code = human_code(4);
    let t = now();
    let mut tx = db.begin().await?;
    sqlx::query(
        "UPDATE setup_codes SET revoked_at = ? WHERE used_at IS NULL AND revoked_at IS NULL",
    )
    .bind(rfc3339(t))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO setup_codes (id, code_hash, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(new_id("sc"))
    .bind(sha256(normalise_code(&code).as_bytes()).as_slice())
    .bind(rfc3339(t))
    .bind(rfc3339(t + CODE_TTL))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(code)
}

/// Checks a typed code. A right code is used up at once; a wrong one counts against the live code.
pub async fn redeem_code(db: &SqlitePool, typed: &str) -> anyhow::Result<Result<(), CodeError>> {
    if people::owner_exists(db).await? {
        return Ok(Err(CodeError::AlreadySetUp));
    }
    let mut tx = db.begin().await?;
    let live: Option<(String, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT id, code_hash, failed_attempts FROM setup_codes
         WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1",
    )
    .bind(now_rfc3339())
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, hash, failed)) = live else {
        return Ok(Err(CodeError::NoLiveCode));
    };
    let typed_hash = sha256(normalise_code(typed).as_bytes());
    if bool::from(typed_hash.as_slice().ct_eq(&hash)) {
        sqlx::query("UPDATE setup_codes SET used_at = ? WHERE id = ?")
            .bind(now_rfc3339())
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok(Ok(()));
    }
    let failed = failed + 1;
    sqlx::query("UPDATE setup_codes SET failed_attempts = ?, revoked_at = CASE WHEN ? THEN ? ELSE revoked_at END WHERE id = ?")
        .bind(failed)
        .bind(failed >= MAX_WRONG_GUESSES)
        .bind(now_rfc3339())
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Err(if failed >= MAX_WRONG_GUESSES {
        CodeError::NoLiveCode
    } else {
        CodeError::Wrong
    }))
}

/// Where the wizard stands. Steps 2 and 3 (the vault) arrive with the vault client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    pub owner: bool,
    pub alerts: bool,
    pub recovery: bool,
    pub complete: bool,
}

impl Progress {
    pub async fn load(db: &SqlitePool) -> sqlx::Result<Self> {
        Ok(Self {
            owner: people::owner_exists(db).await?,
            alerts: crate::alerts::any_tested_ok(db).await?,
            recovery: crate::recovery::current_code_id(db).await?.is_some(),
            complete: settings::setup_complete(db).await?,
        })
    }

    /// The page the owner should be on next.
    pub fn next_path(self) -> &'static str {
        if self.complete {
            "/"
        } else if !self.owner {
            "/setup"
        } else if !self.alerts {
            "/setup/alerts"
        } else if !self.recovery {
            "/setup/recovery"
        } else {
            "/setup/identity"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn setup_code_is_single_use() {
        let store = crate::db::open_memory().await.unwrap();
        let db = store.pool();
        assert_eq!(
            redeem_code(db, "nope").await.unwrap(),
            Err(CodeError::NoLiveCode)
        );
        let code = issue_code(db).await.unwrap();
        assert_eq!(
            redeem_code(db, "AAAA-AAAA-AAAA-AAAA").await.unwrap(),
            Err(CodeError::Wrong)
        );
        assert_eq!(redeem_code(db, &code.to_lowercase()).await.unwrap(), Ok(()));
        assert_eq!(
            redeem_code(db, &code).await.unwrap(),
            Err(CodeError::NoLiveCode)
        );
    }

    #[tokio::test]
    async fn new_code_revokes_old_one() {
        let store = crate::db::open_memory().await.unwrap();
        let db = store.pool();
        let first = issue_code(db).await.unwrap();
        let second = issue_code(db).await.unwrap();
        assert_eq!(
            redeem_code(db, &first).await.unwrap(),
            Err(CodeError::Wrong)
        );
        assert_eq!(redeem_code(db, &second).await.unwrap(), Ok(()));
    }

    #[tokio::test]
    async fn wrong_guesses_burn_the_code() {
        let store = crate::db::open_memory().await.unwrap();
        let db = store.pool();
        let code = issue_code(db).await.unwrap();
        for _ in 0..MAX_WRONG_GUESSES - 1 {
            assert_eq!(
                redeem_code(db, "0000-0000-0000-0000").await.unwrap(),
                Err(CodeError::Wrong)
            );
        }
        assert_eq!(
            redeem_code(db, "0000-0000-0000-0000").await.unwrap(),
            Err(CodeError::NoLiveCode)
        );
        assert_eq!(
            redeem_code(db, &code).await.unwrap(),
            Err(CodeError::NoLiveCode)
        );
    }

    #[tokio::test]
    async fn expired_code_is_refused() {
        let store = crate::db::open_memory().await.unwrap();
        let db = store.pool();
        let code = issue_code(db).await.unwrap();
        sqlx::query("UPDATE setup_codes SET expires_at = ?")
            .bind(rfc3339(now() - Duration::seconds(1)))
            .execute(db)
            .await
            .unwrap();
        assert_eq!(
            redeem_code(db, &code).await.unwrap(),
            Err(CodeError::NoLiveCode)
        );
    }
}
