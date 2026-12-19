//! Opening the database and the settings table. Migrations live in `kh-store`; this crate's tables are
//! the 0100 to 0199 range there.

use std::path::Path;

use sqlx::SqlitePool;

use crate::events::Store;

pub async fn open(path: &Path) -> anyhow::Result<Store> {
    Ok(Store::open(path).await?)
}

/// An in-memory database for tests.
pub async fn open_memory() -> anyhow::Result<Store> {
    Ok(Store::open_in_memory().await?)
}

pub mod settings {
    use super::*;

    pub const SETUP_COMPLETE: &str = "setup_complete";
    pub const REQUIRE_UV: &str = "require_user_verification";
    pub const INSTANCE_ID: &str = "instance_id";

    pub async fn get<'e, E: sqlx::SqliteExecutor<'e>>(
        db: E,
        key: &str,
    ) -> sqlx::Result<Option<String>> {
        sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(key)
            .fetch_optional(db)
            .await
    }

    pub async fn set<'e, E: sqlx::SqliteExecutor<'e>>(
        db: E,
        key: &str,
        value: &str,
    ) -> sqlx::Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(db)
        .await
        .map(|_| ())
    }

    pub async fn flag(db: &SqlitePool, key: &str, default: bool) -> sqlx::Result<bool> {
        Ok(get(db, key).await?.map(|v| v == "true").unwrap_or(default))
    }

    /// User verification (a PIN or biometric) on every passkey tap. On unless `keyholder no-pin` turned it off.
    pub async fn require_uv(db: &SqlitePool) -> sqlx::Result<bool> {
        flag(db, REQUIRE_UV, true).await
    }

    pub async fn setup_complete(db: &SqlitePool) -> sqlx::Result<bool> {
        flag(db, SETUP_COMPLETE, false).await
    }

    pub async fn instance_id(db: &SqlitePool) -> sqlx::Result<String> {
        if let Some(id) = get(db, INSTANCE_ID).await? {
            return Ok(id);
        }
        let id = crate::util::new_id("kh");
        sqlx::query("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)")
            .bind(INSTANCE_ID)
            .bind(&id)
            .execute(db)
            .await?;
        Ok(get(db, INSTANCE_ID).await?.unwrap_or(id))
    }
}
