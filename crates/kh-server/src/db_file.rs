//! Stops Keyholder when its database file is deleted or replaced under it.
//!
//! SQLite would go on writing to the old file, which nobody can open any more: approvals, take-backs and events would be
//! gone at the next start. Every write transaction checks as well (`kh_store::Store::begin_write`). After the stop, the
//! next start opens what is there now, and [`crate::restored`] finds out if that is an older copy.

use std::time::Duration;

use crate::config::Config;
use crate::events::Store;

/// How often the file is looked at.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How long the alert may take.
const ALERT_WAIT: Duration = Duration::from_secs(10);

/// Waits until the file isn't the one that was opened, alerts, and says why Keyholder has to stop.
pub async fn replaced(cfg: &Config, store: &Store) -> anyhow::Error {
    while store.check_file().is_ok() {
        tokio::time::sleep(LOOK_EVERY).await;
    }
    tracing::error!(
        "the database file was deleted or replaced while Keyholder ran; stopping, so that nothing is written to the \
         old one"
    );
    let alert = async {
        // The channels are still in the old file. The key is read again, because the setup wizard may have made it.
        let key = match Config::from_env() {
            Ok(now) => now.alert_key(),
            Err(_) => cfg.alert_key(),
        };
        let (Ok(key), Ok(http)) = (key, crate::alerts::http_client()) else {
            return;
        };
        let _ = crate::alerts::notify_all(
            store.pool(),
            key.as_ref(),
            &http,
            crate::alerts::Weight::Important,
            "Keyholder stopped: its database file was replaced",
            "Keyholder's database file was deleted or another one was put in its place while Keyholder ran. Keyholder \
             stopped, so that nothing is lost. If you were restoring a backup, stop Keyholder first next time, and run \
             keyholder restored after it starts. If you were not, someone changed files on Keyholder's machine: look at it.",
        )
        .await;
    };
    let _ = tokio::time::timeout(ALERT_WAIT, alert).await;
    anyhow::anyhow!("the database file was deleted or replaced while Keyholder ran")
}
