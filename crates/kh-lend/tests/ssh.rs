//! The public SSH key that an AI sends.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use kh_core::ceiling::Ceiling;
use kh_core::id::IdentityId;
use kh_core::root::SshKey;
use kh_lend::ssh::{KEYS_PER_DAY, current_key};
use kh_lend::{Clock, Config, LendError, Lender};
use kh_store::{Store, rows};
use kh_testkit::FakeVault;

const T0: i64 = 1_766_160_000_000;

#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    fn local_minute_of_day(&self) -> u16 {
        600
    }
}

/// A key for each letter. Nobody has its private half.
fn key(c: char) -> SshKey {
    let line = format!(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA{}",
        c.to_string().repeat(42)
    );
    SshKey::parse(&line).unwrap()
}

#[tokio::test]
async fn an_identity_has_one_key_and_replacing_it_leaves_a_trace() {
    let store = Store::open_in_memory().await.unwrap();
    let bot = IdentityId::from_parts(1, [1; 10]).unwrap();
    let mut tx = store.begin_write().await.unwrap();
    rows::insert_identity(tx.conn(), bot, "CI bot", &Ceiling::closed(), T0)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let clock = Arc::new(AtomicI64::new(T0));
    let lender = Lender::new(
        store.clone(),
        FakeVault::default(),
        TestClock(clock.clone()),
        Config::default(),
    );
    let now = || async {
        let mut conn = store.pool().acquire().await.unwrap();
        current_key(&mut conn, bot).await.unwrap().map(|k| k.key)
    };
    let events = || async {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'ssh.key_set'")
            .fetch_one(store.pool())
            .await
            .unwrap();
        n
    };

    assert_eq!(now().await, None);
    let first = lender.set_ssh_key(bot, key('A')).await.unwrap();
    clock.store(T0 + 1000, Ordering::SeqCst);
    assert_eq!(lender.set_ssh_key(bot, key('A')).await.unwrap(), first);
    assert_eq!(events().await, 1, "the same key again is no news");
    lender.set_ssh_key(bot, key('B')).await.unwrap();
    assert_eq!((now().await, events().await), (Some(key('B')), 2));

    // Only so many in a day.
    for (_, c) in (2..KEYS_PER_DAY).zip('C'..) {
        lender.set_ssh_key(bot, key(c)).await.unwrap();
    }
    let last = now().await;
    assert!(matches!(
        lender.set_ssh_key(bot, key('Z')).await,
        Err(LendError::TooManyKeys)
    ));
    assert_eq!(now().await, last);
    clock.store(T0 + 86_402_000, Ordering::SeqCst);
    lender.set_ssh_key(bot, key('Z')).await.unwrap();

    // What was there stays on record as it was.
    for sql in [
        "DELETE FROM identity_ssh_keys",
        "UPDATE identity_ssh_keys SET ended_at = NULL",
        "UPDATE identity_ssh_keys SET public_key = (SELECT public_key FROM identity_ssh_keys LIMIT 1)",
    ] {
        sqlx::query(sql).execute(store.pool()).await.unwrap_err();
    }

    // A paused identity changes nothing.
    sqlx::query("UPDATE identities SET paused_at = 1, paused_reason = 'test' WHERE id = ?")
        .bind(bot.to_string())
        .execute(store.pool())
        .await
        .unwrap();
    assert!(matches!(
        lender.set_ssh_key(bot, key('Y')).await,
        Err(LendError::IdentityPaused { .. })
    ));
    assert_eq!(now().await, Some(key('Z')));
}
