//! Machines with a root helper: adding one, enrolling it, and the signed root policy. Decision 0003.
//!
//! Keyholder only passes signed things on. The helper trusts what an owner's passkey signed and what the owner
//! confirmed at the machine, never Keyholder's word alone.

pub mod actions;
mod activity;
pub mod api;
pub mod deliveries;
pub mod folders;
pub mod looks;
pub mod visits;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use kh_core::id::{HostId, PersonId};
use kh_core::root::{DeliveryRule, Grant, Section, Task};
use kh_proof::enrol::{Answer, Code, HOST_TOKEN_PREFIX, TrustedKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqliteConnection;
use zeroize::Zeroizing;

use crate::auth::people;
use crate::events::{Actor, Store, WriteTx, ev};
use crate::sealed::AlertKey;
use crate::util::{random_bytes, sha256};
use crate::web::AppState;
use crate::web::error::{AppError, AppResult};

/// How long an enrolment code lasts.
const CODE_MS: i64 = 15 * 60 * 1000;
/// `last_seen_at` moves at most this often.
const SEEN_EVERY_MS: i64 = 60_000;
/// The most machines in use at once, so that one policy save stays small.
const MAX_HOSTS: i64 = 200;

/// A new `h_` id.
fn new_host_id() -> AppResult<HostId> {
    let ms = u64::try_from(kh_store::now_ms()).unwrap_or(0);
    HostId::from_parts(ms, random_bytes())
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("no host id: the clock is wrong")))
}

/// What the enrolment codes in the database are sealed with. It is made anew at each start and is only ever in
/// memory, so the database, or any copy of it, never tells a code. A hash wouldn't do: the code itself is never sent,
/// the helper only proves that it knows it, and whatever can check that proof could also be used to make one.
struct CodeKey {
    key: AlertKey,
    /// Codes from before this can't be read any more.
    since: i64,
}

static CODE_KEY: LazyLock<CodeKey> = LazyLock::new(|| CodeKey {
    key: AlertKey::derive(&*Zeroizing::new(random_bytes::<32>())),
    since: kh_store::now_ms(),
});

/// Names a machine and makes its one-time code. The code is returned to be shown once. It is kept sealed until it is
/// used, runs out or Keyholder restarts.
pub(crate) async fn add_host(
    tx: &mut WriteTx,
    name: &str,
    by: PersonId,
    proof_id: &str,
) -> AppResult<(HostId, Code)> {
    check_name_free(tx.conn(), name).await?;
    let id = new_host_id()?;
    let code = Code::new(random_bytes());
    let sealed = CODE_KEY.key.seal(&id.to_string(), &code.shown());
    let now = kh_store::now_ms();
    sqlx::query("INSERT INTO hosts (id, name, created_at) VALUES (?, ?, ?)")
        .bind(id.to_string())
        .bind(name)
        .bind(now)
        .execute(tx.conn())
        .await?;
    sqlx::query(
        "INSERT INTO host_codes (host_id, sealed, created_at, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(sealed)
    .bind(now)
    .bind(now + CODE_MS)
    .execute(tx.conn())
    .await?;
    tx.append_event(ev(
        "host.added",
        Actor::Person(by),
        Some(id.to_string()),
        json!({ "name": name, "proof": proof_id }),
    ))
    .await?;
    Ok((id, code))
}

async fn check_name_free(conn: &mut SqliteConnection, name: &str) -> AppResult<()> {
    let (taken, count): (bool, i64) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM hosts WHERE name = ? AND removed_at IS NULL),
                (SELECT count(*) FROM hosts WHERE removed_at IS NULL)",
    )
    .bind(name)
    .fetch_one(conn)
    .await?;
    if taken {
        return Err(AppError::Conflict(
            "Another machine has that name. Remove it first, or pick another name.".into(),
        ));
    }
    if count >= MAX_HOSTS {
        return Err(AppError::Conflict(
            "There are already 200 machines. Remove one first.".into(),
        ));
    }
    Ok(())
}

/// Wipes the codes that ran out or are from before the last start, and removes the machines that
/// were waiting for them, so their names are free.
///
/// # Errors
///
/// A database error.
pub async fn sweep_codes(store: &Store) -> AppResult<()> {
    let since = CODE_KEY.since;
    let now = kh_store::now_ms();
    let due: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM host_codes WHERE sealed IS NOT NULL AND (expires_at <= ? OR created_at < ?))",
    )
    .bind(now)
    .bind(since)
    .fetch_one(store.pool())
    .await?;
    if !due {
        return Ok(());
    }
    let mut tx = store.begin_write().await?;
    let ended: Vec<String> = sqlx::query_scalar(
        "UPDATE host_codes SET sealed = NULL, ended_at = ?1
         WHERE sealed IS NOT NULL AND (expires_at <= ?1 OR created_at < ?2) RETURNING host_id",
    )
    .bind(now)
    .bind(since)
    .fetch_all(tx.conn())
    .await?;
    for id in ended {
        let removed = sqlx::query(
            "UPDATE hosts SET removed_at = ? WHERE id = ? AND enrolled_at IS NULL AND removed_at IS NULL",
        )
        .bind(now)
        .bind(&id)
        .execute(tx.conn())
        .await?;
        if removed.rows_affected() == 1 {
            tx.append_event(ev(
                "host.removed",
                Actor::System,
                Some(id),
                json!({ "why": "the enrolment code ran out, or Keyholder restarted" }),
            ))
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub(crate) use activity::{NoRoom, Whose, filled_the_day};

/// Sends an important alert, without holding up the caller.
pub(crate) fn alert(app: &AppState, title: &'static str, message: &'static str) {
    crate::alerts::notify_soon(app, crate::alerts::Weight::Important, title, message);
}

/// How often [`watch`] looks.
const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Ends enrolment codes that ran out, and alerts when a run started and never said how it ended or a
/// folder didn't close, a visit didn't end or a delivered value may still be there.
pub fn watch(app: AppState) {
    tokio::spawn(async move {
        let mut since = kh_store::now_ms();
        let mut stuck_since = since;
        let mut visit_since = since;
        let mut delivery_since = since;
        let mut tick = tokio::time::interval(WATCH_EVERY);
        loop {
            tick.tick().await;
            if let Err(e) = sweep_codes(&app.store).await {
                tracing::warn!(error = ?e, "could not end old enrolment codes");
            }
            if let Err(e) = activity::prune(&app.store).await {
                tracing::warn!(error = ?e, "could not remove old activity");
            }
            let silent: Result<Option<i64>, _> = sqlx::query_scalar(
                "SELECT max(finished_at) FROM root_runs WHERE outcome = 'unknown' AND finished_at > ?",
            )
            .bind(since)
            .fetch_one(app.store.pool())
            .await;
            match silent {
                Ok(Some(at)) => {
                    since = at;
                    alert(
                        &app,
                        "Keyholder: a root command never reported back",
                        "A command that you approved started as root, and its machine never said how it ended. Look \
                         at that machine and at its log of runs.",
                    );
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "could not look for silent root runs"),
            }
            let stuck: Result<Option<i64>, _> = sqlx::query_scalar(
                "SELECT max(stuck_at) FROM ssh_visits WHERE state <> 'ended' AND stuck_at > ?",
            )
            .bind(visit_since)
            .fetch_one(app.store.pool())
            .await;
            match stuck {
                Ok(Some(at)) => {
                    visit_since = at;
                    alert(
                        &app,
                        "Keyholder: an SSH visit may not be over",
                        "The time of an AI's visit is up, or you took it back, and the machine has not said that all of it \
                         ended. sudo kh-hostd ssh end all, at that machine, ends it there.",
                    );
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(error = %e, "could not look for visits that didn't end"),
            }
            let stuck: Result<Option<i64>, _> = sqlx::query_scalar(
                "SELECT max(stuck_at) FROM deliveries WHERE state <> 'removed' AND stuck_at > ?",
            )
            .bind(delivery_since)
            .fetch_one(app.store.pool())
            .await;
            match stuck {
                Ok(Some(at)) => {
                    delivery_since = at;
                    alert(
                        &app,
                        "Keyholder: a machine didn't say what it did with a delivered value",
                        "A value was sent to a machine, or you wanted one gone from there, and the machine has not said \
                         that it is done. Look at that machine, and change the key if you can't tell.",
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "could not look for deliveries that got stuck")
                }
            }
            let stuck: Result<Option<i64>, _> = sqlx::query_scalar(
                "SELECT max(stuck_at) FROM folder_loans WHERE state <> 'ended' AND stuck_at > ?",
            )
            .bind(stuck_since)
            .fetch_one(app.store.pool())
            .await;
            match stuck {
                Ok(Some(at)) => {
                    stuck_since = at;
                    alert(
                        &app,
                        "Keyholder: a folder may still be open to an AI",
                        "A folder's time is up, or you took it back, and its machine has not said that it is closed. \
                         Look at that machine.",
                    );
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "could not look for folders that didn't close")
                }
            }
        }
    });
}

/// Keyholder's reply to a helper that knows a live code.
#[derive(Debug)]
pub struct Enrolled {
    /// The [`Answer`], as the exact text the proof covers.
    pub answer: String,
    /// The proof, by the same code.
    pub proof: [u8; 32],
}

/// Enrols the machine whose code the helper knows. `None` when no live code fits; the caller limits tries by address.
///
/// # Errors
///
/// A database error, or no owner to trust.
pub async fn enrol(
    store: &Store,
    origin: &str,
    rp_id: &str,
    helper_random: &[u8; 32],
    proof: &[u8],
) -> AppResult<Option<Enrolled>> {
    let now = kh_store::now_ms();
    let mut tx = store.begin_write().await?;
    let live: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
        "SELECT h.id, h.name, c.sealed FROM host_codes c JOIN hosts h ON h.id = c.host_id
         WHERE c.sealed IS NOT NULL AND c.expires_at > ? AND h.enrolled_at IS NULL AND h.removed_at IS NULL",
    )
    .bind(now)
    .fetch_all(tx.conn())
    .await?;
    let found = live.into_iter().find_map(|(id, name, sealed)| {
        let code = Code::parse(&CODE_KEY.key.open(&id, &sealed).ok()?)?;
        code.check_hello(helper_random, proof)
            .then_some((id, name, code))
    });
    let Some((id, name, code)) = found else {
        return Ok(None);
    };
    let passkeys = owner_keys(tx.conn()).await?;
    if passkeys.is_empty() {
        return Err(AppError::Conflict("No owner has a passkey yet.".into()));
    }
    let server_random: [u8; 32] = random_bytes();
    let answer = serde_json::to_string(&Answer {
        host: HostId::parse(&id)
            .map_err(|e| AppError::Internal(anyhow::anyhow!("host id: {e}")))?,
        name,
        origin: origin.to_owned(),
        rp_id: rp_id.to_owned(),
        passkeys,
        server_random: hex::encode(server_random),
    })?;
    let token = code.host_token(helper_random, &server_random);
    sqlx::query("UPDATE hosts SET token_hash = ?, enrolled_at = ?, last_seen_at = ? WHERE id = ?")
        .bind(&sha256(token.as_bytes())[..])
        .bind(now)
        .bind(now)
        .bind(&id)
        .execute(tx.conn())
        .await?;
    sqlx::query("UPDATE host_codes SET sealed = NULL, ended_at = ? WHERE host_id = ?")
        .bind(now)
        .bind(&id)
        .execute(tx.conn())
        .await?;
    tx.append_event(ev("host.enrolled", Actor::System, Some(id), json!({})))
        .await?;
    tx.commit().await?;
    Ok(Some(Enrolled {
        proof: code.sign_answer(helper_random, &answer),
        answer,
    }))
}

/// The passkeys of every owner. An approver's never counts for root.
pub(crate) async fn owner_keys(conn: &mut SqliteConnection) -> AppResult<Vec<TrustedKey>> {
    let mut out = Vec::new();
    for p in people::owners(&mut *conn).await? {
        for k in people::passkeys_for(&mut *conn, &p).await? {
            out.push(TrustedKey {
                id: k.id,
                person: p,
                nickname: k.nickname,
                credential: k.cred,
            });
        }
    }
    Ok(out)
}

/// The machine a `khh_` token belongs to.
///
/// # Errors
///
/// A database error.
pub async fn host_for_token(store: &Store, token: &str) -> AppResult<Option<HostId>> {
    if !token.starts_with(HOST_TOKEN_PREFIX) {
        return Ok(None);
    }
    let row: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT id, last_seen_at FROM hosts WHERE token_hash = ? AND removed_at IS NULL",
    )
    .bind(&sha256(token.as_bytes())[..])
    .fetch_optional(store.pool())
    .await?;
    let Some((id, seen)) = row else {
        return Ok(None);
    };
    let now = kh_store::now_ms();
    if seen.is_none_or(|s| now - s >= SEEN_EVERY_MS) {
        sqlx::query("UPDATE hosts SET last_seen_at = ? WHERE id = ? AND removed_at IS NULL")
            .bind(now)
            .bind(&id)
            .execute(store.pool())
            .await?;
    }
    Ok(HostId::parse(&id).ok())
}

/// Stops trusting a machine. Needs no step-up, since it only takes access away.
///
/// # Errors
///
/// [`AppError::NotFound`]; a database error.
pub async fn remove_host(store: &Store, id: HostId, by: PersonId) -> AppResult<()> {
    let mut tx = store.begin_write().await?;
    remove_host_in(&mut tx, id, Actor::Person(by), json!({})).await?;
    tx.commit().await?;
    Ok(())
}

/// The same inside `tx`, with `data` for the event.
///
/// # Errors
///
/// [`AppError::NotFound`]; a database error.
pub(crate) async fn remove_host_in(
    tx: &mut WriteTx,
    id: HostId,
    by: Actor,
    data: Value,
) -> AppResult<()> {
    let now = kh_store::now_ms();
    let done = sqlx::query("UPDATE hosts SET removed_at = ? WHERE id = ? AND removed_at IS NULL")
        .bind(now)
        .bind(id.to_string())
        .execute(tx.conn())
        .await?;
    if done.rows_affected() != 1 {
        return Err(AppError::NotFound);
    }
    sqlx::query(
        "UPDATE host_codes SET sealed = NULL, ended_at = ? WHERE host_id = ? AND sealed IS NOT NULL",
    )
    .bind(now)
    .bind(id.to_string())
    .execute(tx.conn())
    .await?;
    kh_lend::root::end_host_requests(tx, id, by, now)
        .await
        .map_err(crate::auth::lend_actions::app_error)?;
    tx.append_event(ev("host.removed", by, Some(id.to_string()), data))
        .await?;
    Ok(())
}

/// What the owner sets for one machine. Keyholder adds the machine's id and the serial.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rules {
    /// Who may ask for what, by account.
    #[serde(default)]
    pub accounts: BTreeMap<String, Grant>,
    /// The tasks.
    #[serde(default)]
    pub tasks: BTreeMap<String, Task>,
    /// Additions to the alarm list.
    #[serde(default)]
    pub alarms: BTreeSet<String>,
    /// Additions to the names that are left out of a lent folder.
    #[serde(default)]
    pub leave_out: BTreeSet<String>,
    /// The keys whose values may be delivered to services.
    #[serde(default)]
    pub deliveries: BTreeMap<String, DeliveryRule>,
}

/// The newest policy's serial, 0 before the first.
pub(crate) async fn newest_serial(conn: &mut SqliteConnection) -> AppResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT coalesce(max(serial), 0) FROM root_policies")
            .fetch_one(conn)
            .await?,
    )
}

/// Refuses a change that was made to an older policy than the newest.
pub(crate) async fn check_newest(conn: &mut SqliteConnection, after: i64) -> AppResult<()> {
    if newest_serial(conn).await? != after {
        return Err(AppError::Conflict(
            "The rules changed since you opened this page. Reload it and make your change again."
                .into(),
        ));
    }
    Ok(())
}

/// The whole next policy: a section for every machine in use, with `changes` in place of what those machines had.
pub(crate) async fn next_policy(
    conn: &mut SqliteConnection,
    changes: &BTreeMap<HostId, Rules>,
) -> AppResult<Vec<(String, Section)>> {
    let last = newest_serial(conn).await?;
    let serial = u64::try_from(last + 1).unwrap_or(1);
    let hosts: Vec<(String, String)> =
        sqlx::query_as("SELECT id, name FROM hosts WHERE removed_at IS NULL ORDER BY id")
            .fetch_all(&mut *conn)
            .await?;
    let mut out = Vec::with_capacity(hosts.len());
    let mut used = 0;
    for (id, name) in hosts {
        let host =
            HostId::parse(&id).map_err(|e| AppError::Internal(anyhow::anyhow!("host id: {e}")))?;
        let mut section = match changes.get(&host) {
            Some(r) => {
                used += 1;
                Section {
                    host,
                    serial,
                    accounts: r.accounts.clone(),
                    tasks: r.tasks.clone(),
                    alarms: r.alarms.clone(),
                    leave_out: r.leave_out.clone(),
                    deliveries: r.deliveries.clone(),
                }
            }
            None => kh_lend::root::newest_section(conn, host)
                .await
                .map_err(crate::auth::lend_actions::app_error)?,
        };
        section.serial = serial;
        section
            .check()
            .map_err(|e| AppError::bad(format!("{name}: {e}")))?;
        for g in section.accounts.values() {
            let known: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM identities WHERE id = ? AND id <> ?)",
            )
            .bind(g.identity.to_string())
            .bind(kh_store::DELIVERIES_IDENTITY)
            .fetch_one(&mut *conn)
            .await?;
            if !known {
                return Err(AppError::bad(format!(
                    "{name}: an account names an AI that doesn't exist."
                )));
            }
        }
        out.push((name, section));
    }
    if used != changes.len() {
        return Err(AppError::NotFound);
    }
    Ok(out)
}

/// Stores a policy the owner just signed.
pub(crate) async fn save_policy(
    tx: &mut WriteTx,
    sections: &[(String, Section)],
    by: PersonId,
    proof_id: &str,
) -> AppResult<i64> {
    let Some(serial) = sections
        .first()
        .and_then(|(_, s)| i64::try_from(s.serial).ok())
    else {
        return Err(AppError::Conflict("Add a machine first.".into()));
    };
    sqlx::query(
        "INSERT INTO root_policies (serial, set_by, proof_id, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(serial)
    .bind(by.to_string())
    .bind(proof_id)
    .bind(kh_store::now_ms())
    .execute(tx.conn())
    .await?;
    let mut hashes = serde_json::Map::new();
    for (_, s) in sections {
        let hash = s.hash();
        sqlx::query("INSERT INTO root_policy_sections (serial, host_id, section, sha256) VALUES (?, ?, ?, ?)")
            .bind(serial)
            .bind(s.host.to_string())
            .bind(s.text())
            .bind(&hash[..])
            .execute(tx.conn())
            .await?;
        hashes.insert(s.host.to_string(), json!(hex::encode(hash)));
    }
    tx.append_event(ev(
        "root.policy_set",
        Actor::Person(by),
        Some(serial.to_string()),
        json!({ "proof": proof_id, "sections": hashes }),
    ))
    .await?;
    Ok(serial)
}
