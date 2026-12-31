//! Notices that an older copy of the database was put back, and `keyholder restored`, which lets Keyholder go on after it.
//!
//! An older copy still trusts what was taken away since it was made: agent tokens, passkeys, machines, a recovery code,
//! a pause.
//! So Keyholder notes the head of its event log in the vault, within [`NOTE_EVERY`] of any event, and compares the two
//! before it serves anything and before each new note. If this database does not hold the event that the vault knows,
//! agents, machines and approvals are refused until the owner runs `keyholder restored` at the console.
//!
//! What this cannot see: a copy put back together with a copy of the vault from the same time. Then both agree, and the
//! owner has to run the command without being asked (`deploy/README.md`).

use std::sync::Arc;
use std::time::Duration;

use kh_core::id::{HostId, LoanId};
use kh_vault::{Mark, VaultClient};
use serde_json::json;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::auth::people;
use crate::events::{Actor, Store, StoreError, ev};
use crate::root;
use crate::util::now_rfc3339;

/// How often the head is noted, when it moved.
pub const NOTE_EVERY: Duration = Duration::from_secs(5);
/// How long a stop waits for the last note.
const LAST_WAIT: Duration = Duration::from_secs(3);

/// How many machines an alert names.
const NAMED: usize = 20;

/// What the database knows about being the newest one.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct State {
    pub epoch: i64,
    pub waiting_since: Option<i64>,
    pub noted_at: Option<i64>,
    pub behind_at: Option<i64>,
    pub finding: Option<String>,
    pub vault_epoch: Option<i64>,
    pub vault_code: Option<String>,
}

/// What the database knows about being the newest one.
///
/// # Errors
///
/// A database error.
pub async fn state(store: &Store) -> Result<State, sqlx::Error> {
    sqlx::query_as(
        "SELECT epoch, waiting_since, noted_at, behind_at, finding, vault_epoch, vault_code
         FROM store_state WHERE id = 1",
    )
    .fetch_one(store.pool())
    .await
}

/// What this database would note now. `None` while its log is empty.
async fn own_mark(store: &Store) -> Result<Option<Mark>, StoreError> {
    // One statement, so all of it is from the same moment.
    let row: Option<(i64, i64, Vec<u8>, Option<String>)> = sqlx::query_as(
        "SELECT s.epoch, e.seq, e.hash,
                (SELECT id FROM recovery_codes WHERE confirmed_at IS NOT NULL AND used_at IS NULL
                  ORDER BY created_at DESC LIMIT 1)
         FROM store_state s, events e WHERE s.id = 1 ORDER BY e.seq DESC LIMIT 1",
    )
    .fetch_optional(store.pool())
    .await?;
    Ok(row.map(|(epoch, seq, hash, code)| Mark {
        epoch,
        seq,
        hash: hex::encode(hash),
        code,
    }))
}

/// Why this database is not the one that left `mark`, or `None` if it is.
///
/// # Errors
///
/// A database error.
pub async fn differs(store: &Store, mark: &Mark) -> Result<Option<String>, StoreError> {
    let epoch = state(store).await?.epoch;
    // `keyholder restored` ran here, and the new run was not noted yet.
    if mark.epoch < epoch {
        return Ok(None);
    }
    if mark.epoch > epoch {
        return Ok(Some(
            "This database was copied before keyholder restored was last run.".into(),
        ));
    }
    let head = store.head().await?.seq;
    if head < mark.seq {
        return Ok(Some(format!(
            "This database ends at event {head}, but the vault knows of event {}.",
            mark.seq
        )));
    }
    let ours: Option<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM events WHERE seq = ?")
        .bind(mark.seq)
        .fetch_optional(store.pool())
        .await?;
    Ok((ours.map(hex::encode).as_deref() != Some(mark.hash.as_str())).then(|| {
        format!(
            "Event {} in this database is not the one the vault knows. Events after an older copy was made are missing, \
             or this is another database.",
            mark.seq
        )
    }))
}

/// Compares the database with the vault's note, and keeps the note up to date.
#[derive(Debug)]
pub struct Noting {
    vault: Arc<VaultClient>,
    store: Store,
    http: reqwest::Client,
    alert_key: Option<Arc<crate::sealed::AlertKey>>,
    /// The last note this process left.
    noted: Option<Mark>,
    /// Whether the log says that the vault did not take part.
    said_away: bool,
}

impl Noting {
    /// Notes the head of `store` in `vault`.
    #[must_use]
    pub fn new(
        vault: Arc<VaultClient>,
        store: Store,
        http: reqwest::Client,
        alert_key: Option<Arc<crate::sealed::AlertKey>>,
    ) -> Self {
        Self {
            vault,
            store,
            http,
            alert_key,
            noted: None,
            said_away: false,
        }
    }

    /// The first comparison after a start. Until one succeeds, agents and approvals are refused.
    ///
    /// # Errors
    ///
    /// The database cannot be read or written.
    pub async fn begin(&mut self) -> anyhow::Result<()> {
        sqlx::query("UPDATE store_state SET waiting_since = ? WHERE id = 1")
            .bind(kh_store::now_ms())
            .execute(self.store.pool())
            .await?;
        self.step().await
    }

    /// Compares and notes, if there is something to do. A vault that is sealed or away is tried again at the next step.
    ///
    /// # Errors
    ///
    /// The database cannot be read or written.
    pub async fn step(&mut self) -> anyhow::Result<()> {
        let s = state(&self.store).await?;
        if s.behind_at.is_some() {
            return Ok(());
        }
        let own = own_mark(&self.store).await?;
        if s.waiting_since.is_none() && own == self.noted {
            return Ok(());
        }
        let there = match self.vault.newest_mark().await {
            Ok(m) => m,
            Err(e) => {
                self.away(&e);
                return Ok(());
            }
        };
        match &there {
            Some(mark) => {
                if let Some(what) = differs(&self.store, mark).await? {
                    return self.halt(mark, &what).await;
                }
            }
            None if s.noted_at.is_some() => self.lost().await?,
            None => {}
        }
        if s.waiting_since.is_some() {
            sqlx::query("UPDATE store_state SET waiting_since = NULL WHERE id = 1")
                .execute(self.store.pool())
                .await?;
        }
        let Some(own) = own else { return Ok(()) };
        if there.as_ref() != Some(&own)
            && let Err(e) = self.vault.leave_mark(&own).await
        {
            self.away(&e);
            return Ok(());
        }
        if s.noted_at.is_none() || there.is_none() {
            sqlx::query("UPDATE store_state SET noted_at = ? WHERE id = 1")
                .bind(kh_store::now_ms())
                .execute(self.store.pool())
                .await?;
        }
        self.said_away = false;
        self.noted = Some(own);
        Ok(())
    }

    /// Said once: a sealed vault has its own events and alerts.
    fn away(&mut self, e: &kh_vault::VaultError) {
        if !self.said_away {
            self.said_away = true;
            tracing::warn!(error = %e, "the vault's note of the newest event could not be read or written");
        }
    }

    /// The vault once had a note and has none now.
    async fn lost(&self) -> anyhow::Result<()> {
        let mut tx = self.store.begin_write().await?;
        sqlx::query("UPDATE store_state SET noted_at = NULL WHERE id = 1")
            .execute(tx.conn())
            .await?;
        tx.append_event(ev("store.note_lost", Actor::System, None, json!({})))
            .await?;
        tx.commit().await?;
        self.alert(
            "Keyholder: its note in the vault is gone",
            "Keyholder notes its newest event in the vault, to notice when an older copy of its database is put back. \
             That note is gone, so an older copy can't be noticed this time. Keyholder goes on and leaves a new note. If \
             nobody replaced the vault, find out who can write to it.",
        )
        .await;
        Ok(())
    }

    async fn halt(&self, mark: &Mark, what: &str) -> anyhow::Result<()> {
        let mut tx = self.store.begin_write().await?;
        sqlx::query(
            "UPDATE store_state SET waiting_since = NULL, behind_at = ?, finding = ?, vault_epoch = ?, vault_code = ?
             WHERE id = 1",
        )
        .bind(kh_store::now_ms())
        .bind(what)
        .bind(mark.epoch)
        .bind(&mark.code)
        .execute(tx.conn())
        .await?;
        // The copy may hold a session that was ended since.
        sqlx::query("DELETE FROM sessions WHERE kind = 'person'")
            .execute(tx.conn())
            .await?;
        tx.append_event(ev(
            "store.behind",
            Actor::System,
            None,
            json!({ "what": what, "vault_seq": mark.seq }),
        ))
        .await?;
        tx.commit().await?;
        let machines = machines_text(&self.store).await?;
        tracing::warn!(reason = %what, "this database is an older copy; run `keyholder restored`");
        self.alert(
            "Keyholder: its database is an older copy, lending halted",
            &format!(
                "{what} Nothing is lent and nothing can be approved until you run keyholder restored on Keyholder's \
                 machine. If you did not put a backup back, someone changed Keyholder's database: look at that machine. \
                 {machines}"
            ),
        )
        .await;
        Ok(())
    }

    async fn alert(&self, title: &str, message: &str) {
        let (_, failed) = crate::alerts::notify_all(
            self.store.pool(),
            self.alert_key.as_deref(),
            &self.http,
            crate::alerts::Weight::Important,
            title,
            message,
        )
        .await;
        if failed > 0 {
            tracing::warn!(failed, "some alert channels did not take the alert");
        }
    }
}

/// The background task that [`start`] began.
#[derive(Debug)]
pub struct Running {
    stop: oneshot::Sender<()>,
    task: JoinHandle<Noting>,
}

/// Goes on comparing and noting in the background.
#[must_use]
pub fn start(mut n: Noting) -> Running {
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(NOTE_EVERY) => {}
                _ = &mut stopped => return n,
            }
            if let Err(e) = n.step().await {
                tracing::warn!(error = %e, "could not note the newest event in the vault");
            }
        }
    });
    Running { stop, task }
}

impl Running {
    /// Stops, and leaves a last note if the vault answers soon.
    pub async fn last(self) {
        let _ = self.stop.send(());
        let last = async {
            match self.task.await {
                Ok(mut n) => n.step().await,
                Err(e) => Err(e.into()),
            }
        };
        match tokio::time::timeout(LAST_WAIT, last).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "could not note the newest event in the vault")
            }
            Err(_) => tracing::warn!("the vault did not take the last note in time"),
        }
    }
}

/// A passkey this database trusts.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Trusted {
    pub id: String,
    pub person_id: String,
    pub person: String,
    pub nickname: String,
    pub created_at: String,
}

/// Every passkey this database trusts, in a fixed order.
///
/// # Errors
///
/// A database error.
pub async fn trusted(store: &Store) -> Result<Vec<Trusted>, sqlx::Error> {
    sqlx::query_as(
        "SELECT k.id, k.person_id, p.display_name AS person, k.nickname, k.created_at
         FROM passkeys k JOIN persons p ON p.id = k.person_id
         WHERE p.removed_at IS NULL ORDER BY p.created_at, k.created_at, k.id",
    )
    .fetch_all(store.pool())
    .await
}

/// A machine that this database lets call.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Machine {
    pub id: String,
    pub name: String,
    /// In Unix milliseconds, as the other one.
    pub enrolled_at: i64,
    pub last_seen_at: Option<i64>,
}

/// Every machine that this database lets call, in a fixed order.
///
/// # Errors
///
/// A database error.
pub async fn machines(store: &Store) -> Result<Vec<Machine>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, name, enrolled_at, last_seen_at FROM hosts
         WHERE enrolled_at IS NOT NULL AND removed_at IS NULL ORDER BY enrolled_at, id",
    )
    .fetch_all(store.pool())
    .await
}

/// Says which machines this database lets call, for an alert.
///
/// # Errors
///
/// A database error.
pub async fn machines_text(store: &Store) -> Result<String, sqlx::Error> {
    let all = machines(store).await?;
    if all.is_empty() {
        return Ok("This copy has no machines.".into());
    }
    let mut names: Vec<_> = all.iter().take(NAMED).map(|m| m.name.as_str()).collect();
    let more = format!("{} more", all.len().saturating_sub(NAMED));
    if all.len() > NAMED {
        names.push(&more);
    }
    Ok(format!(
        "Machines in this copy: {}. Remove any that should no longer be there.",
        names.join(", ")
    ))
}

/// What the vault last knew, for [`restore`].
///
/// # Errors
///
/// The vault can't be read, and nothing was found before either.
pub async fn known(store: &Store, vault: &VaultClient) -> anyhow::Result<Option<Mark>> {
    match vault.newest_mark().await {
        Ok(m) => Ok(m),
        Err(e) => {
            let s = state(store).await?;
            // What was found earlier will do.
            match s.vault_epoch {
                Some(epoch) => Ok(Some(Mark {
                    epoch,
                    seq: 0,
                    hash: String::new(),
                    code: s.vault_code,
                })),
                None => Err(anyhow::Error::new(e).context(
                    "Keyholder has to ask the vault what it last knew. Unseal the vault, then run this again",
                )),
            }
        }
    }
}

/// What [`restore`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// Loans taken back. Their token files are still there.
    pub loans: Vec<LoanId>,
    pub requests: u32,
    pub tokens: u32,
    pub identities: u32,
    pub sessions: u64,
    pub passkeys: usize,
    pub machines: usize,
    /// Recovery codes in this copy that were used or replaced since.
    pub codes: u64,
}

/// Lets Keyholder go on with a database that was put back: ends every agent token and loan, pauses every identity, signs
/// everyone out, removes the passkeys in `remove` and the machines in `gone`, ends every enrolment code, marks a recovery
/// code used unless it is the one the vault knows, and starts a new run of notes.
///
/// # Errors
///
/// A database error, or `remove` would leave a person without a passkey. Nothing is changed then.
pub async fn restore(
    store: &Store,
    known: Option<&Mark>,
    remove: &[Trusted],
    gone: &[Machine],
) -> anyhow::Result<Summary> {
    let by = Actor::Recovery;
    let mut tx = store.begin_write().await?;
    let ended = kh_lend::end_everything_in(&mut tx, by, kh_store::now_ms()).await?;
    let sessions = sqlx::query("DELETE FROM sessions")
        .execute(tx.conn())
        .await?
        .rows_affected();
    sqlx::query("DELETE FROM ceremonies")
        .execute(tx.conn())
        .await?;
    for k in remove {
        let person = crate::events::parse_person(&k.person_id)
            .ok_or_else(|| anyhow::anyhow!("a passkey belongs to nobody"))?;
        if !people::delete_passkey(tx.conn(), &person, &k.id).await? {
            anyhow::bail!(
                "The passkey {} is no longer there. Nothing was changed.",
                k.nickname
            );
        }
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE person_id = ?")
            .bind(&k.person_id)
            .fetch_one(tx.conn())
            .await?;
        if left == 0 {
            anyhow::bail!(
                "That would leave {} without a passkey. Nothing was changed. If none of them is right, use keyholder \
                 reset-owner.",
                k.person
            );
        }
        tx.append_event(ev(
            "auth.passkey_removed",
            by,
            Some(k.id.clone()),
            json!({ "why": "keyholder restored" }),
        ))
        .await?;
    }
    let why = json!({ "why": "keyholder restored" });
    for m in gone {
        let id = HostId::parse(&m.id)?;
        root::remove_host_in(&mut tx, id, by, why.clone())
            .await
            .map_err(|e| {
                anyhow::anyhow!("{} can't be removed: {e}. Nothing was changed.", m.name)
            })?;
    }
    // A code that still waits may have been used since.
    let waiting: Vec<String> =
        sqlx::query_scalar("SELECT id FROM hosts WHERE enrolled_at IS NULL AND removed_at IS NULL")
            .fetch_all(tx.conn())
            .await?;
    for id in &waiting {
        root::remove_host_in(&mut tx, HostId::parse(id)?, by, why.clone()).await?;
    }
    // Without a note there is nothing to tell a used code by.
    let codes = match known {
        None => 0,
        Some(m) => sqlx::query(
            "UPDATE recovery_codes SET used_at = ? WHERE used_at IS NULL AND id IS NOT ?",
        )
        .bind(now_rfc3339())
        .bind(&m.code)
        .execute(tx.conn())
        .await?
        .rows_affected(),
    };
    sqlx::query(
        "UPDATE store_state SET epoch = max(epoch, ?) + 1, waiting_since = NULL, behind_at = NULL, finding = NULL,
                vault_epoch = NULL, vault_code = NULL WHERE id = 1",
    )
    .bind(known.map_or(0, |m| m.epoch))
    .execute(tx.conn())
    .await?;
    tx.append_event(ev(
        "store.restored",
        by,
        None,
        json!({
            "loans": ended.loans.len(),
            "requests": ended.requests,
            "tokens": ended.tokens,
            "identities_paused": ended.identities,
            "sessions_ended": sessions,
            "passkeys_removed": remove.len(),
            "machines_removed": gone.len(),
            "recovery_codes_ended": codes,
        }),
    ))
    .await?;
    tx.commit().await?;
    Ok(Summary {
        loans: ended.loans,
        requests: ended.requests,
        tokens: ended.tokens,
        identities: ended.identities,
        sessions,
        passkeys: remove.len(),
        machines: gone.len(),
        codes,
    })
}

/// Reads which entries of a list to remove from what was typed: numbers from the list, with spaces or commas between.
/// `None` if it is anything else.
#[must_use]
pub fn picked<T: Clone>(typed: &str, listed: &[T]) -> Option<Vec<T>> {
    let mut n = typed
        .split([' ', ','])
        .filter(|w| !w.is_empty())
        .map(|w| w.parse::<usize>().ok())
        .collect::<Option<Vec<_>>>()?;
    n.sort_unstable();
    n.dedup();
    n.into_iter()
        .map(|i| listed.get(i.checked_sub(1)?).cloned())
        .collect()
}
