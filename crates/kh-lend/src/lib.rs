//! The lending core: requests, the ceiling verdict, approval, minting, uses, take-back, the
//! revocation queue, the flood brakes, the read limit and "Shut it all down".
//!
//! Every change is written with its event in one `BEGIN IMMEDIATE` transaction. The order of
//! writes follows spec 6.1:
//!
//! - a request is checked against the ceiling before anything reaches a person, and a refused
//!   request is stored as refused;
//! - a loan's row and event are written before the token is minted, its accessor before the token
//!   is unwrapped, and the token is checked by accessor before the loan becomes active;
//! - a use is recorded before the vault is asked, and a use that cannot be recorded is not made;
//! - a take-back updates the database first, then deletes the token file, then revokes at the
//!   vault, queuing the revocation if the vault cannot be reached. While anything is queued,
//!   nothing is lent and nothing is read.
//!
//! The vault and the token files are reached through [`Backend`], so the rules here can be tested
//! without a vault. Spec: sections 3, 4.2 to 4.5 and 6.1. API: `docs/api/openapi.yaml`.

mod approve;
pub mod audit;
pub mod backend;
mod broker;
pub mod delivery;
mod error;
pub mod folder;
mod keys;
pub use kh_core::redact;
mod recording;
mod requests;
mod restored;
mod retry;
pub mod root;
pub mod ssh;
mod takeback;
pub mod tokens;
mod used;
mod vault;
mod views;
pub mod visit;

pub use approve::{
    APPROVE_ACTION, ApprovalInput, Approved, NewKeyInput, ProofId, ValueSource, destination_sha256,
};
pub use audit::{AuditFinding, AuditReport, AuditWatch};
pub use backend::{
    Backend, Clock, Expose, FailureKind, MintTerms, Minted, SystemClock, VaultFailure, VaultState,
};
pub use broker::BrokerAsk;
pub use delivery::{
    DeliveryAsk, DeliveryOrder, DeliveryRefusal, DeliveryReport, DeliveryView, Standing,
    StandingState, outdated_deliveries,
};
pub use error::{Halt, LendError};
pub use folder::{
    FOLDER_APPROVE_ACTION, FolderAsk, FolderLoan, FolderLoanState, FolderOrder, FolderRefusal,
    FolderReport, FolderView,
};
pub use keys::{AddKey, DESTINATION_ACTION, KeyFolder, MOVE_ACTION, REPLACE_ACTION};
pub use recording::{Recorded, recorded};
pub use requests::{CANARY_PAUSE, DECLINE_PAUSE, FLOOD_PAUSE, KeyRequest, NewKeyRequest};
pub use restored::{Ended, RESTORED_PAUSE, end_everything_in};
pub use retry::{REPORT_WINDOW_MS, RETRY_INVITE_MS, RetryInvitation};
pub use root::{
    ROOT_APPROVE_ACTION, ROOT_TTL_MS, RootAsk, RootOutcome, RootRefusal, RootResult, RootState,
    RootView,
};
pub use ssh::IdentityKey;
pub use takeback::{DrainReport, OWNER_PAUSE, SHUTDOWN_PAUSE, ShutdownReport, queue_revocation};
pub use tokens::{AuthOutcome, Caller, TokenFacts, TokenTerms};
pub use used::{AccessId, MAX_POINTS, SAY_WINDOW_MS, Said, Unsaid, said};
pub use vault::VaultBackend;
pub use views::{
    CeilingView, FolderNames, LoanView, Named, NewKeyAsk, Paused, RequestView, RetryView,
    Revocation, Status, WhoAmI, refusal_message,
};
pub use visit::{
    SSH_APPROVE_ACTION, Visit, VisitAsk, VisitReport, VisitState, VisitView, VisitWork,
    refusal_words,
};

use kh_core::ceiling::{Ceiling, KeyFacts};
use kh_core::event::{Actor, EventKind};
use kh_core::id::{FolderId, IdentityId, KeyId, Ulid};
use kh_core::model::{ExposureTier, KeyKind};
use kh_store::{NewEvent, Store, WriteTx};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

/// The longest loan the vault's loan role allows.
pub const MAX_DURATION_SECS: u32 = 24 * 60 * 60;
/// The shortest loan: the vault client refuses a TTL under a minute.
pub const MIN_DURATION_SECS: u32 = 60;
/// The most uses one loan may have.
pub const MAX_USES: u32 = 1000;

/// The limits the owner can change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Host names no key may be sent to: Keyholder's, the broker's and the vault's. By name only
    /// (decision 0002): several services often share one address behind a reverse proxy.
    pub own_hosts: Vec<String>,
    /// Requests one brokered loan may make in an hour before it pauses (decision 0002).
    pub broker_requests_per_hour: u32,
    /// Requests its destination may refuse in an hour before it pauses.
    pub broker_refusals_per_hour: u32,
    /// Requests in the flood window that pause the identity (spec 4.3).
    pub flood_requests: u32,
    /// The flood window, in seconds.
    pub flood_window_secs: u32,
    /// Declines in a row that pause the identity.
    pub decline_streak: u32,
    /// How long a request waits for a person before it expires, in seconds.
    pub request_ttl_secs: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            own_hosts: Vec::new(),
            broker_requests_per_hour: 300,
            broker_refusals_per_hour: 20,
            flood_requests: 10,
            flood_window_secs: 600,
            decline_streak: 3,
            request_ttl_secs: 24 * 60 * 60,
        }
    }
}

/// The lending core.
pub struct Lender<B: Backend> {
    inner: Arc<Inner<B>>,
}

struct Inner<B> {
    store: Store,
    backend: B,
    clock: Box<dyn Clock>,
    config: Config,
    /// Woken when any request leaves `pending`, for `kh wait`.
    decided: Notify,
    /// One drain of the revocation queue at a time.
    draining: Mutex<()>,
}

impl<B: Backend> Clone for Lender<B> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<B: Backend> std::fmt::Debug for Lender<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lender")
            .field("config", &self.inner.config)
            .finish_non_exhaustive()
    }
}

impl<B: Backend> Lender<B> {
    /// A lending core over `store` and `backend`.
    pub fn new(store: Store, backend: B, clock: impl Clock, config: Config) -> Self {
        Self {
            inner: Arc::new(Inner {
                store,
                backend,
                clock: Box::new(clock),
                config,
                decided: Notify::new(),
                draining: Mutex::new(()),
            }),
        }
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The backend.
    #[must_use]
    pub fn backend(&self) -> &B {
        &self.inner.backend
    }

    /// The limits.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    fn now(&self) -> i64 {
        self.inner.clock.now_ms()
    }

    fn minute(&self) -> u16 {
        self.inner.clock.local_minute_of_day()
    }

    /// Why lending is stopped, if it is: the switch, then the revocation queue, then the vault.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn halted(&self) -> Result<Option<Halt>, LendError> {
        let mut conn = self.store().pool().acquire().await?;
        halted_in(&mut conn, self.backend().state(), self.now()).await
    }
}

/// Why lending is stopped, read on `conn`.
/// How long a fresh revocation may wait before it halts lending. A routine take-back queues
/// its revocation and drains it at once; only one that failed, or is slow, halts everyone.
pub const QUEUE_GRACE_MS: i64 = 5_000;

pub(crate) async fn halted_in(
    conn: &mut SqliteConnection,
    vault: VaultState,
    now: i64,
) -> Result<Option<Halt>, LendError> {
    let store = store_state(&mut *conn).await?;
    if store.behind {
        return Ok(Some(Halt::StoreBehind));
    }
    let switch: Option<(Option<i64>, Option<i64>, Option<i64>)> = sqlx::query_as(
        "SELECT shut_down_at, drift_at, (SELECT halted_at FROM anchor_state WHERE id = 1)
         FROM lending_state WHERE id = 1",
    )
    .fetch_optional(&mut *conn)
    .await?;
    let (shut, drift, log) = switch.unwrap_or((None, None, None));
    if shut.is_some() {
        return Ok(Some(Halt::ShutDown));
    }
    // Without a log that can be trusted, nobody can say what was lent.
    if log.is_some() {
        return Ok(Some(Halt::LogMismatch));
    }
    // Someone read a key or made a loan token that nobody here approved.
    if audit::halted_by_finding(&mut *conn).await? {
        return Ok(Some(Halt::AuditMismatch));
    }
    // A vault whose layout changed may let a loan token read more than it was lent for.
    if drift.is_some() {
        return Ok(Some(Halt::VaultDrift));
    }
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM revocations
         WHERE done_at IS NULL AND (attempts > 0 OR queued_at <= ?)",
    )
    .bind(now - QUEUE_GRACE_MS)
    .fetch_one(&mut *conn)
    .await?;
    if queued > 0 {
        return Ok(Some(Halt::RevocationsPending));
    }
    Ok(match vault {
        VaultState::Ready if store.waiting => Some(Halt::StoreUnchecked),
        VaultState::Ready => None,
        VaultState::Sealed => Some(Halt::Sealed),
        VaultState::Unreachable => Some(Halt::VaultUnreachable),
    })
}

/// Whether this database may be an older copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct StoreState {
    /// It is older than the one the vault knows, and nobody has run `keyholder restored`.
    pub behind: bool,
    /// It was not compared with the vault's note since Keyholder started.
    pub waiting: bool,
}

/// Whether this database may be an older copy.
///
/// # Errors
///
/// A database error.
pub async fn store_state(conn: &mut SqliteConnection) -> Result<StoreState, sqlx::Error> {
    sqlx::query_as(
        "SELECT behind_at IS NOT NULL AS behind, waiting_since IS NOT NULL AS waiting FROM store_state WHERE id = 1",
    )
    .fetch_one(conn)
    .await
}

/// An identity as the lending core needs it.
#[derive(Debug, Clone)]
pub(crate) struct IdentityRow {
    pub name: String,
    pub ceiling: Ceiling,
    pub paused: Option<Paused>,
    pub brake_from: i64,
}

pub(crate) async fn identity_row(
    conn: &mut SqliteConnection,
    id: IdentityId,
) -> Result<IdentityRow, LendError> {
    let row = sqlx::query(
        "SELECT name, ceiling, paused_at, paused_reason, brake_from FROM identities WHERE id = ? AND id <> ?",
    )
    .bind(id.to_string())
    .bind(kh_store::DELIVERIES_IDENTITY)
    .fetch_optional(conn)
    .await?
    .ok_or(LendError::NotFound)?;
    let ceiling: String = row.try_get("ceiling")?;
    let ceiling: Ceiling = serde_json::from_str(&ceiling)
        .map_err(|_| LendError::Store(kh_store::StoreError::Corrupt("ceiling")))?;
    let paused = match (
        row.try_get::<Option<i64>, _>("paused_at")?,
        row.try_get::<Option<String>, _>("paused_reason")?,
    ) {
        (Some(at_ms), Some(reason)) => Some(Paused { at_ms, reason }),
        _ => None,
    };
    Ok(IdentityRow {
        name: row.try_get("name")?,
        ceiling,
        paused,
        brake_from: row.try_get::<Option<i64>, _>("brake_from")?.unwrap_or(0),
    })
}

/// A key, found by id or by name.
#[derive(Debug, Clone)]
pub(crate) struct KeyRow {
    pub facts: KeyFacts,
    pub name: String,
}

pub(crate) async fn find_key(
    conn: &mut SqliteConnection,
    key_ref: &str,
) -> Result<Option<KeyRow>, LendError> {
    let by_id = KeyId::parse(key_ref).ok();
    let row = match by_id {
        Some(id) => {
            sqlx::query(
                "SELECT id, name, folder_id, kind, tier, admin, canary FROM keys
                 WHERE id = ? AND deleted_at IS NULL",
            )
            .bind(id.to_string())
            .fetch_optional(conn)
            .await?
        }
        None => {
            sqlx::query(
                "SELECT id, name, folder_id, kind, tier, admin, canary FROM keys
                 WHERE name = ? AND deleted_at IS NULL",
            )
            .bind(key_ref)
            .fetch_optional(conn)
            .await?
        }
    };
    let Some(r) = row else { return Ok(None) };
    let corrupt = |w| LendError::Store(kh_store::StoreError::Corrupt(w));
    let id: String = r.try_get("id")?;
    let folder: Option<String> = r.try_get("folder_id")?;
    let kind: String = r.try_get("kind")?;
    let tier: String = r.try_get("tier")?;
    Ok(Some(KeyRow {
        facts: KeyFacts {
            id: KeyId::parse(&id).map_err(|_| corrupt("key id"))?,
            folder: match folder {
                None => None,
                Some(f) => Some(FolderId::parse(&f).map_err(|_| corrupt("folder id"))?),
            },
            kind: KeyKind::parse(&kind).ok_or_else(|| corrupt("key kind"))?,
            tier: ExposureTier::parse(&tier).ok_or_else(|| corrupt("tier"))?,
            admin: r.try_get("admin")?,
            canary: r.try_get("canary")?,
        },
        name: r.try_get("name")?,
    }))
}

pub(crate) async fn open_loans(
    conn: &mut SqliteConnection,
    identity: IdentityId,
) -> Result<u32, LendError> {
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM loans WHERE identity_id = ? AND state <> 'ended'")
            .bind(identity.to_string())
            .fetch_one(conn)
            .await?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// Pauses an identity that is not paused yet, and ends its waiting root requests and folder loans. Returns whether it changed.
pub(crate) async fn pause_identity_in(
    tx: &mut WriteTx,
    identity: IdentityId,
    actor: Actor,
    reason: &str,
    now: i64,
) -> Result<bool, LendError> {
    let done = sqlx::query(
        "UPDATE identities SET paused_at = ?, paused_reason = ? WHERE id = ? AND paused_at IS NULL",
    )
    .bind(now)
    .bind(reason)
    .bind(identity.to_string())
    .execute(tx.conn())
    .await?;
    if done.rows_affected() == 1 {
        tx.append_event(
            event("identity.paused", actor)
                .subject(identity)
                .with("reason", reason),
        )
        .await?;
        root::end_root_requests(tx, Some(identity), actor, "the identity was paused", now).await?;
        return Ok(true);
    }
    Ok(false)
}

/// A new event of `kind`. Every kind used here is a valid literal.
pub(crate) fn event(kind: &'static str, actor: Actor) -> NewEvent {
    #[allow(clippy::expect_used)]
    let kind = EventKind::new(kind).expect("event kinds in kh-lend are valid");
    NewEvent::new(kind, actor)
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A fresh ULID.
pub(crate) fn ulid(now_ms: i64) -> Ulid {
    let mut random = [0u8; 10];
    // getrandom only fails when the OS has no entropy source; there is no safe fallback.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut random).expect("the OS random source is available");
    let ms = u64::try_from(now_ms).unwrap_or(0);
    #[allow(clippy::expect_used)]
    Ulid::from_parts(ms, random).expect("a current time fits a ULID")
}

/// Checks terms against the fixed bounds every loan has.
pub(crate) fn bounded_terms(
    duration_secs: u32,
    uses: u32,
) -> Result<kh_core::model::Terms, LendError> {
    if !(MIN_DURATION_SECS..=MAX_DURATION_SECS).contains(&duration_secs) {
        return Err(LendError::BadInput(
            "duration_secs must be from 60 to 86400",
        ));
    }
    if !(1..=MAX_USES).contains(&uses) {
        return Err(LendError::BadInput("uses must be from 1 to 1000"));
    }
    kh_core::model::Terms::new(duration_secs, uses).ok_or(LendError::BadInput("terms out of range"))
}
