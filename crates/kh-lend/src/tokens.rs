//! The bearer tokens AI identities call with: issue, replace, revoke, and check on every call.
//!
//! A token (`kh_…`) lasts at most [`MAX_TOKEN_DAYS`] days and works from one machine. The owner
//! names that machine's address when issuing it, or leaves it open: the token then binds itself
//! to the first address that uses it, which must happen within [`CLAIM_MS`]. An identity has one
//! token at a time, and issuing another ends the one before at once.
//!
//! Only the SHA-256 is stored. Issuing gives access, so the server asks for a passkey first;
//! revoking takes it away and needs none.

use std::net::IpAddr;

use kh_core::event::Actor;
use kh_core::id::{IdentityId, PersonId, TokenId};
use kh_core::net::Net;
use kh_store::{StoreError, WriteTx};
use sha2::{Digest, Sha256};
use sqlx::sqlite::SqliteConnection;
use zeroize::Zeroizing;

use crate::backend::Backend;
use crate::{LendError, Lender, event, ulid};

/// The longest a token may last.
pub const MAX_TOKEN_DAYS: u32 = 90;
/// How long a token lasts when nobody says otherwise.
pub const DEFAULT_TOKEN_DAYS: u32 = 30;
/// How long a token with no address waits for its first use.
pub const CLAIM_MS: i64 = 60 * 60 * 1000;
/// How long before a token expires the owner is told.
pub const EXPIRY_WARNING_MS: i64 = 7 * DAY_MS;
/// Addresses noted for one token's misuse. Past this, tries are refused without a new note.
const MAX_NOTED_ADDRESSES: i64 = 50;
const DAY_MS: i64 = 86_400_000;

/// Where a call came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// The caller's address.
    pub ip: IpAddr,
    /// False when the call passed a proxy Keyholder is not told to trust, so `ip` may be the
    /// proxy's address and not the agent's. No token is bound to such an address.
    pub known: bool,
}

/// What a token turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    /// A live token, from its own machine.
    Agent(IdentityId),
    /// Not a token Keyholder knows, or one that was replaced or revoked.
    Unknown,
    /// It has expired, or was never used in time.
    Expired,
    /// A live token from a machine it is not bound to. It may have been copied.
    WrongMachine {
        /// Whose token.
        identity: IdentityId,
        /// The identity's name, for the alert.
        name: String,
        /// The first try from this address, so the one to alert about.
        first: bool,
    },
    /// A first use through a proxy Keyholder does not trust: it cannot tell which machine this is.
    MachineUnknown,
}

/// A token's facts, for the screens and `whoami`. Never the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenFacts {
    /// Its id.
    pub id: String,
    /// When it was issued, in Unix milliseconds.
    pub issued_ms: i64,
    /// When it stops working.
    pub expires_ms: i64,
    /// The machine it works from, once known.
    pub bound_to: Option<String>,
    /// When it must first be used, while it has no machine.
    pub claim_by_ms: Option<i64>,
}

impl TokenFacts {
    /// Whether it still works at `now`.
    #[must_use]
    pub fn is_live(&self, now: i64) -> bool {
        now < self.expires_ms
            && (self.bound_to.is_some() || self.claim_by_ms.is_some_and(|c| now < c))
    }
}

/// What the owner chose for a new token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenTerms {
    /// How long it lasts.
    pub days: u32,
    /// The machine it works from. `None` binds it to the first address that uses it.
    pub machine: Option<Net>,
}

impl TokenTerms {
    /// Checks the choices.
    ///
    /// # Errors
    ///
    /// [`LendError::BadInput`] for a lifetime out of range or an address that is not one machine.
    pub fn check(&self) -> Result<(), LendError> {
        if !(1..=MAX_TOKEN_DAYS).contains(&self.days) {
            return Err(LendError::BadInput("a token lasts from 1 to 90 days"));
        }
        if self.machine.is_some_and(|m| !m.is_one_machine()) {
            return Err(LendError::BadInput(
                "a token works from one machine: give its address, or its IPv6 /64",
            ));
        }
        Ok(())
    }
}

/// The identity's current token: the one not replaced or revoked, which may have expired.
///
/// # Errors
///
/// A database error.
pub async fn current_token(
    conn: &mut SqliteConnection,
    identity: IdentityId,
) -> Result<Option<TokenFacts>, LendError> {
    type Row = (String, i64, i64, Option<String>, Option<i64>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, issued_at, expires_at, bound_to, claim_by FROM identity_tokens
         WHERE identity_id = ? AND ended_at IS NULL",
    )
    .bind(identity.to_string())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(
        |(id, issued_ms, expires_ms, bound_to, claim_by_ms)| TokenFacts {
            id,
            issued_ms,
            expires_ms,
            claim_by_ms: claim_by_ms.filter(|_| bound_to.is_none()),
            bound_to,
        },
    ))
}

/// Issues a token and ends the one before it, inside the caller's transaction. The token is
/// returned once and stored only as a hash. `proof` is the passkey step-up behind it, which only
/// the setup wizard goes without.
///
/// # Errors
///
/// [`LendError::BadInput`] for bad terms, or a database error.
pub async fn issue_token_in(
    tx: &mut WriteTx,
    identity: IdentityId,
    by: PersonId,
    terms: TokenTerms,
    proof: Option<&str>,
    now: i64,
) -> Result<Zeroizing<String>, LendError> {
    terms.check()?;
    let old: Option<String> = sqlx::query_scalar(
        "UPDATE identity_tokens SET ended_at = ?, end_reason = 'replaced'
         WHERE identity_id = ? AND ended_at IS NULL RETURNING id",
    )
    .bind(now)
    .bind(identity.to_string())
    .fetch_optional(tx.conn())
    .await?;
    let id = TokenId::from_ulid(ulid(now));
    let token = new_token();
    let expires = now + i64::from(terms.days) * DAY_MS;
    let bound = terms.machine.map(|m| m.to_string());
    sqlx::query(
        "INSERT INTO identity_tokens
           (id, identity_id, token_hash, issued_at, issued_by, expires_at, bound_to, bound_at, claim_by)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id.to_string())
    .bind(identity.to_string())
    .bind(&hash(&token)[..])
    .bind(now)
    .bind(by.to_string())
    .bind(expires)
    .bind(&bound)
    .bind(bound.is_some().then_some(now))
    .bind(bound.is_none().then_some(now + CLAIM_MS))
    .execute(tx.conn())
    .await?;
    let mut e = event("token.issued", Actor::Person(by))
        .subject(identity)
        .with("token", id.to_string())
        .with("expires_at_ms", expires)
        .with("bound_to", bound)
        .with("replaces", old);
    if let Some(p) = proof {
        e = e.with("proof", p);
    }
    tx.append_event(e).await?;
    Ok(token)
}

/// Revokes the identity's token at once. Returns whether there was one. Loans it opened stay
/// open but unusable by anyone without a new token; taking them back is a separate step.
///
/// # Errors
///
/// A database error.
pub async fn revoke_token_in(
    tx: &mut WriteTx,
    identity: IdentityId,
    by: PersonId,
    now: i64,
) -> Result<bool, LendError> {
    let old: Option<String> = sqlx::query_scalar(
        "UPDATE identity_tokens SET ended_at = ?, end_reason = 'revoked'
         WHERE identity_id = ? AND ended_at IS NULL RETURNING id",
    )
    .bind(now)
    .bind(identity.to_string())
    .fetch_optional(tx.conn())
    .await?;
    let Some(old) = old else { return Ok(false) };
    tx.append_event(
        event("token.revoked", Actor::Person(by))
            .subject(identity)
            .with("token", old),
    )
    .await?;
    Ok(true)
}

/// A token that expires soon, to tell the owner about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expiring {
    /// The identity.
    pub identity: IdentityId,
    /// Its name.
    pub name: String,
    /// When its token stops working.
    pub expires_ms: i64,
}

/// Tokens within [`EXPIRY_WARNING_MS`] of expiring that the owner has not been told about, now
/// marked as told. A token issued for a week or less gets no warning: it was short on purpose.
///
/// # Errors
///
/// A database error.
pub async fn take_expiring(store: &kh_store::Store, now: i64) -> Result<Vec<Expiring>, LendError> {
    let mut tx = store.begin_write().await?;
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as(
        "SELECT t.id, i.id, i.name, t.expires_at
         FROM identity_tokens t JOIN identities i ON i.id = t.identity_id
         WHERE t.ended_at IS NULL AND t.warned_at IS NULL AND t.bound_to IS NOT NULL
           AND t.expires_at > ? AND t.expires_at <= ? AND t.expires_at - t.issued_at > ?",
    )
    .bind(now)
    .bind(now + EXPIRY_WARNING_MS)
    .bind(EXPIRY_WARNING_MS)
    .fetch_all(tx.conn())
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for (token, identity, name, expires_ms) in rows {
        sqlx::query("UPDATE identity_tokens SET warned_at = ? WHERE id = ?")
            .bind(now)
            .bind(&token)
            .execute(tx.conn())
            .await?;
        let identity = parse_identity(&identity)?;
        tx.append_event(
            event("token.expiring", Actor::System)
                .subject(identity)
                .with("token", token)
                .with("expires_at_ms", expires_ms),
        )
        .await?;
        out.push(Expiring {
            identity,
            name,
            expires_ms,
        });
    }
    if out.is_empty() {
        tx.rollback().await?;
    } else {
        tx.commit().await?;
    }
    Ok(out)
}

fn new_token() -> Zeroizing<String> {
    use base64::Engine as _;
    let mut raw = Zeroizing::new([0u8; 32]);
    // getrandom only fails when the OS has no entropy source; there is no safe fallback.
    #[allow(clippy::expect_used)]
    getrandom::fill(&mut raw[..]).expect("the OS random source is available");
    let b64 = Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[..]));
    Zeroizing::new(format!("kh_{}", b64.as_str()))
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn parse_identity(s: &str) -> Result<IdentityId, LendError> {
    IdentityId::parse(s).map_err(|_| LendError::Store(StoreError::Corrupt("identity id")))
}

#[derive(sqlx::FromRow)]
struct TokenRow {
    id: String,
    identity_id: String,
    name: String,
    expires_at: i64,
    bound_to: Option<String>,
    claim_by: Option<i64>,
}

const TOKEN_SQL: &str = "SELECT t.id, t.identity_id, i.name, t.expires_at, t.bound_to, t.claim_by
     FROM identity_tokens t JOIN identities i ON i.id = t.identity_id
     WHERE t.token_hash = ? AND t.ended_at IS NULL";

impl<B: Backend> Lender<B> {
    /// Checks a `kh_` bearer token from `caller`, binds it on its first use, and notes that the
    /// identity was seen. A live token from another machine is noted and refused.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn authenticate(
        &self,
        token: &str,
        caller: Caller,
    ) -> Result<AuthOutcome, LendError> {
        if !token.starts_with("kh_") || token.len() > 200 {
            return Ok(AuthOutcome::Unknown);
        }
        let hash = hash(token);
        let ip = caller.ip.to_canonical();
        let now = self.now();
        let row: Option<TokenRow> = sqlx::query_as(TOKEN_SQL)
            .bind(&hash[..])
            .fetch_optional(self.store().pool())
            .await?;
        let Some(mut row) = row else {
            return Ok(AuthOutcome::Unknown);
        };
        if now >= row.expires_at {
            return Ok(AuthOutcome::Expired);
        }
        let identity = parse_identity(&row.identity_id)?;
        if row.bound_to.is_none() {
            if row.claim_by.is_none_or(|c| now >= c) {
                return Ok(AuthOutcome::Expired);
            }
            if !caller.known {
                return Ok(AuthOutcome::MachineUnknown);
            }
            match self.bind_token(&hash, identity, ip, now).await? {
                Some(r) => row = r,
                None => return Ok(AuthOutcome::Unknown),
            }
        }
        let bound = row
            .bound_to
            .as_deref()
            .and_then(Net::parse)
            .ok_or(LendError::Store(StoreError::Corrupt("token address")))?;
        if !bound.contains(ip) {
            let first = self.note_wrong_machine(&row.id, identity, ip, now).await?;
            return Ok(AuthOutcome::WrongMachine {
                identity,
                name: row.name,
                first,
            });
        }
        sqlx::query("UPDATE identities SET last_seen_at = ? WHERE id = ?")
            .bind(now)
            .bind(identity.to_string())
            .execute(self.store().pool())
            .await?;
        Ok(AuthOutcome::Agent(identity))
    }

    /// Binds a token to the address that used it first. Two first uses at once: the second finds
    /// it bound. Returns the row as it now is, or `None` if it was ended meanwhile.
    async fn bind_token(
        &self,
        hash: &[u8; 32],
        identity: IdentityId,
        ip: IpAddr,
        now: i64,
    ) -> Result<Option<TokenRow>, LendError> {
        let mut tx = self.store().begin_write().await?;
        let bound: Option<String> = sqlx::query_scalar(
            "UPDATE identity_tokens SET bound_to = ?, bound_at = ?
             WHERE token_hash = ? AND ended_at IS NULL AND bound_to IS NULL RETURNING id",
        )
        .bind(ip.to_string())
        .bind(now)
        .bind(&hash[..])
        .fetch_optional(tx.conn())
        .await?;
        if let Some(id) = bound {
            tx.append_event(
                event("token.bound", Actor::Identity(identity))
                    .subject(identity)
                    .with("token", id)
                    .with("bound_to", ip.to_string()),
            )
            .await?;
        }
        let row = sqlx::query_as(TOKEN_SQL)
            .bind(&hash[..])
            .fetch_optional(tx.conn())
            .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Notes a live token used from an address it is not bound to. Returns whether this address
    /// is new, which is when it makes an event.
    async fn note_wrong_machine(
        &self,
        token: &str,
        identity: IdentityId,
        ip: IpAddr,
        now: i64,
    ) -> Result<bool, LendError> {
        let mut tx = self.store().begin_write().await?;
        let again = sqlx::query(
            "UPDATE identity_token_refusals SET tries = tries + 1, last_at = ?
             WHERE token_id = ? AND address = ?",
        )
        .bind(now)
        .bind(token)
        .bind(ip.to_string())
        .execute(tx.conn())
        .await?
        .rows_affected();
        if again > 0 {
            tx.commit().await?;
            return Ok(false);
        }
        let noted: i64 =
            sqlx::query_scalar("SELECT count(*) FROM identity_token_refusals WHERE token_id = ?")
                .bind(token)
                .fetch_one(tx.conn())
                .await?;
        if noted >= MAX_NOTED_ADDRESSES {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO identity_token_refusals (token_id, address, first_at, last_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(token)
        .bind(ip.to_string())
        .bind(now)
        .bind(now)
        .execute(tx.conn())
        .await?;
        tx.append_event(
            event("token.refused", Actor::System)
                .subject(identity)
                .with("token", token)
                .with("address", ip.to_string()),
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}
