//! What the lending core reports back: requests, loans, the caller's identity. These mirror the
//! schemas in `docs/api/openapi.yaml`; times are Unix milliseconds here and the server formats
//! them as RFC 3339.

use kh_core::ceiling::{Ceiling, Hours, Refusal};
use kh_core::id::{IdentityId, KeyId, LoanId, RequestId, UseId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd, LoanState, RequestState, Terms};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnection, SqliteRow};
use zeroize::Zeroizing;

use crate::error::{Halt, LendError};

/// An id and a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named<I> {
    /// The id.
    pub id: I,
    /// The name.
    pub name: String,
}

/// A paused identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paused {
    /// When, in Unix milliseconds.
    pub at_ms: i64,
    /// Why. Written by Keyholder or a person.
    pub reason: String,
}

/// What a new-key request asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeyAsk {
    /// The service.
    pub service: String,
    /// The kind.
    pub kind: KeyKind,
    /// The access wanted.
    pub access: Option<String>,
}

/// A request, as its identity may see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestView {
    /// Its id.
    pub id: RequestId,
    /// Its identity.
    pub identity: IdentityId,
    /// Its state.
    pub state: RequestState,
    /// For an existing key, the key as the agent named it.
    pub key_ref: Option<String>,
    /// The key, when known.
    pub key: Option<Named<KeyId>>,
    /// For a new key, what was asked.
    pub new_key: Option<NewKeyAsk>,
    /// The terms asked for.
    pub requested: Terms,
    /// The terms approved.
    pub approved: Option<Terms>,
    /// The agent's reason.
    pub reason: String,
    /// When it was made.
    pub created_ms: i64,
    /// When it was decided.
    pub decided_ms: Option<i64>,
    /// The approver's note.
    pub decision_note: Option<String>,
    /// The ceiling rule, when refused.
    pub refusal_rule: Option<String>,
    /// The loan, when approved.
    pub loan: Option<LoanView>,
    /// For an invited retry, the request whose loan did not work.
    pub retry_of: Option<RequestId>,
}

/// A loan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoanView {
    /// Its id.
    pub id: LoanId,
    /// Its request.
    pub request: RequestId,
    /// Its identity.
    pub identity: IdentityId,
    /// The key.
    pub key: Named<KeyId>,
    /// The key's kind.
    pub kind: KeyKind,
    /// The tier it was lent at.
    pub tier: ExposureTier,
    /// Its state.
    pub state: LoanState,
    /// Its terms.
    pub terms: Terms,
    /// Uses made.
    pub uses_made: u32,
    /// When it was made.
    pub created_ms: i64,
    /// When it runs out.
    pub expires_ms: i64,
    /// Why it is paused.
    pub paused_reason: Option<String>,
    /// When it ended.
    pub ended_ms: Option<i64>,
    /// Why it ended.
    pub end_reason: Option<LoanEnd>,
    /// When the identity reported that it did not work.
    pub reported_ms: Option<i64>,
    /// The retry a person invited after the report.
    pub retry: Option<RetryView>,
}

/// A retry invitation, as the loan's identity sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryView {
    /// When it closes, in Unix milliseconds.
    pub expires_ms: i64,
    /// The request that used it.
    pub used_by: Option<RequestId>,
}

impl LoanView {
    /// Uses left.
    #[must_use]
    pub fn uses_left(&self) -> u32 {
        self.terms.uses.saturating_sub(self.uses_made)
    }
}

/// The ceiling, with names for its scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeilingView {
    /// The ceiling.
    pub ceiling: Ceiling,
    /// Its folders, named.
    pub folders: Vec<Named<String>>,
    /// Its keys, named. Canaries and deleted keys are left out.
    pub keys: Vec<Named<String>>,
}

impl CeilingView {
    /// The hours, if any.
    #[must_use]
    pub fn hours(&self) -> Option<Hours> {
        self.ceiling.hours
    }
}

/// `GET /api/v1/whoami`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WhoAmI {
    /// The identity.
    pub identity: Named<IdentityId>,
    /// Its ceiling.
    pub ceiling: CeilingView,
    /// Whether it is paused.
    pub paused: Option<Paused>,
    /// Why lending is stopped, if it is.
    pub halted: Option<Halt>,
    /// Reads one loan may make in an hour.
    pub read_limit_per_hour: u32,
    /// The token it calls with: when it expires and where it works from.
    pub token: Option<crate::TokenFacts>,
}

/// `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Whether the identity is paused.
    pub paused: Option<Paused>,
    /// Why lending is stopped, if it is.
    pub halted: Option<Halt>,
    /// Pending requests, then requests decided in the last hour, newest first.
    pub requests: Vec<RequestView>,
    /// Open loans by expiry, then loans ended in the last hour, newest first.
    pub loans: Vec<LoanView>,
}

/// The answer to one read.
pub struct ReadOutput {
    /// The value, by field: `value`, or `username` and `password` for a login.
    pub fields: Vec<(&'static str, Zeroizing<String>)>,
    /// The key's kind.
    pub kind: KeyKind,
    /// The loan, after this use.
    pub loan: LoanView,
    /// The use.
    pub use_id: UseId,
    /// Which use of the loan it was.
    pub n: u32,
}

impl std::fmt::Debug for ReadOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadOutput")
            .field(
                "fields",
                &self.fields.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            )
            .field("kind", &self.kind)
            .field("loan", &self.loan.id)
            .field("use_id", &self.use_id)
            .field("n", &self.n)
            .finish()
    }
}

/// Whether a take-back reached the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// Revoked at the vault now.
    Revoked,
    /// Queued until the vault can be reached.
    Queued,
    /// The loan had no token to revoke.
    NoToken,
}

impl Revocation {
    /// The API's `revocation`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Revoked | Self::NoToken => "revoked",
            Self::Queued => "queued",
        }
    }
}

/// What a refusal tells the agent.
#[must_use]
pub fn refusal_message(rule: &str, ceiling: &Ceiling) -> String {
    let r = match rule {
        "key_not_allowed" => Refusal::KeyNotAllowed,
        "tier_too_exposed" => Refusal::TierTooExposed {
            max: ceiling.max_tier,
        },
        "ssh_not_allowed" => Refusal::SshNotAllowed,
        "admin_not_allowed" => Refusal::AdminNotAllowed,
        "too_long" => Refusal::TooLong {
            max_secs: ceiling.max_terms.duration_secs,
        },
        "too_many_uses" => Refusal::TooManyUses {
            max: ceiling.max_terms.uses,
        },
        "too_many_open_loans" => Refusal::TooManyOpenLoans {
            max: ceiling.max_open_loans,
        },
        "outside_hours" => match ceiling.hours {
            Some(hours) => Refusal::OutsideHours { hours },
            None => return "outside the hours this identity may ask".into(),
        },
        "flood_brake" => return "too many requests; this identity is paused".into(),
        _ => return format!("refused: {rule}"),
    };
    r.to_string()
}

pub(crate) const LOAN_COLUMNS: &str =
    "l.id, l.request_id, l.identity_id, l.key_id, k.name AS key_name,
    k.kind AS key_kind, l.tier, l.state, l.duration_secs, l.max_uses, l.uses_made, l.created_at,
    l.expires_at, l.paused_reason, l.ended_at, l.end_reason,
    (SELECT lr.reported_at FROM loan_reports lr WHERE lr.loan_id = l.id) AS reported_at,
    (SELECT ri.expires_at FROM retry_invitations ri WHERE ri.loan_id = l.id) AS retry_expires_at,
    (SELECT ri.retry_request FROM retry_invitations ri WHERE ri.loan_id = l.id) AS retry_request";

fn corrupt(what: &'static str) -> LendError {
    LendError::Store(kh_store::StoreError::Corrupt(what))
}

fn u32_col(r: &SqliteRow, col: &str) -> Result<u32, LendError> {
    let v: i64 = r.try_get(col)?;
    u32::try_from(v).map_err(|_| corrupt("a count is out of range"))
}

pub(crate) fn loan_from_row(r: &SqliteRow) -> Result<LoanView, LendError> {
    let id: String = r.try_get("id")?;
    let request: String = r.try_get("request_id")?;
    let identity: String = r.try_get("identity_id")?;
    let key: String = r.try_get("key_id")?;
    let kind: String = r.try_get("key_kind")?;
    let tier: String = r.try_get("tier")?;
    let state: String = r.try_get("state")?;
    let end: Option<String> = r.try_get("end_reason")?;
    Ok(LoanView {
        id: LoanId::parse(&id).map_err(|_| corrupt("loan id"))?,
        request: RequestId::parse(&request).map_err(|_| corrupt("request id"))?,
        identity: IdentityId::parse(&identity).map_err(|_| corrupt("identity id"))?,
        key: Named {
            id: KeyId::parse(&key).map_err(|_| corrupt("key id"))?,
            name: r.try_get("key_name")?,
        },
        kind: KeyKind::parse(&kind).ok_or_else(|| corrupt("key kind"))?,
        tier: ExposureTier::parse(&tier).ok_or_else(|| corrupt("tier"))?,
        state: LoanState::parse(&state).ok_or_else(|| corrupt("loan state"))?,
        terms: Terms {
            duration_secs: u32_col(r, "duration_secs")?,
            uses: u32_col(r, "max_uses")?,
        },
        uses_made: u32_col(r, "uses_made")?,
        created_ms: r.try_get("created_at")?,
        expires_ms: r.try_get("expires_at")?,
        paused_reason: r.try_get("paused_reason")?,
        ended_ms: r.try_get("ended_at")?,
        end_reason: match end {
            None => None,
            Some(e) => Some(LoanEnd::parse(&e).ok_or_else(|| corrupt("end reason"))?),
        },
        reported_ms: r.try_get("reported_at")?,
        retry: match r.try_get::<Option<i64>, _>("retry_expires_at")? {
            None => None,
            Some(expires_ms) => Some(RetryView {
                expires_ms,
                used_by: r
                    .try_get::<Option<String>, _>("retry_request")?
                    .map(|u| RequestId::parse(&u).map_err(|_| corrupt("request id")))
                    .transpose()?,
            }),
        },
    })
}

pub(crate) async fn loan(
    conn: &mut SqliteConnection,
    id: LoanId,
) -> Result<Option<LoanView>, LendError> {
    let sql =
        format!("SELECT {LOAN_COLUMNS} FROM loans l JOIN keys k ON k.id = l.key_id WHERE l.id = ?");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(loan_from_row).transpose()
}

pub(crate) async fn loan_for_request(
    conn: &mut SqliteConnection,
    id: RequestId,
) -> Result<Option<LoanView>, LendError> {
    let sql = format!(
        "SELECT {LOAN_COLUMNS} FROM loans l JOIN keys k ON k.id = l.key_id WHERE l.request_id = ?"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?;
    row.as_ref().map(loan_from_row).transpose()
}

pub(crate) const REQUEST_COLUMNS: &str = "r.id, r.identity_id, r.state, r.key_ref, r.key_id,
    k.name AS key_name, r.new_kind, r.service, r.access_wanted, r.requested_secs, r.requested_uses,
    r.approved_secs, r.approved_uses, r.reason, r.created_at, r.decided_at, r.decision_note,
    r.refusal_rule,
    (SELECT rl.request_id FROM retry_invitations ri JOIN loans rl ON rl.id = ri.loan_id
     WHERE ri.retry_request = r.id) AS retry_of";

pub(crate) async fn request_from_row(
    conn: &mut SqliteConnection,
    r: &SqliteRow,
) -> Result<RequestView, LendError> {
    let id: String = r.try_get("id")?;
    let id = RequestId::parse(&id).map_err(|_| corrupt("request id"))?;
    let identity: String = r.try_get("identity_id")?;
    let state: String = r.try_get("state")?;
    let state = RequestState::parse(&state).ok_or_else(|| corrupt("request state"))?;
    let key_id: Option<String> = r.try_get("key_id")?;
    let key_name: Option<String> = r.try_get("key_name")?;
    let key = match (key_id, key_name) {
        (Some(k), Some(name)) => Some(Named {
            id: KeyId::parse(&k).map_err(|_| corrupt("key id"))?,
            name,
        }),
        _ => None,
    };
    let new_kind: Option<String> = r.try_get("new_kind")?;
    let new_key = match new_kind {
        None => None,
        Some(k) => Some(NewKeyAsk {
            service: r
                .try_get::<Option<String>, _>("service")?
                .unwrap_or_default(),
            kind: KeyKind::parse(&k).ok_or_else(|| corrupt("key kind"))?,
            access: r.try_get("access_wanted")?,
        }),
    };
    let approved = match (
        r.try_get::<Option<i64>, _>("approved_secs")?,
        r.try_get::<Option<i64>, _>("approved_uses")?,
    ) {
        (Some(s), Some(u)) => Some(Terms {
            duration_secs: u32::try_from(s).map_err(|_| corrupt("approved secs"))?,
            uses: u32::try_from(u).map_err(|_| corrupt("approved uses"))?,
        }),
        _ => None,
    };
    let loan = if state == RequestState::Approved {
        loan_for_request(conn, id).await?
    } else {
        None
    };
    Ok(RequestView {
        id,
        identity: IdentityId::parse(&identity).map_err(|_| corrupt("identity id"))?,
        state,
        key_ref: r.try_get("key_ref")?,
        key,
        new_key,
        requested: Terms {
            duration_secs: u32_col(r, "requested_secs")?,
            uses: u32_col(r, "requested_uses")?,
        },
        approved,
        reason: r.try_get("reason")?,
        created_ms: r.try_get("created_at")?,
        decided_ms: r.try_get("decided_at")?,
        decision_note: r.try_get("decision_note")?,
        refusal_rule: r.try_get("refusal_rule")?,
        loan,
        retry_of: r
            .try_get::<Option<String>, _>("retry_of")?
            .map(|u| RequestId::parse(&u).map_err(|_| corrupt("request id")))
            .transpose()?,
    })
}

pub(crate) async fn request(
    conn: &mut SqliteConnection,
    id: RequestId,
) -> Result<Option<RequestView>, LendError> {
    let sql = format!(
        "SELECT {REQUEST_COLUMNS} FROM requests r LEFT JOIN keys k ON k.id = r.key_id WHERE r.id = ?"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    match row {
        None => Ok(None),
        Some(r) => Ok(Some(request_from_row(conn, &r).await?)),
    }
}
