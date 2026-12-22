//! Browser sessions and CSRF tokens.
//!
//! The cookie is `__Host-kh_session`: `Secure`, `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. Its value
//! is 32 random bytes; the database keeps only their SHA-256. Every browser gets an anonymous session on its
//! first page, so that every form, including login, carries a CSRF token. An anonymous session has no row: its
//! CSRF token is an HMAC of the cookie, so a visitor who never logs in writes nothing. Logging in or entering the
//! setup code replaces the session with a new one, so a session id planted before login is worthless after it.

use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use time::{Duration, OffsetDateTime};

use super::AppState;
use super::security::{is_unsafe, refuse, take_form_csrf};
use crate::events::PersonId;
use crate::util::{b64url, b64url_decode, now, parse_rfc3339, random_bytes, rfc3339, sha256};

pub const COOKIE: &str = "__Host-kh_session";

/// Makes anonymous sessions out of their cookies. A new one at every start, so a page from before a restart must be
/// reloaded.
pub struct AnonymousKey([u8; 32]);

impl std::fmt::Debug for AnonymousKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnonymousKey(redacted)")
    }
}

impl Default for AnonymousKey {
    fn default() -> Self {
        Self(random_bytes())
    }
}

impl AnonymousKey {
    fn derive(&self, what: &[u8], cookie: &[u8; 32]) -> [u8; 32] {
        // HMAC takes a key of any length.
        #[allow(clippy::expect_used)]
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length");
        m.update(what);
        m.update(cookie);
        m.finalize().into_bytes().into()
    }

    /// The anonymous session of a cookie. Its id never equals one in the database, even when the cookie once was a
    /// person's.
    fn session(&self, cookie: &[u8; 32]) -> Session {
        Session {
            id_hash: self.derive(b"id", cookie),
            kind: Kind::Anonymous,
            person: None,
            csrf: b64url(&self.derive(b"csrf", cookie)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Not logged in. Has no row in the database.
    Anonymous,
    /// Holds a valid setup code but no owner yet.
    Setup,
    Person,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Anonymous => "anonymous",
            Kind::Setup => "setup",
            Kind::Person => "person",
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "anonymous" => Some(Kind::Anonymous),
            "setup" => Some(Kind::Setup),
            "person" => Some(Kind::Person),
            _ => None,
        }
    }
    /// How long a session may be idle.
    fn idle(self) -> Duration {
        match self {
            Kind::Anonymous => Duration::minutes(30),
            Kind::Setup => Duration::minutes(60),
            Kind::Person => Duration::minutes(30),
        }
    }
    /// The most a session may last, however active.
    fn absolute(self) -> Duration {
        match self {
            Kind::Anonymous => Duration::hours(2),
            Kind::Setup => Duration::hours(1),
            Kind::Person => Duration::hours(12),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Session {
    pub id_hash: [u8; 32],
    pub kind: Kind,
    pub person: Option<PersonId>,
    pub csrf: String,
}

impl Session {
    pub fn person(&self) -> Option<&PersonId> {
        if self.kind == Kind::Person {
            self.person.as_ref()
        } else {
            None
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for Session {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Session>()
            .cloned()
            .ok_or_else(|| refuse(StatusCode::INTERNAL_SERVER_ERROR, "No session."))
    }
}

/// A `Set-Cookie` value for a new session.
pub fn cookie(raw: &[u8; 32], kind: Kind) -> HeaderValue {
    let v = format!(
        "{COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        b64url(raw),
        kind.absolute().whole_seconds()
    );
    HeaderValue::from_str(&v).unwrap_or_else(|_| HeaderValue::from_static(""))
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-kh_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// Creates a session row and returns it with the raw cookie value.
pub async fn create<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    kind: Kind,
    person: Option<&PersonId>,
) -> sqlx::Result<(Session, [u8; 32])> {
    let raw: [u8; 32] = random_bytes();
    let id_hash = sha256(&raw);
    let csrf = b64url(&random_bytes::<32>());
    let t = now();
    let expires = t + kind.idle().min(kind.absolute());
    sqlx::query(
        "INSERT INTO sessions (id_hash, kind, person_id, csrf_token, created_at, last_seen_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id_hash.as_slice())
    .bind(kind.as_str())
    .bind(person.map(ToString::to_string))
    .bind(&csrf)
    .bind(rfc3339(t))
    .bind(rfc3339(t))
    .bind(rfc3339(expires))
    .execute(db)
    .await?;
    Ok((
        Session {
            id_hash,
            kind,
            person: person.cloned(),
            csrf,
        },
        raw,
    ))
}

pub async fn delete<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    id_hash: &[u8; 32],
) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
        .bind(id_hash.as_slice())
        .execute(db)
        .await
        .map(|_| ())
}

/// Ends every session of a person except `keep`, and every step any of their sessions had started, so
/// that nothing begun before this can be finished after it. Returns how many sessions ended.
///
/// Call it in the transaction that makes the change it belongs to. A handler that already passed the
/// session check may still be running: one that writes something lasting checks [`is_live`] in its own
/// write transaction.
pub async fn end_for_person(
    conn: &mut sqlx::SqliteConnection,
    person: &PersonId,
    keep: Option<&[u8; 32]>,
) -> sqlx::Result<u64> {
    let person = person.to_string();
    sqlx::query(
        "DELETE FROM ceremonies WHERE session_hash IN (SELECT id_hash FROM sessions WHERE person_id = ?)",
    )
    .bind(&person)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE person_id = ? AND id_hash IS NOT ?")
        .bind(&person)
        .bind(keep.map(<[u8; 32]>::as_slice))
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
}

/// Whether a session still exists.
pub async fn is_live<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    id_hash: &[u8; 32],
) -> sqlx::Result<bool> {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM sessions WHERE id_hash = ?")
        .bind(id_hash.as_slice())
        .fetch_one(db)
        .await
        .map(|n| n > 0)
}

/// How many live sessions a person has.
pub async fn count_for_person<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    person: &PersonId,
) -> sqlx::Result<i64> {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE person_id = ? AND expires_at > ?")
        .bind(person.to_string())
        .bind(rfc3339(now()))
        .fetch_one(db)
        .await
}

fn read_cookie(req: &Request) -> Option<[u8; 32]> {
    for v in req.headers().get_all(header::COOKIE) {
        for part in v.to_str().ok()?.split(';') {
            if let Some(val) = part.trim().strip_prefix(&format!("{COOKIE}=")) {
                return b64url_decode(val)?.try_into().ok();
            }
        }
    }
    None
}

async fn load(app: &AppState, raw: &[u8; 32]) -> sqlx::Result<Option<Session>> {
    let id_hash = sha256(raw);
    let row: Option<(String, Option<String>, String, String, String, String)> = sqlx::query_as(
        "SELECT kind, person_id, csrf_token, created_at, last_seen_at, expires_at FROM sessions WHERE id_hash = ?",
    )
    .bind(id_hash.as_slice())
    .fetch_optional(app.store.pool())
    .await?;
    let Some((kind, person, csrf, created, last_seen, expires)) = row else {
        return Ok(None);
    };
    let (Some(kind), Some(created), Some(last_seen), Some(expires)) = (
        Kind::parse(&kind),
        parse_rfc3339(&created),
        parse_rfc3339(&last_seen),
        parse_rfc3339(&expires),
    ) else {
        return Ok(None);
    };
    let t = now();
    if t >= expires {
        delete(app.store.pool(), &id_hash).await?;
        return Ok(None);
    }
    // Slide the idle window forward, at most once a minute, never past the absolute limit.
    if t - last_seen > Duration::minutes(1) {
        let new_exp: OffsetDateTime = (t + kind.idle()).min(created + kind.absolute());
        sqlx::query("UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?")
            .bind(rfc3339(t))
            .bind(rfc3339(new_exp))
            .bind(id_hash.as_slice())
            .execute(app.store.pool())
            .await?;
    }
    let person = person.and_then(|p| crate::events::parse_person(&p));
    Ok(Some(Session {
        id_hash,
        kind,
        person,
        csrf,
    }))
}

const EXPIRED: &str = "Your session expired. Reload the page and try again.";

/// Loads the session, or starts an anonymous one, and checks the CSRF token on anything that changes state.
pub async fn layer(State(app): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if path.starts_with("/static/") || path == "/healthz" || path.starts_with("/api/") {
        return next.run(req).await;
    }
    let raw = read_cookie(&req);
    let existing = match &raw {
        Some(raw) => match load(&app, raw).await {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "session lookup failed");
                return refuse(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Session store unavailable.",
                );
            }
        },
        None => None,
    };
    let unsafe_method = is_unsafe(req.method());
    let (session, new_cookie) = match (existing, raw) {
        (Some(s), _) => (s, None),
        (None, Some(raw)) => (app.anonymous.session(&raw), None),
        (None, None) if unsafe_method => return refuse(StatusCode::FORBIDDEN, EXPIRED),
        (None, None) => {
            let raw = random_bytes();
            (
                app.anonymous.session(&raw),
                Some(cookie(&raw, Kind::Anonymous)),
            )
        }
    };

    let mut req = req;
    if unsafe_method {
        let header_token = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let is_form = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/x-www-form-urlencoded"));
        let token = match (header_token, is_form) {
            (Some(t), _) => Some(t),
            (None, true) => match take_form_csrf(req).await {
                Ok((r, t)) => {
                    req = r;
                    t
                }
                Err(resp) => return resp,
            },
            (None, false) => None,
        };
        let ok = token.is_some_and(|t| bool::from(t.as_bytes().ct_eq(session.csrf.as_bytes())));
        if !ok {
            // A page from a session that has ended carries that session's token.
            let why = if session.kind == Kind::Anonymous {
                EXPIRED
            } else {
                "Missing or wrong CSRF token. Reload the page and try again."
            };
            return refuse(StatusCode::FORBIDDEN, why);
        }
    }

    req.extensions_mut().insert(session);
    let mut resp = next.run(req).await;
    if let Some(c) = new_cookie
        && !resp.headers().contains_key(header::SET_COOKIE)
    {
        resp.headers_mut().append(header::SET_COOKIE, c);
    }
    resp
}
