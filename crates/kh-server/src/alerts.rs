//! Alert channels: a generic webhook (which also suits Discord and Slack) and ntfy.
//!
//! This is the minimum the setup wizard needs to send a test. Email, Gotify, Web Push and approval buttons come
//! in the alerts wave. A channel's URL can hold a token, so it is never logged and never shown in full.

use std::net::IpAddr;
use std::time::Duration;

use serde_json::json;
use sqlx::SqlitePool;
use url::Url;

use zeroize::Zeroizing;

use crate::events::{Actor, PersonId, ev};
use crate::sealed::{AlertKey, Unreadable};
use crate::util::{new_id, now_rfc3339};
use crate::web::error::{AppError, AppResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelKind {
    Webhook,
    Ntfy,
}

impl ChannelKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "webhook" => Some(Self::Webhook),
            "ntfy" => Some(Self::Ntfy),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Ntfy => "ntfy",
        }
    }
}

/// How much an alert matters. Every alert has to say, so that a channel that gets only the important ones misses nothing
/// it should get. When in doubt, an alert is important.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    /// An AI waits for an approval, lending stopped, something may be tampering, or the vault, its backups or a machine
    /// needs a person. So is every alert that says "if this was not you".
    Important,
    /// Good to know. It is on Keyholder's pages as well, and goes only to channels that get everything.
    Routine,
}

/// A channel as stored. Its URL is sealed with the [`AlertKey`]; only `url_hint` (scheme and host) is plain.
#[derive(Clone)]
pub struct Channel {
    pub id: String,
    pub kind: String,
    pub name: String,
    url: Result<Zeroizing<String>, Unreadable>,
    url_hint: String,
    /// Gets only [`Weight::Important`] alerts.
    pub important_only: bool,
    /// How the last message went. `None` when nothing was sent yet.
    last: Option<Result<(), String>>,
}

/// Why no channel can be stored without a vault token.
pub const NO_KEY: &str =
    "Keyholder needs its vault token to store a channel: the URL is encrypted with a key from it.";

/// A channel as the pages list it.
#[derive(Debug)]
pub struct ChannelView {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub url: String,
    pub important_only: bool,
    /// `ok`, `failed`, `unreadable` or `untested`.
    pub status: &'static str,
}

impl From<Channel> for ChannelView {
    fn from(c: Channel) -> Self {
        Self {
            url: c.safe_url(),
            status: match &c.last {
                _ if !c.readable() => "unreadable",
                Some(Ok(())) => "ok",
                Some(Err(_)) => "failed",
                None => "untested",
            },
            important_only: c.important_only,
            id: c.id,
            kind: c.kind,
            name: c.name,
        }
    }
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("url", &self.url_hint)
            .finish_non_exhaustive()
    }
}

impl Channel {
    /// The scheme and host only. The path and query can hold a token.
    pub fn safe_url(&self) -> String {
        self.url_hint.clone()
    }

    fn takes(&self, weight: Weight) -> bool {
        weight == Weight::Important || !self.important_only
    }

    /// False when the sealed URL no longer opens, which happens when Keyholder's vault token was replaced.
    pub fn readable(&self) -> bool {
        self.url.is_ok()
    }

    /// Why alerts don't arrive here, if they don't.
    pub fn problem(&self) -> Option<String> {
        if !self.readable() {
            return Some(
                "can't be read, because Keyholder's vault token was replaced. Remove it and add it again"
                    .into(),
            );
        }
        match &self.last {
            Some(Err(e)) => Some(format!("didn't take the last message: {e}")),
            _ => None,
        }
    }
}

pub fn safe_url(u: &str) -> String {
    Url::parse(u)
        .ok()
        .map(|u| format!("{}://{}/…", u.scheme(), u.host_str().unwrap_or("?")))
        .unwrap_or_else(|| "(invalid)".into())
}

/// HTTPS, or plain HTTP only to a loopback or private address written as an IP (or `localhost`).
pub fn validate_url(s: &str) -> Result<Url, &'static str> {
    let u = Url::parse(s.trim()).map_err(|_| "That is not a URL.")?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Put credentials in the URL's path or query, not before the host.");
    }
    let host = u.host_str().ok_or("The URL has no host.")?;
    match u.scheme() {
        "https" => Ok(u),
        "http" => {
            let private = host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| match ip {
                        IpAddr::V4(v4) => {
                            // 100.64.0.0/10 is where Tailscale and NetBird put their peers.
                            let o = v4.octets();
                            v4.is_loopback()
                                || v4.is_private()
                                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                        }
                        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
                    });
            if private {
                Ok(u)
            } else {
                Err("Use https. Plain http is only allowed to a private IP address.")
            }
        }
        _ => Err("Use an https URL."),
    }
}

pub fn http_client() -> anyhow::Result<reqwest::Client> {
    // Outbound TLS is only for alert channels. ring keeps the build free of a C toolchain and of aws-lc's
    // OpenSSL-licensed parts. Installing twice is harmless: the second call just reports the first.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("keyholder/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

type Row = (
    String,
    String,
    String,
    Vec<u8>,
    String,
    bool,
    Option<i64>,
    Option<String>,
);

macro_rules! select_channels {
    ($rest:literal) => {
        concat!(
            "SELECT c.id, c.kind, c.name, c.url_sealed, c.url_hint, c.important_only,
                    coalesce(d.ok, c.last_test_ok), d.error
             FROM alert_channels c LEFT JOIN alert_deliveries d ON d.channel_id = c.id ",
            $rest
        )
    };
}

fn from_row(
    key: Option<&AlertKey>,
    (id, kind, name, sealed, url_hint, important_only, ok, error): Row,
) -> Channel {
    let url = key.ok_or(Unreadable).and_then(|k| k.open(&id, &sealed));
    Channel {
        id,
        kind,
        name,
        url,
        url_hint,
        important_only,
        last: ok.map(|v| {
            if v == 1 {
                Ok(())
            } else {
                Err(error.unwrap_or_else(|| "the test failed".into()))
            }
        }),
    }
}

/// Lists channels. Without a key (no vault configured) every URL reads as [`Unreadable`].
pub async fn list(db: &SqlitePool, key: Option<&AlertKey>) -> sqlx::Result<Vec<Channel>> {
    let rows: Vec<Row> = sqlx::query_as(select_channels!("ORDER BY c.created_at"))
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(|r| from_row(key, r)).collect())
}

pub async fn get<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    key: Option<&AlertKey>,
    id: &str,
) -> sqlx::Result<Option<Channel>> {
    let row: Option<Row> = sqlx::query_as(select_channels!("WHERE c.id = ?"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| from_row(key, r)))
}

/// Stores a channel with its URL sealed.
pub async fn add<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    key: &AlertKey,
    kind: ChannelKind,
    name: &str,
    url: &Url,
) -> sqlx::Result<String> {
    let id = new_id("ac");
    sqlx::query(
        "INSERT INTO alert_channels (id, kind, name, url_sealed, url_hint, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(kind.as_str())
    .bind(name)
    .bind(key.seal(&id, url.as_str()))
    .bind(safe_url(url.as_str()))
    .bind(now_rfc3339())
    .execute(db)
    .await?;
    Ok(id)
}

/// Sets which alerts a channel gets.
pub async fn set_important_only<'e, E: sqlx::SqliteExecutor<'e>>(
    db: E,
    id: &str,
    important_only: bool,
) -> sqlx::Result<()> {
    sqlx::query("UPDATE alert_channels SET important_only = ? WHERE id = ?")
        .bind(important_only)
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

pub async fn remove(conn: &mut sqlx::SqliteConnection, id: &str) -> sqlx::Result<()> {
    for sql in [
        "DELETE FROM alert_deliveries WHERE channel_id = ?",
        "DELETE FROM alert_channels WHERE id = ?",
    ] {
        sqlx::query(sql).bind(id).execute(&mut *conn).await?;
    }
    Ok(())
}

/// What Now must say about alerts: that there is no channel, or which ones don't work.
pub async fn problems(db: &SqlitePool, key: Option<&AlertKey>) -> sqlx::Result<Vec<String>> {
    let all = list(db, key).await?;
    if all.is_empty() {
        return Ok(vec![
            "There is no alert channel, so nothing can reach you.".into(),
        ]);
    }
    Ok(all
        .iter()
        .filter_map(|c| c.problem().map(|p| format!("{} {p}.", c.name)))
        .collect())
}

pub async fn any_tested_ok(db: &SqlitePool) -> sqlx::Result<bool> {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM alert_channels WHERE last_test_ok = 1")
        .fetch_one(db)
        .await
        .map(|n| n > 0)
}

/// Sends one message to one channel. Errors are described without the URL.
pub async fn send(
    http: &reqwest::Client,
    ch: &Channel,
    title: &str,
    message: &str,
) -> Result<(), String> {
    let Ok(url) = &ch.url else {
        return Err(
            "its URL can't be read: Keyholder's vault token changed. Remove the channel and add it again"
                .into(),
        );
    };
    let url = url.as_str();
    let req = match ChannelKind::parse(&ch.kind) {
        Some(ChannelKind::Webhook) => http.post(url).json(&json!({
            "title": title,
            "message": message,
            // Discord reads `content`, Slack reads `text`.
            "content": format!("**{title}**\n{message}"),
            "text": format!("*{title}*\n{message}"),
        })),
        Some(ChannelKind::Ntfy) => http
            .post(url)
            .header("Title", title)
            .header("Tags", "key")
            .body(message.to_owned()),
        None => return Err("unknown channel kind".into()),
    };
    match req.send().await {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(format!("the server answered {}", r.status())),
        Err(e) if e.is_timeout() => Err("no answer within 10 seconds".into()),
        Err(e) if e.is_connect() => Err("could not connect".into()),
        Err(_) => Err("the request failed".into()),
    }
}

/// Keeps how the last message to a channel went, unless the channel is gone by now.
async fn record(db: &SqlitePool, id: &str, sent: &Result<(), String>) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO alert_deliveries (channel_id, at_ms, ok, error)
         SELECT id, ?, ?, ? FROM alert_channels WHERE id = ?
         ON CONFLICT (channel_id) DO UPDATE SET at_ms = excluded.at_ms, ok = excluded.ok, error = excluded.error",
    )
    .bind(kh_store::now_ms())
    .bind(i64::from(sent.is_ok()))
    .bind(sent.as_ref().err())
    .bind(id)
    .execute(db)
    .await
    .map(|_| ())
}

/// Sends a test to one channel and records it. Returns the channel's name and how it went.
pub async fn test(
    app: &crate::web::AppState,
    by: PersonId,
    id: &str,
    message: &str,
) -> AppResult<(String, Result<(), String>)> {
    let pool = app.store.pool();
    let ch = get(pool, app.alert_key.as_ref(), id)
        .await?
        .ok_or(AppError::NotFound)?;
    let sent = send(&app.http, &ch, "Keyholder test alert", message).await;
    sqlx::query("UPDATE alert_channels SET last_test_at = ?, last_test_ok = ? WHERE id = ?")
        .bind(now_rfc3339())
        .bind(i64::from(sent.is_ok()))
        .bind(id)
        .execute(pool)
        .await?;
    record(pool, id, &sent).await?;
    app.store
        .append_event(ev(
            "alerts.test_sent",
            Actor::Person(by),
            Some(ch.id.clone()),
            json!({ "ok": sent.is_ok() }),
        ))
        .await?;
    Ok((ch.name, sent))
}

/// Sends to every channel that takes alerts of this weight. Returns how many succeeded and how many failed.
pub async fn notify_all(
    db: &SqlitePool,
    key: Option<&AlertKey>,
    http: &reqwest::Client,
    weight: Weight,
    title: &str,
    message: &str,
) -> (usize, usize) {
    let Ok(channels) = list(db, key).await else {
        return (0, 0);
    };
    let mut ok = 0;
    let mut failed = 0;
    for ch in channels.iter().filter(|c| c.takes(weight)) {
        let sent = send(http, ch, title, message).await;
        if let Err(e) = record(db, &ch.id, &sent).await {
            tracing::warn!(channel = %ch.id, error = %e, "could not record how an alert went");
        }
        match sent {
            Ok(()) => ok += 1,
            Err(e) => {
                failed += 1;
                tracing::warn!(channel = %ch.id, error = %e, "alert not delivered");
            }
        }
    }
    (ok, failed)
}

/// Like [`notify_all`], without holding up the caller.
pub fn notify_soon(
    app: &crate::web::AppState,
    weight: Weight,
    title: &'static str,
    message: impl Into<String>,
) {
    let app = app.clone();
    let message = message.into();
    tokio::spawn(async move {
        notify_all(
            app.store.pool(),
            app.alert_key.as_ref(),
            &app.http,
            weight,
            title,
            &message,
        )
        .await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(validate_url("https://ntfy.sh/topic").is_ok());
        assert!(validate_url("http://10.1.2.3/topic").is_ok());
        assert!(validate_url("http://127.0.0.1:9/x").is_ok());
        assert!(validate_url("http://[::1]:9/x").is_ok());
        assert!(validate_url("http://example.com/x").is_err());
        assert!(validate_url("http://8.8.8.8/x").is_err());
        assert!(validate_url("ftp://10.0.0.1/x").is_err());
        assert!(validate_url("https://user:pw@example.com/").is_err());
        assert_eq!(
            safe_url("https://discord.com/api/webhooks/123/secret"),
            "https://discord.com/…"
        );
    }
}
