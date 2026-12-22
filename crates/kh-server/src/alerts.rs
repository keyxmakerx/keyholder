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

use crate::sealed::{AlertKey, Unreadable};
use crate::util::{new_id, now_rfc3339};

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

/// A channel as stored. Its URL is sealed with the [`AlertKey`]; only `url_hint` (scheme and host) is plain.
#[derive(Clone)]
pub struct Channel {
    pub id: String,
    pub kind: String,
    pub name: String,
    url: Result<Zeroizing<String>, Unreadable>,
    url_hint: String,
    pub last_test_at: Option<String>,
    pub last_test_ok: Option<bool>,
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

    /// False when the sealed URL no longer opens, which happens when Keyholder's vault token was replaced.
    pub fn readable(&self) -> bool {
        self.url.is_ok()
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
    Option<String>,
    Option<i64>,
);

macro_rules! select_channels {
    ($rest:literal) => {
        concat!(
            "SELECT id, kind, name, url_sealed, url_hint, last_test_at, last_test_ok FROM alert_channels ",
            $rest
        )
    };
}

fn from_row(
    key: Option<&AlertKey>,
    (id, kind, name, sealed, url_hint, last_test_at, ok): Row,
) -> Channel {
    let url = key.ok_or(Unreadable).and_then(|k| k.open(&id, &sealed));
    Channel {
        id,
        kind,
        name,
        url,
        url_hint,
        last_test_at,
        last_test_ok: ok.map(|v| v == 1),
    }
}

/// Lists channels. Without a key (no vault configured) every URL reads as [`Unreadable`].
pub async fn list(db: &SqlitePool, key: Option<&AlertKey>) -> sqlx::Result<Vec<Channel>> {
    let rows: Vec<Row> = sqlx::query_as(select_channels!("ORDER BY created_at"))
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().map(|r| from_row(key, r)).collect())
}

pub async fn get(
    db: &SqlitePool,
    key: Option<&AlertKey>,
    id: &str,
) -> sqlx::Result<Option<Channel>> {
    let row: Option<Row> = sqlx::query_as(select_channels!("WHERE id = ?"))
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

pub async fn remove<'e, E: sqlx::SqliteExecutor<'e>>(db: E, id: &str) -> sqlx::Result<()> {
    sqlx::query("DELETE FROM alert_channels WHERE id = ?")
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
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

pub async fn record_test(db: &SqlitePool, id: &str, ok: bool) -> sqlx::Result<()> {
    sqlx::query("UPDATE alert_channels SET last_test_at = ?, last_test_ok = ? WHERE id = ?")
        .bind(now_rfc3339())
        .bind(i64::from(ok))
        .bind(id)
        .execute(db)
        .await
        .map(|_| ())
}

/// Sends to every channel. Returns how many succeeded and how many failed.
pub async fn notify_all(
    db: &SqlitePool,
    key: Option<&AlertKey>,
    http: &reqwest::Client,
    title: &str,
    message: &str,
) -> (usize, usize) {
    let Ok(channels) = list(db, key).await else {
        return (0, 0);
    };
    let mut ok = 0;
    let mut failed = 0;
    for ch in &channels {
        match send(http, ch, title, message).await {
            Ok(()) => ok += 1,
            Err(e) => {
                failed += 1;
                tracing::warn!(channel = %ch.id, error = %e, "alert not delivered");
            }
        }
    }
    (ok, failed)
}

/// Sends to every channel without holding up the caller.
pub fn notify_soon(app: &crate::web::AppState, title: &'static str, message: impl Into<String>) {
    let app = app.clone();
    let message = message.into();
    tokio::spawn(async move {
        notify_all(
            app.store.pool(),
            app.alert_key.as_ref(),
            &app.http,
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
