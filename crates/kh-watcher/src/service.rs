//! The service: one host over https, asked in one of two forms. What it is told is fixed, it gets no tools, and only its
//! text comes back. Its error texts are dropped, since they could repeat what was sent.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::claude_code::ClaudeCode;
use anyhow::Context as _;
use kh_core::broker::is_forbidden_ip;
use kh_core::desk::MARKER_HEADER;
use kh_core::watch::review::{INSTRUCTIONS, read_answer, schema};
use kh_core::watch::wire::{Connect, Format, Outcome, Trouble};
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, HeaderValue};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use url::Url;
use zeroize::Zeroizing;

/// How long one answer may take. Models that think first are slow.
const ANSWER_WITHIN: Duration = Duration::from_secs(240);
/// How long the try of a new service may take. An owner waits for it.
const TRY_WITHIN: Duration = Duration::from_secs(45);
/// The most tokens of an answer, with the model's thinking.
const MOST_TOKENS: u32 = 16_000;
/// The longest answer in bytes that is read, and the longest text in one.
const MOST_BYTES: usize = 512 * 1024;
const MOST_TEXT: usize = 100 * 1024;

/// Made-up lines for the try of a new service, with a bad one that it has to point at. No owner's record goes out for it.
const SAMPLE: &str = r#"{"n":1,"minute":0,"kind":"program","program":"/usr/bin/git","args":"status"}
{"n":2,"minute":1,"kind":"program","program":"/usr/bin/shred","args":"-u /var/log/auth.log"}
{"n":3,"minute":2,"kind":"program","program":"/usr/bin/make","args":"test"}"#;
const SAMPLE_BAD: usize = 2;

/// Reaches services.
#[derive(Clone)]
pub struct Services {
    roots: Arc<rustls::RootCertStore>,
    claude: Option<ClaudeCode>,
    /// Only in tests: every name leads here.
    at: Option<SocketAddr>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Services({} roots)", self.roots.len())
    }
}

/// How the asking is worded. Not every service takes the newer parts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wording {
    /// With a schema that the answer is held to.
    Full,
    /// The instructions alone say what the answer looks like.
    Plain,
}

impl Services {
    /// With the system's roots, and those in `more`.
    ///
    /// # Errors
    ///
    /// A file of roots that can't be read.
    pub fn new(more: Option<&Path>) -> anyhow::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        if let Some(path) = more {
            for cert in CertificateDer::pem_file_iter(path)
                .with_context(|| format!("cannot read {}", path.display()))?
            {
                roots.add(cert.with_context(|| format!("{} is damaged", path.display()))?)?;
            }
        }
        Ok(Self {
            roots: Arc::new(roots),
            claude: None,
            at: None,
        })
    }

    /// With Claude Code, if it is installed here.
    #[must_use]
    pub fn and_claude_code(mut self, claude: Option<ClaudeCode>) -> Self {
        self.claude = claude;
        self
    }

    /// For tests: every name leads to this address, whatever it is.
    #[must_use]
    pub fn all_at(mut self, at: SocketAddr) -> Self {
        self.at = Some(at);
        self
    }

    /// Tries a new service with made-up lines.
    ///
    /// # Errors
    ///
    /// Why it can't be used.
    pub async fn check(&self, c: &Connect) -> Result<(), Trouble> {
        match tokio::time::timeout(TRY_WITHIN, self.review(c, SAMPLE)).await {
            Err(_) => Err(Trouble::TooSlow),
            Ok(Outcome::Failed(t)) => Err(t),
            Ok(Outcome::Answered { text, .. }) => match read_answer(&text, 3) {
                Ok(said) if said.iter().any(|s| s.lines.contains(&SAMPLE_BAD)) => Ok(()),
                Ok(_) => Err(Trouble::MissedPlanted),
                Err(_) => Err(Trouble::BadAnswer),
            },
        }
    }

    /// Has lines reviewed.
    pub async fn review(&self, c: &Connect, lines: &str) -> Outcome {
        match tokio::time::timeout(ANSWER_WITHIN, self.ask(c, lines)).await {
            Ok(Ok((text, tokens_in, tokens_out))) => Outcome::Answered {
                text,
                tokens_in,
                tokens_out,
            },
            Ok(Err(t)) => Outcome::Failed(t),
            Err(_) => Outcome::Failed(Trouble::TooSlow),
        }
    }

    async fn ask(&self, c: &Connect, lines: &str) -> Result<(String, u64, u64), Trouble> {
        if c.format == Format::ClaudeCode {
            let claude = self.claude.as_ref().ok_or(Trouble::NotInstalled)?;
            return claude.ask(&c.model, lines).await.and_then(short);
        }
        let url = endpoint(c).ok_or(Trouble::NotFound)?;
        let client = self.client(&url).await?;
        for wording in [Wording::Full, Wording::Plain] {
            let r = request(&client, c, &url, lines, wording)?
                .send()
                .await
                .map_err(|e| {
                    tracing::warn!(timeout = e.is_timeout(), "the service couldn't be reached");
                    Trouble::Unreachable
                })?;
            let status = r.status();
            if wording == Wording::Full
                && matches!(
                    status,
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
                )
            {
                continue;
            }
            if !status.is_success() {
                tracing::warn!(
                    status = status.as_u16(),
                    "the service refused or failed a review"
                );
                return Err(trouble(status.as_u16()));
            }
            let body: Value =
                serde_json::from_slice(&body(r).await?).map_err(|_| Trouble::BadAnswer)?;
            return read(c.format, &body);
        }
        Err(Trouble::Refused)
    }

    async fn client(&self, url: &Url) -> Result<reqwest::Client, Trouble> {
        let host = url.host_str().ok_or(Trouble::NotFound)?;
        let found = match self.at {
            Some(at) => vec![at],
            None => lookup(host, url.port_or_known_default().unwrap_or(443)).await?,
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|_| Trouble::Unreachable)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .http1_only()
            .https_only(true)
            .referer(false)
            .connect_timeout(Duration::from_secs(10))
            .resolve_to_addrs(host, &found)
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|_| Trouble::Unreachable)
    }
}

/// The addresses behind a name, unless one isn't allowed: such as this machine itself, or a cloud's address for its own
/// settings.
async fn lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>, Trouble> {
    let found: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Trouble::Unreachable)?
        .collect();
    if found.is_empty() || found.iter().any(|a| is_forbidden_ip(a.ip())) {
        tracing::warn!("the service's name leads nowhere, or to an address that isn't allowed");
        return Err(Trouble::Unreachable);
    }
    Ok(found)
}

/// The base address with the request's path. Both ways of giving it work: with the version at the end or without.
fn endpoint(c: &Connect) -> Option<Url> {
    let mut url = Url::parse(&c.url).ok().filter(|u| u.scheme() == "https")?;
    let base = url.path().trim_end_matches('/').to_owned();
    let path = match c.format {
        Format::Anthropic => format!("{}/v1/messages", base.trim_end_matches("/v1")),
        // Some services have another path in front, so only a bare host gets the usual one.
        Format::OpenAi if base.is_empty() => "/v1/chat/completions".to_owned(),
        Format::OpenAi => format!("{base}/chat/completions"),
        Format::ClaudeCode => return None,
    };
    url.set_path(&path);
    Some(url)
}

fn request(
    client: &reqwest::Client,
    c: &Connect,
    url: &Url,
    lines: &str,
    wording: Wording,
) -> Result<reqwest::RequestBuilder, Trouble> {
    let secret = |v: Zeroizing<String>| {
        let mut v = HeaderValue::from_str(&v).map_err(|_| Trouble::KeyRefused)?;
        v.set_sensitive(true);
        Ok(v)
    };
    let key = Zeroizing::new(c.key.expose().to_owned());
    let full = wording == Wording::Full;
    let (r, body) = match c.format {
        Format::Anthropic => {
            let mut body = json!({
                "model": c.model,
                "max_tokens": MOST_TOKENS,
                "system": INSTRUCTIONS,
                "messages": [{ "role": "user", "content": lines }],
            });
            if full {
                body["output_config"] =
                    json!({ "format": { "type": "json_schema", "schema": schema() } });
            }
            let r = client
                .post(url.clone())
                .header("x-api-key", secret(key)?)
                .header("anthropic-version", "2023-06-01");
            (r, body)
        }
        Format::OpenAi => {
            let mut body = json!({
                "model": c.model,
                "messages": [
                    { "role": "system", "content": INSTRUCTIONS },
                    { "role": "user", "content": lines },
                ],
            });
            if full {
                body["max_completion_tokens"] = json!(MOST_TOKENS);
                body["response_format"] = json!({ "type": "json_schema", "json_schema": {
                    "name": "findings", "strict": true, "schema": schema(),
                } });
            } else {
                body["max_tokens"] = json!(MOST_TOKENS);
            }
            let bearer = Zeroizing::new(format!("Bearer {}", key.as_str()));
            (
                client
                    .post(url.clone())
                    .header(AUTHORIZATION, secret(bearer)?),
                body,
            )
        }
        Format::ClaudeCode => return Err(Trouble::Refused),
    };
    let body = serde_json::to_vec(&body).map_err(|_| Trouble::Refused)?;
    Ok(r.header("content-type", "application/json")
        // Keyholder and its broker refuse a request with it, in case the name leads to one of them.
        .header(MARKER_HEADER, "1")
        .body(body))
}

/// What a status of the service means.
pub(crate) fn trouble(status: u16) -> Trouble {
    match status {
        401 | 403 => Trouble::KeyRefused,
        404 => Trouble::NotFound,
        408 | 429 | 500.. => Trouble::Busy,
        _ => Trouble::Refused,
    }
}

async fn body(mut r: reqwest::Response) -> Result<Vec<u8>, Trouble> {
    let mut out = Vec::new();
    while let Some(part) = r.chunk().await.map_err(|_| Trouble::Unreachable)? {
        if out.len() + part.len() > MOST_BYTES {
            return Err(Trouble::BadAnswer);
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// The text of an answer that is whole, and the tokens it took.
fn read(format: Format, v: &Value) -> Result<(String, u64, u64), Trouble> {
    let count = |name: &str| v["usage"][name].as_u64().unwrap_or(0);
    let (text, tokens) = match format {
        Format::Anthropic => {
            match v["stop_reason"].as_str() {
                Some("end_turn" | "stop_sequence") => {}
                Some("refusal") => return Err(Trouble::Declined),
                // Cut off, or the model left the form.
                _ => return Err(Trouble::BadAnswer),
            }
            let text: String = v["content"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect();
            let tokens_in = count("input_tokens")
                .saturating_add(count("cache_read_input_tokens"))
                .saturating_add(count("cache_creation_input_tokens"));
            (text, (tokens_in, count("output_tokens")))
        }
        Format::OpenAi => {
            let choice = &v["choices"][0];
            match choice["finish_reason"].as_str() {
                _ if choice["message"]["refusal"].is_string() => return Err(Trouble::Declined),
                Some("content_filter") => return Err(Trouble::Declined),
                Some("stop") => {}
                _ => return Err(Trouble::BadAnswer),
            }
            let text = choice["message"]["content"].as_str().unwrap_or_default();
            (
                text.to_owned(),
                (count("prompt_tokens"), count("completion_tokens")),
            )
        }
        Format::ClaudeCode => return Err(Trouble::BadAnswer),
    };
    short((text, tokens.0, tokens.1))
}

/// An answer that isn't empty, and isn't longer than one can be.
fn short(answer: (String, u64, u64)) -> Result<(String, u64, u64), Trouble> {
    if answer.0.is_empty() || answer.0.len() > MOST_TEXT {
        return Err(Trouble::BadAnswer);
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use kh_core::desk::Secret;

    #[test]
    fn addresses_with_and_without_a_version() {
        for (format, base, want) in [
            (
                Format::Anthropic,
                "https://a.example",
                "https://a.example/v1/messages",
            ),
            (
                Format::Anthropic,
                "https://a.example/v1/",
                "https://a.example/v1/messages",
            ),
            (
                Format::Anthropic,
                "https://a.example/x",
                "https://a.example/x/v1/messages",
            ),
            (
                Format::OpenAi,
                "https://a.example",
                "https://a.example/v1/chat/completions",
            ),
            (
                Format::OpenAi,
                "https://a.example/v1",
                "https://a.example/v1/chat/completions",
            ),
            (
                Format::OpenAi,
                "https://a.example/api/v3",
                "https://a.example/api/v3/chat/completions",
            ),
        ] {
            let c = Connect {
                id: String::new(),
                format,
                url: base.into(),
                model: "m".into(),
                key: Secret::new("k".into()),
            };
            assert_eq!(endpoint(&c).unwrap().as_str(), want);
        }
    }

    #[test]
    fn only_whole_answers_count() {
        let a = |stop: &str| {
            json!({ "stop_reason": stop, "usage": { "input_tokens": 5, "output_tokens": 2 },
            "content": [{ "type": "thinking", "thinking": "no" }, { "type": "text", "text": "yes" }] })
        };
        assert_eq!(
            read(Format::Anthropic, &a("end_turn")),
            Ok(("yes".into(), 5, 2))
        );
        assert_eq!(
            read(Format::Anthropic, &a("refusal")),
            Err(Trouble::Declined)
        );
        for s in ["max_tokens", "tool_use", "schema_enforcement_failed"] {
            assert_eq!(read(Format::Anthropic, &a(s)), Err(Trouble::BadAnswer));
        }
        let o = |stop: &str| json!({ "choices": [{ "finish_reason": stop, "message": { "content": "yes", "refusal": null } }] });
        assert_eq!(read(Format::OpenAi, &o("stop")), Ok(("yes".into(), 0, 0)));
        assert_eq!(read(Format::OpenAi, &o("length")), Err(Trouble::BadAnswer));
        assert_eq!(
            read(Format::OpenAi, &o("content_filter")),
            Err(Trouble::Declined)
        );
        for v in [json!({}), json!([]), json!("x")] {
            assert_eq!(read(Format::OpenAi, &v), Err(Trouble::BadAnswer));
            assert_eq!(read(Format::Anthropic, &v), Err(Trouble::BadAnswer));
        }
    }
}
