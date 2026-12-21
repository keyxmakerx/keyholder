//! The HTTP transport. Every request Keyholder makes to the vault goes through here.
//!
//! Two clients share one TLS setup:
//! - `http` for Keyholder's own calls;
//! - `once`, used only with loan tokens. It keeps no idle connections, never retries and never
//!   follows redirects, so one call is exactly one request at the vault, which is one use.
//!
//! Neither client reads proxy settings from the environment: a proxy would see every token.

use std::sync::Arc;

use reqwest::{Method, StatusCode, header::HeaderMap, header::HeaderValue, redirect, retry};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use url::Url;
use zeroize::Zeroizing;

use crate::config::VaultConfig;
use crate::error::VaultError;
use crate::secret::{VaultToken, read_secret_file};

const TOKEN_HEADER: &str = "X-Vault-Token";
/// Longest response Keyholder accepts. Vault answers to Keyholder are small.
const MAX_BODY: usize = 1024 * 1024;

/// A connection to the vault, authenticated with Keyholder's own token.
pub struct VaultClient {
    pub(crate) http: reqwest::Client,
    pub(crate) once: reqwest::Client,
    base: Url,
    token: VaultToken,
}

impl std::fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultClient")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

/// The body and status of a vault answer.
pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    errors: Vec<String>,
}

impl VaultClient {
    /// Builds a client from the configuration and reads Keyholder's token from its file.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the settings are unsafe or the token or CA cannot be read.
    pub fn new(config: &VaultConfig) -> Result<Self, VaultError> {
        config.validate()?;
        let token = read_secret_file(&config.token_file)
            .map_err(|_| VaultError::Config("the vault token file cannot be read".into()))?;
        let token = VaultToken::from_zeroizing(token);
        Self::with_token(config, token)
    }

    /// Builds a client with a token given directly. Used by tests and the setup wizard.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the settings are unsafe or the CA cannot be read.
    pub fn with_token(config: &VaultConfig, token: VaultToken) -> Result<Self, VaultError> {
        let base = api_base(&config.addr)?;

        // Without a CA file only loopback http is allowed (see `validate`), so the empty root
        // store means any https connection fails closed.
        let tls = tls_config(config.ca_file.as_deref())?;
        let build = |pooled| http_client(&tls, config.timeout, pooled);
        Ok(Self {
            http: build(true)?,
            once: build(false)?,
            base,
            token,
        })
    }

    /// The vault's address, without the `/v1/` API path, as a person configured it.
    #[must_use]
    pub fn address(&self) -> &str {
        let s = self.base.as_str();
        s.strip_suffix("/v1/")
            .or_else(|| s.strip_suffix('/'))
            .unwrap_or(s)
    }

    pub(crate) fn token_str(&self) -> &str {
        self.token.expose()
    }

    /// Key material for token files, derived from Keyholder's own token.
    #[must_use]
    pub fn token_file_key(&self) -> crate::tokenfile::FileKey {
        crate::tokenfile::FileKey::derive(&self.token)
    }

    pub(crate) fn url(&self, path: &str) -> Result<Url, VaultError> {
        self.base
            .join(path)
            .map_err(|_| VaultError::Config(format!("bad API path {path}")))
    }

    /// Sends one request with Keyholder's own token.
    pub(crate) async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Answer, VaultError> {
        let token = self.token.expose();
        send(
            &self.http,
            method,
            self.url(path)?,
            path,
            Some(token),
            body,
            HeaderMap::new(),
        )
        .await
    }

    /// Sends one request with Keyholder's token and decodes a successful answer.
    pub(crate) async fn call_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<T, VaultError> {
        let answer = ok(self.call(method, path, body).await?, path)?;
        serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
            path: path.into(),
            what: "body is not the expected JSON",
        })
    }
}

/// The `/v1/` base of the vault's API.
pub(crate) fn api_base(addr: &Url) -> Result<Url, VaultError> {
    let mut base = addr.clone();
    if !base.path().ends_with('/') {
        let p = format!("{}/", base.path());
        base.set_path(&p);
    }
    base.join("v1/")
        .map_err(|_| VaultError::Config("the vault address is not a base URL".into()))
}

/// A client that never retries, never follows a redirect and ignores proxy settings. Without
/// `pooled` it keeps no idle connections, for loan tokens.
pub(crate) fn http_client(
    tls: &rustls::ClientConfig,
    timeout: std::time::Duration,
    pooled: bool,
) -> Result<reqwest::Client, VaultError> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .http1_only()
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent(concat!("keyholder/", env!("CARGO_PKG_VERSION")));
    if !pooled {
        b = b.pool_max_idle_per_host(0);
    }
    b.tls_backend_preconfigured(tls.clone())
        .build()
        .map_err(|_| VaultError::Config("cannot build the HTTP client".into()))
}

/// Sends exactly one request. Nothing about the request or response goes into an error except the
/// path, the status and the vault's own error strings.
pub(crate) async fn send(
    client: &reqwest::Client,
    method: Method,
    url: Url,
    path: &str,
    token: Option<&str>,
    body: Option<&[u8]>,
    mut headers: HeaderMap,
) -> Result<Answer, VaultError> {
    let transport = |kind| VaultError::Transport {
        path: path.into(),
        kind,
    };
    if let Some(token) = token {
        let mut value = HeaderValue::from_str(token)
            .map_err(|_| VaultError::Config("token is not a header value".into()))?;
        value.set_sensitive(true);
        headers.insert(TOKEN_HEADER, value);
    }
    let mut req = client.request(method, url).headers(headers);
    if let Some(body) = body {
        req = req
            .header("Content-Type", "application/json")
            .body(body.to_vec());
    }
    let mut resp = req.send().await.map_err(|e| {
        transport(if e.is_timeout() {
            "timed out"
        } else if e.is_connect() {
            "could not connect"
        } else {
            "request failed"
        })
    })?;
    let status = resp.status();
    let mut buf = Zeroizing::new(Vec::new());
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| transport("response was cut off"))?
    {
        if buf.len() + chunk.len() > MAX_BODY {
            return Err(transport("response too large"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Answer { status, body: buf })
}

/// Turns a non-success answer into an error.
pub(crate) fn ok(answer: Answer, path: &str) -> Result<Answer, VaultError> {
    if answer.status.is_success() {
        return Ok(answer);
    }
    let errors: Vec<String> = serde_json::from_slice::<ErrorBody>(&answer.body)
        .map(|b| b.errors)
        .unwrap_or_default()
        .into_iter()
        .take(4)
        .map(|e| e.chars().filter(|c| !c.is_control()).take(200).collect())
        .collect();
    if answer.status == StatusCode::SERVICE_UNAVAILABLE
        && errors.iter().any(|e| e.contains("sealed"))
    {
        return Err(VaultError::Sealed);
    }
    Err(VaultError::Status {
        path: path.into(),
        status: answer.status.as_u16(),
        errors,
    })
}

pub(crate) fn tls_config(
    ca_file: Option<&std::path::Path>,
) -> Result<rustls::ClientConfig, VaultError> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let bad = |m: &str| VaultError::Config(format!("CA file: {m}"));
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_file) = ca_file {
        let certs = CertificateDer::pem_file_iter(ca_file).map_err(|_| bad("cannot be read"))?;
        for cert in certs {
            roots
                .add(cert.map_err(|_| bad("is not valid PEM"))?)
                .map_err(|_| bad("holds an invalid certificate"))?;
        }
        if roots.is_empty() {
            return Err(bad("holds no certificate"));
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| bad("TLS setup failed"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}
