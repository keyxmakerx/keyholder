//! The calls `kh` makes, following `docs/api/openapi.yaml`.
//!
//! No call here receives a stored value: Keyholder never hands one to an agent.
//! The only secret this module holds is the agent's own `kh_` token.

use std::io::Read;
use std::time::Duration;

use kh_core::id::SshVisitId;
use kh_core::root::SshKey;
use kh_core::{KeyKind, LoanId, LoanState, RequestId, RequestState};
use reqwest::Method;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::Settings;
use crate::error::{Error, Refusal};
use crate::output::clean;
use crate::secret::Secret;
use crate::transport;

/// The longest answer `kh` accepts. The spec caps request bodies at 16 KiB;
/// answers are small too, except a status with many loans.
const MAX_BODY: u64 = 4 * 1024 * 1024;

/// How long one call may take. Longer than the 30 seconds a wait holds one open.
const TIMEOUT: Duration = Duration::from_secs(60);

/// A connection to Keyholder.
#[derive(Debug)]
pub struct Api {
    http: reqwest::blocking::Client,
    base: url::Url,
    token: Secret,
}

/// `POST /api/v1/requests/key`.
#[derive(Debug, Serialize)]
pub struct KeyRequest<'a> {
    /// A key id or name.
    pub key: &'a str,
    /// How long, in seconds.
    pub duration_secs: u32,
    /// How many reads.
    pub uses: u32,
    /// Why.
    pub reason: &'a str,
    /// For an invited retry: the request whose loan did not work.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_of: Option<String>,
}

/// `POST /api/v1/requests/new`.
#[derive(Debug, Serialize)]
pub struct NewKeyRequest<'a> {
    /// The service, in the agent's words.
    pub service: &'a str,
    /// The kind of key.
    pub kind: KeyKind,
    /// What access is wanted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<&'a str>,
    /// How long, in seconds.
    pub duration_secs: u32,
    /// How many reads.
    pub uses: u32,
    /// Why.
    pub reason: &'a str,
}

/// The parts of a loan the CLI uses.
#[derive(Debug, Clone, Deserialize)]
pub struct LoanBrief {
    /// The loan id.
    pub id: String,
    /// Its state.
    pub state: LoanState,
    /// Reads left.
    pub uses_left: u32,
    /// When it ends.
    pub expires_at: String,
}

/// The parts of a request the CLI uses. The whole answer is kept too, for
/// `--json`.
#[derive(Debug, Clone, Deserialize)]
pub struct RequestBrief {
    /// The request id.
    pub id: String,
    /// Its state.
    pub state: RequestState,
    /// The approver's note.
    #[serde(default)]
    pub decision_note: Option<String>,
    /// Why the ceiling refused it.
    #[serde(default)]
    pub refusal: Option<RuleBrief>,
    /// The loan, once approved.
    #[serde(default)]
    pub loan: Option<LoanBrief>,
}

/// A ceiling refusal.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleBrief {
    /// The rule.
    pub rule: String,
    /// What it says.
    pub message: String,
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    error: ErrorBody,
}

#[derive(Deserialize)]
struct ErrorBody {
    code: String,
    message: String,
    #[serde(default)]
    refusal: Option<RuleBrief>,
    #[serde(default)]
    request_id: Option<String>,
}

/// How a call went wrong at the HTTP level, before it becomes an [`Error`].
#[derive(Debug)]
pub enum CallError {
    /// An error answer.
    Refused(Refusal, Option<Duration>),
    /// Anything else.
    Other(Error),
}

impl From<CallError> for Error {
    fn from(e: CallError) -> Self {
        match e {
            CallError::Refused(r, _) => Error::Refused(r),
            CallError::Other(e) => e,
        }
    }
}

impl Api {
    /// Checks the settings against the transport rules and connects.
    ///
    /// # Errors
    /// [`Error::Config`] when the server address is not allowed.
    pub fn new(settings: Settings) -> Result<Self, Error> {
        let target = transport::check_server(&settings.server)?;
        let http = transport::client(&target, settings.ca_file.as_deref(), TIMEOUT)?;
        Ok(Self {
            http,
            base: target.base,
            token: settings.token,
        })
    }

    /// The agent's own token, for the broker.
    pub(crate) fn token(&self) -> &Secret {
        &self.token
    }

    /// `GET /api/v1/whoami`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn whoami(&self) -> Result<Value, Error> {
        Ok(self.json(Method::GET, "api/v1/whoami", None)?)
    }

    /// `POST /api/v1/ssh/key`.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn set_ssh_key(&self, key: &SshKey) -> Result<(), Error> {
        let body = to_body(&serde_json::json!({ "public_key": key.to_string() }))?;
        self.json(Method::POST, "api/v1/ssh/key", Some(body))?;
        Ok(())
    }

    /// `GET /api/v1/ssh/visits`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn visits(&self) -> Result<Value, Error> {
        Ok(self.json(Method::GET, "api/v1/ssh/visits", None)?)
    }

    /// `POST /api/v1/ssh/visits`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn ask_visit(&self, body: &Value) -> Result<Value, Error> {
        Ok(self.json(Method::POST, "api/v1/ssh/visits", Some(to_body(body)?))?)
    }

    /// `GET /api/v1/ssh/visits/{id}?wait=…`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure, with `Retry-After` kept for 429.
    pub fn visit(&self, id: SshVisitId, wait_secs: u32) -> Result<Value, CallError> {
        let path = format!("api/v1/ssh/visits/{id}?wait={}", wait_secs.min(30));
        self.json(Method::GET, &path, None)
    }

    /// `DELETE /api/v1/ssh/visits/{id}`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn visit_done(&self, id: SshVisitId) -> Result<Value, Error> {
        Ok(self.json(Method::DELETE, &format!("api/v1/ssh/visits/{id}"), None)?)
    }

    /// `GET /api/v1/status`, as it came.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn status(&self) -> Result<Value, Error> {
        Ok(self.json(Method::GET, "api/v1/status", None)?)
    }

    /// `POST /api/v1/requests/key`.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn request_key(&self, body: &KeyRequest<'_>) -> Result<(RequestBrief, Value), Error> {
        self.request_call(Method::POST, "api/v1/requests/key", Some(to_body(body)?))
    }

    /// `POST /api/v1/requests/new`.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn request_new(&self, body: &NewKeyRequest<'_>) -> Result<(RequestBrief, Value), Error> {
        self.request_call(Method::POST, "api/v1/requests/new", Some(to_body(body)?))
    }

    /// `GET /api/v1/requests/{id}?wait=…`.
    ///
    /// # Errors
    /// Any refusal or transport failure, with `Retry-After` kept for 429.
    pub fn get_request(
        &self,
        id: RequestId,
        wait_secs: u32,
    ) -> Result<(RequestBrief, Value), CallError> {
        let path = format!("api/v1/requests/{id}?wait={}", wait_secs.min(30));
        let v = self.json(Method::GET, &path, None)?;
        let brief = serde_json::from_value(v.clone())
            .map_err(|_| CallError::Other(bad_answer("a request")))?;
        Ok((brief, v))
    }

    /// `DELETE /api/v1/requests/{id}`.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn cancel(&self, id: RequestId) -> Result<(RequestBrief, Value), Error> {
        self.request_call(Method::DELETE, &format!("api/v1/requests/{id}"), None)
    }

    /// `POST /api/v1/loans/{id}/return`.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn give_back(&self, id: LoanId) -> Result<Value, Error> {
        Ok(self.json(Method::POST, &format!("api/v1/loans/{id}/return"), None)?)
    }

    /// `POST /api/v1/loans/{id}/report`: the loan's key did not work.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn report(&self, id: LoanId, note: &str) -> Result<Value, Error> {
        let body = to_body(&serde_json::json!({ "outcome": "failed", "note": note }))?;
        Ok(self.json(
            Method::POST,
            &format!("api/v1/loans/{id}/report"),
            Some(body),
        )?)
    }

    /// `POST /api/v1/used/{id}`: what an access that is over was used for.
    ///
    /// # Errors
    /// Any refusal or transport failure.
    pub fn used(&self, id: &str, points: &[String]) -> Result<Value, Error> {
        let body = to_body(&serde_json::json!({ "points": points }))?;
        Ok(self.json(Method::POST, &format!("api/v1/used/{id}"), Some(body))?)
    }

    fn request_call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(RequestBrief, Value), Error> {
        let v = self.json(method, path, body)?;
        let brief = serde_json::from_value(v.clone()).map_err(|_| bad_answer("a request"))?;
        Ok((brief, v))
    }

    fn json(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<Value, CallError> {
        let raw = self.call(method, path, body)?;
        serde_json::from_slice(&raw).map_err(|_| CallError::Other(bad_answer(path)))
    }

    /// Sends exactly one request and reads the whole answer into wiped memory.
    fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, CallError> {
        let url = self
            .base
            .join(path)
            .map_err(|_| CallError::Other(Error::Config(format!("bad API path {path}"))))?;
        let mut auth =
            HeaderValue::from_str(&format!("Bearer {}", self.token.expose())).map_err(|_| {
                CallError::Other(Error::Config("the token is not a header value".into()))
            })?;
        auth.set_sensitive(true);
        let mut req = self.http.request(method, url).header(AUTHORIZATION, auth);
        if let Some(body) = body {
            req = req.header(CONTENT_TYPE, "application/json").body(body);
        }
        let resp = req.send().map_err(|e| {
            CallError::Other(Error::Transport(
                if e.is_timeout() {
                    "Keyholder did not answer in time"
                } else if e.is_connect() {
                    "could not connect to Keyholder"
                } else {
                    "the call to Keyholder failed"
                }
                .into(),
            ))
        })?;
        let status = resp.status();
        let retry_after = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let mut buf = Zeroizing::new(Vec::new());
        resp.take(MAX_BODY + 1)
            .read_to_end(&mut buf)
            .map_err(|_| CallError::Other(Error::Transport("the answer was cut off".into())))?;
        if buf.len() as u64 > MAX_BODY {
            return Err(CallError::Other(Error::Transport(
                "the answer was too large".into(),
            )));
        }
        if status.is_success() {
            return Ok(buf);
        }
        let refusal = match serde_json::from_slice::<ErrorEnvelope>(&buf) {
            Ok(ErrorEnvelope { error }) => {
                let mut message = match error.code.as_str() {
                    "retry_not_invited" => "no person has invited a retry of that request, or the \
                        invitation has expired or was already used. A person can invite one retry \
                        from the loan's page within an hour of the report"
                        .to_owned(),
                    "already_reported" => "this loan was already reported as not working; a loan \
                        can be reported once"
                        .to_owned(),
                    _ => clean(&error.message, 400),
                };
                if let Some(id) = error.request_id {
                    message.push_str(&format!(" (request {})", clean(&id, 40)));
                }
                Refusal {
                    status: status.as_u16(),
                    code: clean(&error.code, 40),
                    message,
                    rule: error.refusal.map(|r| clean(&r.rule, 40)),
                }
            }
            Err(_) if status.as_u16() == 421 => Refusal {
                status: 421,
                code: "wrong_host".into(),
                message: "this server address is not the one Keyholder is set up for; \
                          use the address in its KEYHOLDER_ORIGIN"
                    .into(),
                rule: None,
            },
            Err(_) => Refusal {
                status: status.as_u16(),
                code: format!("http_{}", status.as_u16()),
                message: "Keyholder answered with an error it did not explain".into(),
                rule: None,
            },
        };
        Err(CallError::Refused(refusal, retry_after))
    }
}

fn to_body<T: Serialize>(body: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(body).map_err(|_| Error::Usage("cannot encode the request".into()))
}

fn bad_answer(what: &str) -> Error {
    Error::Transport(format!(
        "Keyholder's answer to {} is not what this client expects",
        clean(what, 60)
    ))
}

impl From<Error> for CallError {
    fn from(e: Error) -> Self {
        Self::Other(e)
    }
}
