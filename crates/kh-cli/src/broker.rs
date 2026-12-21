//! Using a loan: requests that go through Keyholder's broker (decision 0002).
//!
//! The broker adds the key and sends the request on, so nothing here ever sees a stored value.
//! `kh` adds the agent's own `kh_` token, and only to a request for the broker's own origin.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

use kh_core::LoanId;
use kh_core::broker::Host;
use reqwest::Method;
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;
use url::Url;

use crate::api::Api;
use crate::error::{Error, Refusal};
use crate::output::clean;
use crate::secret::Secret;
use crate::transport;

/// The header on the broker's own answers, as opposed to a service's.
const FROM_BROKER: &str = "x-keyholder-broker";
/// The user name git sends. The broker reads only the password, which is the `kh_` token.
const GIT_USER: &str = "keyholder";
/// The broker ends a request after an hour. `kh` waits a little longer, to hear about it.
const TIMEOUT: Duration = Duration::from_secs(61 * 60);

/// The broker's origin, from the server.
///
/// # Errors
/// Any refusal or transport failure, and [`Error::Config`] when this Keyholder has no broker.
pub fn origin(api: &Api) -> Result<Url, Error> {
    let who = api.whoami()?;
    let text = who.get("broker").and_then(Value::as_str).ok_or_else(|| {
        Error::Config("this Keyholder has no broker, so its loans cannot be used".into())
    })?;
    // The same rules as for Keyholder itself, because the token goes here too.
    let target = transport::check_server(text)?;
    if target.base.path() != "/" {
        return Err(Error::Config("the broker's address is not valid".into()));
    }
    Ok(target.base)
}

/// Where to send a request for `service` on a loan: `{origin}/broker/{loan}/{host}/{path}`.
///
/// # Errors
/// [`Error::Usage`] when `service` is not a plain `https` address.
pub fn address(origin: &Url, loan: LoanId, service: &str) -> Result<Url, Error> {
    let bad = |why: &str| Error::Usage(format!("'{}' {why}", clean(service, 200)));
    let s = Url::parse(service).map_err(|_| bad("is not a URL"))?;
    if s.scheme() != "https" {
        return Err(bad("must start with https://"));
    }
    if !s.username().is_empty() || s.password().is_some() {
        return Err(bad(
            "must not hold a user name or password; the broker adds the key",
        ));
    }
    let name = s.host_str().unwrap_or_default();
    let host = match s.port() {
        Some(p) => format!("{name}:{p}"),
        None => name.to_owned(),
    };
    let host = Host::parse(&host).map_err(|_| bad("has a host the broker does not serve"))?;
    let mut out = prefix(origin, loan, &host);
    out.set_path(&format!("{}{}", out.path(), &s.path()[1..]));
    out.set_query(s.query());
    Ok(out)
}

/// `{origin}/broker/{loan}/{host}/`.
fn prefix(origin: &Url, loan: LoanId, host: &Host) -> Url {
    let mut u = origin.clone();
    u.set_path(&format!("/broker/{loan}/{host}/"));
    u
}

/// One request to send through the broker.
#[derive(Debug)]
pub struct Send<'a> {
    /// The loan.
    pub loan: LoanId,
    /// The method.
    pub method: &'a str,
    /// The service's address.
    pub url: &'a str,
    /// Headers, as `Name: value`.
    pub headers: &'a [String],
    /// The body.
    pub body: Option<reqwest::blocking::Body>,
    /// A CA file to trust instead of the public roots.
    pub ca_file: Option<&'a Path>,
}

/// What the service answered. The body is still to be read.
#[derive(Debug)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// The headers the broker passed on.
    pub headers: HeaderMap,
    body: reqwest::blocking::Response,
}

impl Answer {
    /// Copies the body to `out` as it arrives.
    ///
    /// # Errors
    /// [`Error::Transport`] when the answer stops part way, and [`Error::Io`] when `out` does.
    pub fn copy_to(mut self, out: &mut dyn Write) -> Result<(), Error> {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = self.body.read(&mut buf).map_err(|_| {
                Error::Transport(
                    "the answer was cut off: the service stopped, or the loan ended".into(),
                )
            })?;
            if n == 0 {
                return out
                    .flush()
                    .map_err(|e| Error::io("cannot write the answer", e));
            }
            out.write_all(&buf[..n])
                .map_err(|e| Error::io("cannot write the answer", e))?;
        }
    }
}

fn headers(given: &[String]) -> Result<HeaderMap, Error> {
    let mut out = HeaderMap::new();
    for h in given {
        let bad = || Error::Usage("a header is written 'Name: value'".into());
        let (name, value) = h.split_once(':').ok_or_else(bad)?;
        let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| bad())?;
        if [
            "authorization",
            "cookie",
            "host",
            "content-length",
            "transfer-encoding",
        ]
        .contains(&name.as_str())
        {
            return Err(Error::Usage(format!(
                "the {name} header is not yours to set; the broker adds the key"
            )));
        }
        out.append(
            name,
            HeaderValue::from_str(value.trim()).map_err(|_| bad())?,
        );
    }
    Ok(out)
}

/// Sends one request through the broker, once. A redirect is not followed.
///
/// # Errors
/// [`Error::Usage`] for a bad argument, [`Error::Refused`] when Keyholder or the broker refuses,
/// and [`Error::Transport`] when the broker cannot be reached.
pub fn send(api: &Api, req: Send<'_>) -> Result<Answer, Error> {
    // Checked before anything is sent.
    let mut headers = headers(req.headers)?;
    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|_| Error::Usage("that is not an HTTP method".into()))?;
    let origin = origin(api)?;
    let url = address(&origin, req.loan, req.url)?;
    let http = transport::client(
        &transport::check_server(origin.as_str())?,
        req.ca_file,
        TIMEOUT,
    )?;
    headers.insert(AUTHORIZATION, bearer(api.token())?);
    let mut out = http.request(method, url).headers(headers);
    if let Some(body) = req.body {
        out = out.body(body);
    }
    let resp = out.send().map_err(|e| {
        Error::Transport(
            if e.is_timeout() {
                "the broker did not answer in time"
            } else if e.is_connect() {
                "could not connect to the broker"
            } else {
                "the call to the broker failed"
            }
            .into(),
        )
    })?;
    if resp.headers().contains_key(FROM_BROKER) {
        return Err(Error::Refused(refusal(resp)));
    }
    Ok(Answer {
        status: resp.status().as_u16(),
        headers: resp.headers().clone(),
        body: resp,
    })
}

fn bearer(token: &Secret) -> Result<HeaderValue, Error> {
    let mut v = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        .map_err(|_| Error::Config("the token is not a header value".into()))?;
    v.set_sensitive(true);
    Ok(v)
}

fn refusal(resp: reqwest::blocking::Response) -> Refusal {
    let status = resp.status().as_u16();
    let mut raw = Vec::new();
    let read = resp.take(16 * 1024).read_to_end(&mut raw);
    let v: Value = read
        .ok()
        .and_then(|_| serde_json::from_slice(&raw).ok())
        .unwrap_or_default();
    let text = |k: &str, max| {
        v.pointer(&format!("/error/{k}"))
            .and_then(Value::as_str)
            .map(|s| clean(s, max))
    };
    Refusal {
        status,
        code: text("code", 40).unwrap_or_else(|| format!("http_{status}")),
        message: text("message", 400)
            .unwrap_or_else(|| "the broker did not explain the error".into()),
        rule: None,
    }
}

/// The hosts a loan may be used for.
///
/// # Errors
/// Any refusal or transport failure, and [`Error::Usage`] when the loan is not open or is not one
/// the broker serves.
pub fn hosts(api: &Api, loan: LoanId) -> Result<Vec<Host>, Error> {
    let status = api.status()?;
    let id = loan.to_string();
    let found = status
        .get("loans")
        .and_then(Value::as_array)
        .and_then(|l| {
            l.iter()
                .find(|l| l.get("id").and_then(Value::as_str) == Some(&id))
        })
        .ok_or_else(|| Error::Usage(format!("{id} is not one of your open loans")))?;
    let hosts: Vec<Host> = found
        .pointer("/destination/hosts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|h| Host::parse(h.as_str()?).ok())
        .collect();
    if hosts.is_empty() {
        return Err(Error::Usage(format!(
            "{id} has no host the broker can send it to"
        )));
    }
    Ok(hosts)
}

/// Git settings for one command, as `(name, value)`: addresses on the loan's hosts go through the
/// broker, and only there does git ask `kh` for a credential.
///
/// Nothing is written to a file. A clone keeps the service's own address as its remote, because
/// `insteadOf` changes an address only when git connects.
#[must_use]
pub fn git_settings(
    origin: &Url,
    loan: LoanId,
    hosts: &[Host],
    kh: &str,
    ca_file: Option<&str>,
) -> Vec<(String, String)> {
    let base = origin.origin().ascii_serialization();
    let mut out: Vec<(String, String)> = hosts
        .iter()
        .map(|h| {
            (
                format!("url.{}.insteadOf", prefix(origin, loan, h)),
                format!("https://{h}/"),
            )
        })
        .collect();
    // An empty helper drops the ones configured before it, which could store the token.
    let helper = format!("!{} git-credential", quoted(kh));
    out.extend([
        (format!("credential.{base}.helper"), String::new()),
        (format!("credential.{base}.helper"), helper),
        (format!("http.{base}/.proxy"), String::new()),
        (format!("http.{base}/.followRedirects"), "false".into()),
    ]);
    if let Some(ca) = ca_file {
        out.push((format!("http.{base}/.sslCAInfo"), ca.to_owned()));
    }
    out
}

/// The environment that gives git `settings`, after any already given that way.
#[must_use]
pub fn git_environment(
    settings: &[(String, String)],
    already: Option<&str>,
) -> Vec<(OsString, OsString)> {
    let first: usize = already.and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    let mut out: Vec<(OsString, OsString)> = Vec::new();
    for (i, (k, v)) in settings.iter().enumerate() {
        let n = first + i;
        out.push((format!("GIT_CONFIG_KEY_{n}").into(), k.into()));
        out.push((format!("GIT_CONFIG_VALUE_{n}").into(), v.into()));
    }
    let count = (first + settings.len()).to_string();
    out.push(("GIT_CONFIG_COUNT".into(), count.into()));
    // An agent has nobody to type a password.
    out.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));
    out
}

/// A word for `sh`, which git runs a `!` helper with.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// Whether git asks for the broker's own origin. `asked` is what git writes to a credential
/// helper: `key=value` lines.
#[must_use]
pub fn is_for(origin: &Url, asked: &str) -> bool {
    let get = |k: &str| {
        // An empty line ends the question, and the last of a repeated key counts.
        let question = asked.split("\n\n").next().unwrap_or_default();
        let mut lines = question.lines().rev();
        lines
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .unwrap_or_default()
    };
    Url::parse(&format!("{}://{}/", get("protocol"), get("host")))
        .is_ok_and(|u| u.username().is_empty() && u.path() == "/" && u.origin() == origin.origin())
}

/// Answers git's `get`: the agent's own token, for the broker and nowhere else.
///
/// # Errors
/// Any refusal or transport failure from asking where the broker is, and [`Error::Io`].
pub fn git_credential(api: &Api, asked: &str, out: &mut dyn Write) -> Result<(), Error> {
    if !is_for(&origin(api)?, asked) {
        // Nothing for this address. Git goes on to its next helper.
        return Ok(());
    }
    writeln!(
        out,
        "username={GIT_USER}\npassword={}",
        api.token().expose()
    )
    .and_then(|()| out.flush())
    .map_err(|e| Error::io("cannot answer git", e))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const LOAN: &str = "l_01jfz3q8w2k7m4n6p8r0s2t4v7";

    fn broker() -> Url {
        "https://broker.example:8443".parse().unwrap()
    }

    #[test]
    fn addresses() {
        let loan = LoanId::parse(LOAN).unwrap();
        for (service, want) in [
            (
                "https://forge.example/me/app.git",
                "forge.example/me/app.git",
            ),
            ("https://forge.example", "forge.example/"),
            (
                "https://forge.example:3000/a%2Fb?q=1&r=%20#part",
                "forge.example:3000/a%2Fb?q=1&r=%20",
            ),
            ("https://forge.example:443/x", "forge.example/x"),
        ] {
            let got = address(&broker(), loan, service).unwrap();
            assert_eq!(
                got.as_str(),
                format!("https://broker.example:8443/broker/{LOAN}/{want}")
            );
        }
        for bad in [
            "http://forge.example/x",
            "forge.example/x",
            "https://bot:pw@forge.example/x",
            "https://bot@forge.example/x",
        ] {
            assert!(address(&broker(), loan, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_goes_to_the_broker_only() {
        for yes in [
            "protocol=https\nhost=broker.example:8443\n",
            "protocol=https\nhost=broker.example:8443\npath=broker/x\nwwwauth[]=Basic\n\n",
        ] {
            assert!(is_for(&broker(), yes), "{yes}");
        }
        for no in [
            "",
            "protocol=https\nhost=broker.example\n",
            "protocol=http\nhost=broker.example:8443\n",
            "protocol=https\nhost=forge.example\n",
            "protocol=https\nhost=broker.example:8443@evil.example\n",
            "protocol=https\nhost=evil.example/broker.example:8443\n",
            "protocol=https\nhost=broker.example:8443.evil.example\n",
            "protocol=https\nhost=broker.example:8443\nhost=evil.example\n",
            "protocol=https\n\nhost=broker.example:8443\n",
        ] {
            assert!(!is_for(&broker(), no), "{no}");
        }
    }

    #[test]
    fn git_settings_follow_the_ones_already_there() {
        let hosts = [Host::parse("forge.example").unwrap()];
        let loan = LoanId::parse(LOAN).unwrap();
        let s = git_settings(&broker(), loan, &hosts, "/opt/it's/kh", Some("/ca.pem"));
        assert_eq!(
            s[0],
            (
                format!("url.https://broker.example:8443/broker/{LOAN}/forge.example/.insteadOf"),
                "https://forge.example/".to_owned()
            )
        );
        assert_eq!(s[2].1, r"!'/opt/it'\''s/kh' git-credential");
        let env = git_environment(&s, Some("2"));
        assert_eq!(env[0].0, "GIT_CONFIG_KEY_2");
        assert!(env.contains(&("GIT_CONFIG_COUNT".into(), (2 + s.len()).to_string().into())));
    }

    #[test]
    fn headers_that_are_not_the_agents_are_refused() {
        assert!(headers(&["Accept: text/plain".into()]).is_ok());
        for bad in ["Authorization: x", "cookie: a=b", "Host: x", "no colon"] {
            assert!(headers(&[bad.into()]).is_err(), "{bad}");
        }
    }
}
