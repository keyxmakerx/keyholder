//! Each call to Keyholder, under `/api/v1/root/`.

use crate::ca;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::id::DeliveryId;
use kh_hostd::trust::{Signed, plain_https};
use kh_hostd::wire::{Call, Connect, DeliveryTask, NewPolicy, Order, Reply, SshWork, Vouched};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::{redirect, retry};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use std::io::{self, Read};
use std::net::{ToSocketAddrs, UdpSocket};
use std::sync::PoisonError;
use std::time::Duration;
use url::Url;
use zeroize::Zeroizing;

/// The most bytes read of any answer.
const MAX_ANSWER: u64 = 900 * 1024;
/// How long Keyholder may take, but for a waiting call.
const CALL_TIME: Duration = Duration::from_secs(5);
/// How long it may take to send what changed in a folder.
const ANSWER_TIME: Duration = Duration::from_secs(30);
/// How long one waiting call lasts.
const WAIT_SECS: u64 = 25;

/// Keyholder, over HTTPS.
#[derive(Debug)]
pub struct Keyholder {
    base: Url,
    token: Zeroizing<String>,
    client: Client,
    found: Option<ca::Found>,
}

#[derive(Deserialize)]
struct State {
    state: String,
    proof: Option<Signed>,
}

#[derive(Deserialize)]
struct Folder {
    state: String,
    order: String,
    minutes: Option<u32>,
    proof: Option<Signed>,
}

#[derive(Deserialize)]
struct Policy {
    policy: Option<NewPolicy>,
    passkeys: Vec<String>,
    trusts: Vec<Vouched>,
    broker: Option<String>,
}

#[derive(Deserialize)]
struct Orders {
    orders: Vec<Order>,
}

#[derive(Deserialize)]
struct Work {
    work: Vec<SshWork>,
}

#[derive(Deserialize)]
struct Delivery {
    state: String,
    order: String,
    broker: Option<String>,
    proof: Option<Signed>,
}

#[derive(Deserialize)]
struct Sealed {
    sealed: String,
}

#[derive(Deserialize)]
struct Deliveries {
    work: Vec<DeliveryTask>,
}

#[derive(Deserialize)]
struct Enrolled {
    answer: String,
    proof: String,
}

#[derive(Deserialize)]
struct Nothing {}

#[derive(Deserialize)]
struct Problem {
    error: ProblemCode,
}

#[derive(Deserialize)]
struct ProblemCode {
    code: String,
}

/// Why there is no answer.
enum Failed {
    Unreachable,
    No(String),
}

impl From<Failed> for Reply {
    fn from(f: Failed) -> Self {
        match f {
            Failed::Unreachable => Self::Unreachable,
            Failed::No(code) => Self::No { code },
        }
    }
}

/// The answer to a call, or why there is none.
fn answer<T: DeserializeOwned>(r: RequestBuilder) -> Result<T, Failed> {
    let r = r.send().map_err(|_| Failed::Unreachable)?;
    let status = r.status();
    let mut body = Vec::new();
    r.take(MAX_ANSWER + 1)
        .read_to_end(&mut body)
        .map_err(|_| Failed::Unreachable)?;
    if body.len() as u64 > MAX_ANSWER {
        return Err(Failed::Unreachable);
    }
    if status.is_success() {
        return serde_json::from_slice(&body).map_err(|_| Failed::Unreachable);
    }
    // Only a short plain word is passed on, never a text.
    let p: Problem = serde_json::from_slice(&body).map_err(|_| Failed::Unreachable)?;
    let plain = |b: u8| b.is_ascii_lowercase() || b == b'_';
    if p.error.code.len() > 40 || !p.error.code.bytes().all(plain) {
        return Err(Failed::Unreachable);
    }
    Err(Failed::No(p.error.code))
}

/// Where the broker hands over a delivery. Only an `https://` address with nothing after the host and port will do.
fn broker_url(broker: &str, id: DeliveryId) -> Option<Url> {
    let mut u = plain_https(broker)?;
    u.set_path(&format!("/deliveries/{id}"));
    Some(u)
}

impl Keyholder {
    /// Checks the address and prepares the connection. Sends nothing yet.
    pub fn new(c: Connect) -> io::Result<Self> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidInput, m);
        let base = Url::parse(&c.origin).map_err(|_| bad("the address is not a URL"))?;
        if base.scheme() != "https"
            || base.host_str().is_none()
            || base.origin().ascii_serialization() != c.origin.trim_end_matches('/')
        {
            return Err(bad(
                "the address must be https:// and a host, with nothing after it",
            ));
        }
        let (tls, found) = if c.ca.is_empty() {
            // Without a pinned CA there is no token either, so nothing can be sent to the wrong place.
            if !c.token.is_empty() {
                return Err(bad("a token needs a pinned CA"));
            }
            let (t, f) = ca::finding()?;
            (t, Some(f))
        } else {
            (ca::pinned(&c.ca)?, None)
        };
        let client = Client::builder()
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .http1_only()
            .https_only(true)
            .timeout(CALL_TIME)
            .connect_timeout(CALL_TIME)
            .user_agent(concat!("kh-hostd/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(tls)
            .build()
            .map_err(|_| bad("the connection could not be prepared"))?;
        Ok(Self {
            base,
            token: Zeroizing::new(c.token),
            client,
            found,
        })
    }

    fn url(&self, full: &str) -> Url {
        let mut u = self.base.clone();
        let (path, query) = full.split_once('?').unzip();
        u.set_path(&format!("/api/v1/root/{}", path.unwrap_or(full)));
        u.set_query(query);
        u
    }

    fn get(&self, path: &str) -> RequestBuilder {
        self.client
            .get(self.url(path))
            .bearer_auth(self.token.as_str())
    }

    fn post(&self, path: &str, body: &serde_json::Value) -> RequestBuilder {
        self.client
            .post(self.url(path))
            .bearer_auth(self.token.as_str())
            .json(body)
    }

    /// Makes one call.
    pub fn call(&self, call: Call) -> Reply {
        self.try_call(call).unwrap_or_else(Reply::from)
    }

    fn try_call(&self, call: Call) -> Result<Reply, Failed> {
        let done = |_: Nothing| Reply::Done;
        let state = |s: State| Reply::State {
            state: s.state,
            proof: s.proof,
        };
        let folder = |f: Folder| Reply::Folder {
            state: f.state,
            order: f.order,
            minutes: f.minutes,
            proof: f.proof,
        };
        let delivery = |d: Delivery| Reply::Delivery {
            state: d.state,
            order: d.order,
            broker: d.broker,
            proof: d.proof,
        };
        match call {
            Call::Find => self.find(),
            Call::Here => self
                .is_here()
                .map(|here| Reply::Here { here })
                .map_err(|_| Failed::Unreachable),
            Call::Enrol { random, proof } => {
                let body = json!({ "random": random, "proof": proof });
                answer(self.client.post(self.url("enrol")).json(&body)).map(|e: Enrolled| {
                    Reply::Enrolled {
                        answer: e.answer,
                        proof: e.proof,
                    }
                })
            }
            Call::Policy => answer(self.get("policy")).map(|p: Policy| Reply::Policy {
                policy: p.policy,
                passkeys: p.passkeys,
                trusts: p.trusts,
                broker: p.broker,
            }),
            Call::Status {
                accepted_serial,
                low_disk,
                recording,
                lost_at,
            } => {
                let mut body = json!({ "accepted_serial": accepted_serial, "low_disk": low_disk });
                if let Some(r) = recording {
                    body["recording"] = json!(r);
                }
                if let Some(t) = lost_at {
                    body["lost_at"] = json!(t);
                }
                answer(self.post("report", &body)).map(done)
            }
            Call::Activity { batch } => {
                let body = serde_json::to_value(&batch).map_err(|_| Failed::Unreachable)?;
                answer(self.post("activity", &body)).map(done)
            }
            Call::Orders => answer(
                self.get(&format!("activity/orders?wait={WAIT_SECS}"))
                    .timeout(Duration::from_secs(WAIT_SECS) + CALL_TIME),
            )
            .map(|o: Orders| Reply::Orders { orders: o.orders }),
            Call::Answered { id, answer: a } => {
                // It came from Keyholder, and becomes part of an address.
                let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
                if id.len() > 64 || !id.bytes().all(plain) {
                    return Err(Failed::Unreachable);
                }
                let body = serde_json::to_value(&a).map_err(|_| Failed::Unreachable)?;
                let r = self.post(&format!("activity/orders/{id}"), &body);
                answer(r.timeout(ANSWER_TIME)).map(done)
            }
            Call::Ask { run, reason, files } => {
                let body = json!({ "run": run, "reason": reason, "files": files });
                answer(self.post("requests", &body)).map(state)
            }
            Call::Refused {
                id,
                account,
                task,
                reason,
                rule,
            } => {
                let body = json!({ "id": id, "account": account, "task": task, "reason": reason, "rule": rule });
                answer(self.post("refusals", &body)).map(state)
            }
            Call::Wait { id } => answer(
                self.get(&format!("requests/{id}?wait={WAIT_SECS}"))
                    .timeout(Duration::from_secs(WAIT_SECS) + CALL_TIME),
            )
            .map(state),
            Call::Cancel { id } => answer(
                self.client
                    .delete(self.url(&format!("requests/{id}")))
                    .bearer_auth(self.token.as_str()),
            )
            .map(state),
            Call::Start { id } => {
                answer(self.post(&format!("requests/{id}/start"), &json!({}))).map(done)
            }
            Call::Result { id, report } => {
                let body = serde_json::to_value(&report).map_err(|_| Failed::Unreachable)?;
                answer(self.post(&format!("requests/{id}/result"), &body)).map(done)
            }
            Call::FolderAsk {
                folder: doc,
                reason,
            } => {
                let body = json!({ "folder": doc, "reason": reason });
                answer(self.post("folders", &body)).map(folder)
            }
            Call::FolderRefused {
                id,
                account,
                path,
                write,
                reason,
                rule,
            } => {
                let body = json!({
                    "id": id, "account": account, "path": path, "write": write, "reason": reason, "rule": rule,
                });
                answer(self.post("folders/refusals", &body)).map(folder)
            }
            Call::FolderWait { id, known, wait } => {
                let secs = if wait { WAIT_SECS } else { 0 };
                let known = match known.as_str() {
                    "lend" | "close" => known,
                    _ => "wait".to_owned(),
                };
                answer(
                    self.get(&format!("folders/{id}?wait={secs}&known={known}"))
                        .timeout(Duration::from_secs(secs) + CALL_TIME),
                )
                .map(folder)
            }
            Call::FolderCancel { id } => answer(
                self.client
                    .delete(self.url(&format!("folders/{id}")))
                    .bearer_auth(self.token.as_str()),
            )
            .map(done),
            Call::FolderStart { id } => {
                answer(self.post(&format!("folders/{id}/start"), &json!({}))).map(done)
            }
            Call::FolderReport { id, report } => {
                let body = serde_json::to_value(&report).map_err(|_| Failed::Unreachable)?;
                answer(self.post(&format!("folders/{id}/report"), &body)).map(done)
            }
            Call::SshWork => answer(
                self.get(&format!("ssh/work?wait={WAIT_SECS}"))
                    .timeout(Duration::from_secs(WAIT_SECS) + CALL_TIME),
            )
            .map(|w: Work| Reply::SshWork { work: w.work }),
            Call::SshVisit { id, visit } => {
                answer(self.post(&format!("ssh/{id}/visit"), &json!({ "visit": visit }))).map(done)
            }
            Call::SshRefused { id, rule } => {
                answer(self.post(&format!("ssh/{id}/refusal"), &json!({ "rule": rule }))).map(done)
            }
            Call::SshStart { id } => {
                answer(self.post(&format!("ssh/{id}/start"), &json!({}))).map(done)
            }
            Call::SshReport { id, report } => {
                let body = serde_json::to_value(&report).map_err(|_| Failed::Unreachable)?;
                answer(self.post(&format!("ssh/{id}/report"), &body)).map(done)
            }
            Call::SshStray {
                account,
                programs_ended,
            } => {
                let body = json!({ "account": account, "programs_ended": programs_ended });
                answer(self.post("ssh/strays", &body)).map(done)
            }
            Call::DeliveryAsk {
                delivery: doc,
                reason,
                renews,
            } => {
                let body = match renews {
                    Some(old) => json!({ "delivery": doc, "renews": old }),
                    None => json!({ "delivery": doc, "reason": reason }),
                };
                answer(self.post("deliveries", &body)).map(delivery)
            }
            Call::DeliveryRefused {
                id,
                account,
                delivery: name,
                reason,
                rule,
                renews,
            } => {
                let mut body =
                    json!({ "id": id, "account": account, "delivery": name, "rule": rule });
                match renews {
                    Some(old) => body["renews"] = json!(old),
                    None => body["reason"] = json!(reason),
                }
                answer(self.post("deliveries/refusals", &body)).map(delivery)
            }
            Call::DeliveryWait { id } => answer(
                self.get(&format!("deliveries/{id}?wait={WAIT_SECS}"))
                    .timeout(Duration::from_secs(WAIT_SECS) + CALL_TIME),
            )
            .map(delivery),
            Call::DeliveryCancel { id } => answer(
                self.client
                    .delete(self.url(&format!("deliveries/{id}")))
                    .bearer_auth(self.token.as_str()),
            )
            .map(done),
            Call::DeliveryFetch { id, broker } => {
                let url = broker_url(&broker, id).ok_or(Failed::Unreachable)?;
                // Checked against the same pinned CA as Keyholder. The broker asks Keyholder and the vault first.
                let r = self.client.post(url).bearer_auth(self.token.as_str());
                answer(r.timeout(ANSWER_TIME)).map(|s: Sealed| Reply::Sealed { sealed: s.sealed })
            }
            Call::DeliveryWork => answer(
                self.get(&format!("deliveries/work?wait={WAIT_SECS}"))
                    .timeout(Duration::from_secs(WAIT_SECS) + CALL_TIME),
            )
            .map(|w: Deliveries| Reply::DeliveryWork { work: w.work }),
            Call::DeliveryReport { id, report } => {
                let body = serde_json::to_value(&report).map_err(|_| Failed::Unreachable)?;
                answer(self.post(&format!("deliveries/{id}/report"), &body)).map(done)
            }
        }
    }

    /// Connects once, to see that Keyholder is there and which CA it has.
    fn find(&self) -> Result<Reply, Failed> {
        // Any answer will do, even a 401.
        match answer::<Nothing>(self.client.get(self.url("policy"))) {
            Ok(_) | Err(Failed::No(_)) => {}
            Err(r) => return Err(r),
        }
        let ca = match &self.found {
            None => None,
            Some(f) => {
                let f = f.lock().unwrap_or_else(PoisonError::into_inner);
                Some(STANDARD.encode(f.as_ref().ok_or(Failed::Unreachable)?))
            }
        };
        Ok(Reply::Found {
            ca,
            here: self.is_here().map_err(|_| Failed::Unreachable)?,
        })
    }

    /// Whether Keyholder's address is one of this machine's own. Only those can be bound to.
    fn is_here(&self) -> io::Result<bool> {
        let host = self.base.host_str().unwrap_or_default();
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        Ok((bare, 0)
            .to_socket_addrs()?
            .any(|a| UdpSocket::bind((a.ip(), 0)).is_ok()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_value_is_fetched_only_from_a_plain_https_address() {
        let id = DeliveryId::from_parts(1, [1; 10]).unwrap();
        let url = |b: &str| broker_url(b, id).map(|u| u.to_string());
        for b in [
            "https://broker.example:8443",
            "https://broker.example:8443/",
        ] {
            let want = format!("https://broker.example:8443/deliveries/{id}");
            assert_eq!(url(b), Some(want));
        }
        for b in [
            "http://broker.example",
            "https://broker.example/x",
            "https://user@broker.example",
            "https://broker.example?x=",
            "https://broker.example#x",
            "broker.example",
            "",
        ] {
            assert_eq!(url(b), None, "{b}");
        }
    }
}
