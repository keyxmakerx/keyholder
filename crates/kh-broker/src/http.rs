//! The broker's routes: `/broker/{loan}/{host}/{path}` for agents, and `/deliveries/{id}` for machines, which
//! `deliver` answers.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::{StreamExt as _, stream};
use kh_core::broker::{Host, Target};
use kh_core::desk::{
    Answer, Ask, Begin, Finish, Grant, MARKER_HEADER, Outcome, READ_WITHIN_SECS, Secret,
};
use kh_core::id::UseId;
use kh_vault::{LoanReader, LoanToken};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot, watch};
use zeroize::Zeroizing;

use crate::attach::credential;
use crate::deliver::deliver;
use crate::desk::{Desk, DeskError};
use crate::forward::{self, Forwarder};
use crate::scrub::{Forms, Scrubber};

/// Requests carried at once.
const MAX_RUNNING: usize = 256;
/// Requests carried at once for one loan.
const MAX_RUNNING_PER_LOAN: usize = 32;
/// The largest request body carried.
const MAX_REQUEST: u64 = 256 * 1024 * 1024;
/// The largest answer body carried.
const MAX_ANSWER: u64 = 1024 * 1024 * 1024;
/// The longest one request may run.
const MAX_TIME: Duration = Duration::from_secs(60 * 60);

/// Says that an answer is the broker's own and did not come from the service.
pub(crate) const FROM_BROKER: HeaderName = HeaderName::from_static("x-keyholder-broker");

/// Everything a request needs.
#[derive(Debug)]
pub struct Broker {
    /// The server.
    pub desk: Desk,
    /// The vault, reached with loan tokens only.
    pub reader: LoanReader,
    /// The services.
    pub forwarder: Forwarder,
    /// The exact `Host` header a request must carry.
    pub host_header: String,
    /// Hosts no key may be sent to, whatever its destination says: the vault, and Keyholder.
    pub never: Vec<String>,
    /// How often a running request asks whether its loan still stands.
    pub check_every: Duration,
    /// The largest request body, in bytes.
    pub max_request: u64,
    /// The largest answer body, in bytes.
    pub max_answer: u64,
    /// The longest one request may run.
    pub max_time: Duration,
    /// Requests carried at once for one loan.
    pub max_per_loan: usize,
    running: Arc<Semaphore>,
    loans: Arc<Mutex<HashMap<String, usize>>>,
}

impl Broker {
    /// A broker.
    #[must_use]
    pub fn new(
        desk: Desk,
        reader: LoanReader,
        forwarder: Forwarder,
        host_header: String,
        never: Vec<String>,
    ) -> Self {
        Self {
            desk,
            reader,
            forwarder,
            host_header,
            never,
            check_every: Duration::from_secs(3),
            max_request: MAX_REQUEST,
            max_answer: MAX_ANSWER,
            max_time: MAX_TIME,
            max_per_loan: MAX_RUNNING_PER_LOAN,
            running: Arc::new(Semaphore::new(MAX_RUNNING)),
            loans: Arc::default(),
        }
    }

    /// A place among the requests carried at once, or `None` if the broker or the loan is full.
    pub(crate) fn place(&self, loan: &str) -> Option<Place> {
        let all = Arc::clone(&self.running).try_acquire_owned().ok()?;
        let mut loans = self.loans.lock().unwrap_or_else(PoisonError::into_inner);
        let n = loans.entry(loan.to_owned()).or_default();
        if *n >= self.max_per_loan {
            return None;
        }
        *n += 1;
        Some(Place {
            _all: all,
            loans: Arc::clone(&self.loans),
            loan: loan.to_owned(),
        })
    }
}

/// One request's place, given up when it is dropped.
pub(crate) struct Place {
    _all: OwnedSemaphorePermit,
    loans: Arc<Mutex<HashMap<String, usize>>>,
    loan: String,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut loans = self.loans.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = loans.get_mut(&self.loan) {
            *n -= 1;
            if *n == 0 {
                loans.remove(&self.loan);
            }
        }
    }
}

/// The broker's routes.
pub fn router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route("/healthz", axum::routing::get(|| async { "ok" }))
        .fallback(handle)
        .with_state(broker)
}

pub(crate) struct Fail(StatusCode, String, String);

pub(crate) fn fail(status: StatusCode, code: &str, message: &str) -> Fail {
    Fail(status, code.to_owned(), message.to_owned())
}

async fn handle(
    State(b): State<Arc<Broker>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Result<Response, Infallible> {
    let answer = if req.uri().path().starts_with("/deliveries/") {
        deliver(&b, peer, &req.into_parts().0).await
    } else {
        carry(&b, peer, req).await
    };
    let mut resp = match answer {
        Ok(r) => r,
        Err(Fail(status, code, message)) => {
            let body = serde_json::json!({ "error": { "code": code, "message": message } });
            let mut r = Response::new(Body::from(body.to_string()));
            *r.status_mut() = status;
            let h = r.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            h.insert(FROM_BROKER, HeaderValue::from_static("refused"));
            if status == StatusCode::UNAUTHORIZED {
                // Git asks its credential helper only after this.
                h.insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"keyholder\""),
                );
            }
            r
        }
    };
    // Whatever a service sends, it must never run in a browser.
    let h = resp.headers_mut();
    for (k, v) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "sandbox; default-src 'none'; frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::CONTENT_DISPOSITION, "attachment"),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
    ] {
        h.insert(k, HeaderValue::from_static(v));
    }
    Ok(resp)
}

/// The agent's token: a bearer token, or the password of basic auth, as git sends it.
fn agent_token(h: &HeaderMap) -> Option<Secret> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, rest) = v.split_once(' ')?;
    let token = if scheme.eq_ignore_ascii_case("bearer") {
        Zeroizing::new(rest.trim().to_owned())
    } else if scheme.eq_ignore_ascii_case("basic") {
        let raw = Zeroizing::new(STANDARD.decode(rest.trim()).ok()?);
        let (_, password) = std::str::from_utf8(&raw).ok()?.split_once(':')?;
        Zeroizing::new(password.to_owned())
    } else {
        return None;
    };
    (token.starts_with("kh_") && token.len() <= 200).then(|| Secret::new(token.as_str().to_owned()))
}

/// Splits `/broker/{loan}/{host}/{path}`, leaving the path as it came.
fn split(path: &str) -> Option<(&str, &str, &str)> {
    let (loan, rest) = path.strip_prefix("/broker/")?.split_once('/')?;
    let (host, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    (!loan.is_empty() && !host.is_empty()).then_some((loan, host, path))
}

/// The length a message gives for its body.
fn stated_length(h: &HeaderMap) -> Option<u64> {
    h.get(header::CONTENT_LENGTH)?.to_str().ok()?.parse().ok()
}

/// The server said no, or nothing that fits.
pub(crate) fn refusal(answer: Result<Answer, DeskError>) -> Fail {
    if let Ok(Answer::Refused(r)) = answer {
        return Fail(
            StatusCode::from_u16(r.status).unwrap_or(StatusCode::FORBIDDEN),
            r.code,
            r.message,
        );
    }
    let problem = answer.err().map(|e| e.to_string());
    tracing::error!(problem, "the Keyholder server did not answer");
    fail(
        StatusCode::SERVICE_UNAVAILABLE,
        "server_unavailable",
        "the Keyholder server did not answer; nothing was sent",
    )
}

/// What every request must pass, whatever it asks for.
pub(crate) fn guard(b: &Broker, headers: &HeaderMap) -> Result<(), Fail> {
    if headers.get(header::HOST).and_then(|v| v.to_str().ok()) != Some(b.host_header.as_str()) {
        return Err(fail(
            StatusCode::MISDIRECTED_REQUEST,
            "wrong_host",
            "this is not the address the broker is configured for",
        ));
    }
    if headers.contains_key(MARKER_HEADER) {
        return Err(fail(
            StatusCode::LOOP_DETECTED,
            "loop",
            "this request came from the broker itself",
        ));
    }
    // Agents are not browsers. Refusing browsers keeps an approver from being led here.
    if headers.contains_key(header::ORIGIN)
        || headers.keys().any(|k| k.as_str().starts_with("sec-fetch-"))
    {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "browser_refused",
            "the broker does not answer browsers",
        ));
    }
    Ok(())
}

/// The forwarding headers, for the server.
pub(crate) fn forwarded(headers: &HeaderMap) -> Result<Vec<(String, String)>, Fail> {
    // One that is not text is refused, not left out: the server would then take the address of a
    // proxy for the agent's own.
    ["forwarded", "x-forwarded-for", "x-real-ip"]
        .iter()
        .flat_map(|name| headers.get_all(*name).iter().map(move |v| (*name, v)))
        .map(|(name, v)| Ok((name.to_owned(), v.to_str()?.to_owned())))
        .collect::<Result<Vec<_>, header::ToStrError>>()
        .map_err(|_| {
            fail(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "a forwarding header is not plain text",
            )
        })
}

async fn carry(b: &Arc<Broker>, peer: SocketAddr, req: Request) -> Result<Response, Fail> {
    let headers = req.headers();
    guard(b, headers)?;
    let raw_path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let (loan, host, path) = split(&raw_path).ok_or_else(|| {
        fail(
            StatusCode::NOT_FOUND,
            "not_found",
            "a broker address is /broker/{loan}/{host}/{path}",
        )
    })?;
    let token = agent_token(headers).ok_or_else(|| {
        fail(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "send your kh_ token as a bearer token, or as the password of basic auth",
        )
    })?;
    if stated_length(headers).is_some_and(|n| n > b.max_request) {
        return Err(fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "the request body is larger than the broker carries",
        ));
    }
    // Taken before the server counts the request, so a full broker costs the agent nothing.
    let Some(place) = b.place(loan) else {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many requests are running, for this loan or in all; try again soon",
        ));
    };

    let forwarded = forwarded(headers)?;
    let began = Instant::now();
    let answer = b
        .desk
        .ask(&Ask::Begin(Begin {
            token,
            loan: loan.to_owned(),
            host: host.to_owned(),
            method: req.method().as_str().to_owned(),
            path: path.to_owned(),
            query: query.clone(),
            peer: peer.ip(),
            forwarded,
        }))
        .await;
    let grant = match answer {
        Ok(Answer::Go(g)) => *g,
        other => return Err(refusal(other)),
    };
    let mut report = Report::new(b.desk.clone(), grant.use_id, place);
    let (host, path) = (host.to_owned(), path.to_owned());
    send(
        b,
        req,
        grant,
        &host,
        &path,
        query.as_deref(),
        began,
        &mut report,
    )
    .await
    .map(|(status, headers, stream)| {
        let mut r = Response::new(stream(report));
        *r.status_mut() = status;
        *r.headers_mut() = headers;
        r
    })
}

type BodyOf = Box<dyn FnOnce(Report) -> Body + Send>;

#[allow(clippy::too_many_arguments)]
async fn send(
    b: &Arc<Broker>,
    req: Request,
    grant: Grant,
    host: &str,
    path: &str,
    query: Option<&str>,
    began: Instant,
    report: &mut Report,
) -> Result<(StatusCode, HeaderMap, BodyOf), Fail> {
    let not_sent = |message: &str| fail(StatusCode::BAD_GATEWAY, "not_sent", message);
    // The server has checked all this. Checking again costs nothing, and a mistake there would
    // send a credential somewhere it must not go.
    let disagree = || not_sent("the request does not match what was approved");
    let host = Host::parse(host).map_err(|_| disagree())?;
    let target = Target::new(req.method().as_str(), path, query).map_err(|_| disagree())?;
    grant
        .destination
        .check(&host, &target)
        .map_err(|_| disagree())?;
    if b.never.iter().any(|n| n == host.name()) {
        return Err(not_sent("no key may be sent to that host"));
    }
    // Looked up once: the addresses checked here are the only ones the client can use.
    let addresses = b.forwarder.addresses(&host).await.map_err(not_sent)?;
    let client = b
        .forwarder
        .client(&host, &addresses, grant.destination.ca_pem())
        .map_err(not_sent)?;

    if began.elapsed() >= Duration::from_secs(READ_WITHIN_SECS) {
        return Err(not_sent("the server took too long to answer"));
    }
    report.outcome = Outcome::VaultFailed;
    let cred = {
        let token = LoanToken::from_zeroizing(grant.loan_token.into_inner());
        let value = b
            .reader
            .read(&token, &grant.key, grant.use_id)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, use_id = %grant.use_id, "the vault read failed");
                fail(
                    StatusCode::BAD_GATEWAY,
                    "vault_failed",
                    "the vault did not give the key; the request stays counted",
                )
            })?;
        report.outcome = Outcome::NotSent;
        credential(grant.destination.attach(), grant.kind, value.expose())
            .map_err(|e| not_sent(e.0))?
    };

    let url = match target.query() {
        Some(q) => format!("https://{host}{}?{q}", target.path()),
        None => format!("https://{host}{}", target.path()),
    };
    // The URL parser must not have a different idea of the path.
    let url = url::Url::parse(&url).map_err(|_| disagree())?;
    if url.path() != target.path() || url.host_str() != Some(host.name()) {
        return Err(disagree());
    }
    let mut headers = forward::request_headers(req.headers());
    headers.insert(cred.name.clone(), cred.value.clone());
    let forms = Forms::new(&cred);
    drop(cred);

    let has_body = req.headers().contains_key(header::TRANSFER_ENCODING)
        || req
            .headers()
            .get(header::CONTENT_LENGTH)
            .is_some_and(|v| v != "0");
    let mut out = client.request(req.method().clone(), url).headers(headers);
    let alive = Alive::watch(b, grant.use_id);
    let too_large = Arc::new(AtomicBool::new(false));
    if has_body {
        let sent = Arc::clone(&report.sent);
        let (most, too_large) = (b.max_request, Arc::clone(&too_large));
        let body = req.into_body().into_data_stream().map(move |c| {
            let c = c.map_err(std::io::Error::other)?;
            let n = c.len() as u64;
            if sent.load(Ordering::Relaxed) + n > most {
                too_large.store(true, Ordering::Relaxed);
                return Err(std::io::Error::other("the request body is too large"));
            }
            sent.fetch_add(n, Ordering::Relaxed);
            Ok(c)
        });
        out = out.body(reqwest::Body::wrap_stream(body));
    }
    report.outcome = Outcome::ServiceFailed;
    let resp = tokio::select! {
        r = out.send() => r,
        () = alive.ended() => {
            report.outcome = Outcome::CutOff;
            return Err(fail(
                StatusCode::CONFLICT,
                "loan_ended",
                "the loan ended while the request was running, or it ran for too long",
            ));
        }
    };
    // Checked before the answer, which a service may send without reading the whole body.
    if too_large.load(Ordering::Relaxed) {
        report.outcome = Outcome::CutOff;
        return Err(fail(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "the request body is larger than the broker carries; it was cut off",
        ));
    }
    let resp = resp.map_err(|e| {
        // The error's own text can hold the URL, which the agent wrote, but never a header.
        tracing::info!(use_id = %grant.use_id, timeout = e.is_timeout(), connect = e.is_connect(), "the service did not answer");
        fail(
            StatusCode::BAD_GATEWAY,
            "service_unreachable",
            if e.is_timeout() {
                "the service took too long to answer"
            } else if e.is_connect() {
                "the service could not be reached, or its certificate is not trusted"
            } else {
                "the connection to the service failed"
            },
        )
    })?;

    let status = resp.status();
    report.status = Some(status.as_u16());
    // 101 would hand over the connection itself.
    if status.is_informational() {
        return Err(not_sent("the service tried to switch protocols"));
    }
    if forward::is_encoded(resp.headers()) {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "answer_encoded",
            "the service sent a compressed answer, which the broker cannot check",
        ));
    }
    if stated_length(resp.headers()).is_some_and(|n| n > b.max_answer) {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "answer_too_large",
            "the service's answer is larger than the broker carries",
        ));
    }
    let mut back = HeaderMap::new();
    for (k, v) in &forward::response_headers(resp.headers()) {
        let mut bytes = v.as_bytes().to_vec();
        forms.scrub(&mut bytes);
        if let Ok(v) = HeaderValue::from_bytes(&bytes) {
            back.append(k.clone(), v);
        }
    }
    report.outcome = Outcome::CutOff;
    let most = b.max_answer;
    let body: BodyOf = Box::new(move |report| answer_body(resp, forms, alive, most, report));
    Ok((status, back, body))
}

struct Running {
    from: std::pin::Pin<Box<dyn futures_util::Stream<Item = reqwest::Result<Bytes>> + Send>>,
    scrubber: Scrubber,
    alive: Alive,
    report: Report,
    most: u64,
    done: bool,
}

/// The scrubbed answer. Dropping it part way reports the request as cut off.
fn answer_body(
    resp: reqwest::Response,
    forms: Forms,
    alive: Alive,
    most: u64,
    report: Report,
) -> Body {
    let start = Running {
        from: Box::pin(resp.bytes_stream()),
        scrubber: Scrubber::new(forms),
        alive,
        report,
        most,
        done: false,
    };
    Body::from_stream(stream::unfold(start, |mut r| async move {
        loop {
            if r.done {
                return None;
            }
            let next = tokio::select! {
                n = r.from.next() => n,
                () = r.alive.ended() => {
                    r.done = true;
                    return Some((Err(std::io::Error::other("the loan ended, or the request ran for too long")), r));
                }
            };
            let chunk = match next {
                Some(Ok(c)) => {
                    r.report.received += c.len() as u64;
                    if r.report.received > r.most {
                        r.done = true;
                        return Some((Err(std::io::Error::other("the answer is too large")), r));
                    }
                    r.scrubber.push(&c)
                }
                Some(Err(_)) => {
                    r.done = true;
                    return Some((
                        Err(std::io::Error::other("the service stopped answering")),
                        r,
                    ));
                }
                None => {
                    r.done = true;
                    r.report.outcome = Outcome::Answered;
                    if r.scrubber.found() {
                        tracing::warn!(use_id = %r.report.use_id, "a service sent a credential back; it was removed");
                    }
                    r.scrubber.finish()
                }
            };
            if !chunk.is_empty() {
                return Some((Ok(chunk), r));
            }
        }
    }))
}

/// Asks the server every few seconds whether a running request may go on, up to the longest time.
struct Alive {
    rx: watch::Receiver<bool>,
    /// Dropped with the request, which stops the asking between two questions.
    _stop: oneshot::Sender<()>,
}

impl Alive {
    fn watch(b: &Arc<Broker>, use_id: UseId) -> Self {
        let (tx, rx) = watch::channel(true);
        let (desk, every, longest) = (b.desk.clone(), b.check_every, b.max_time);
        let (stop, mut stopped) = oneshot::channel();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(longest, async {
                loop {
                    // Not cut off while it asks: the server would see half a question.
                    tokio::select! {
                        () = tokio::time::sleep(every) => {}
                        _ = &mut stopped => return,
                    }
                    if !desk.alive(use_id).await {
                        return;
                    }
                }
            })
            .await;
            let _ = tx.send(false);
        });
        Self { rx, _stop: stop }
    }

    /// Returns once the request must stop.
    async fn ended(&self) {
        // The sender goes away only after sending false, or with the runtime.
        let _ = self.rx.clone().wait_for(|alive| !alive).await;
    }
}

/// Reports how a request ended, when it is dropped, however that comes about.
struct Report {
    desk: Desk,
    use_id: UseId,
    outcome: Outcome,
    status: Option<u16>,
    sent: Arc<AtomicU64>,
    received: u64,
    /// The request's place among those carried at once, given up when it ends.
    _place: Place,
}

impl Report {
    fn new(desk: Desk, use_id: UseId, place: Place) -> Self {
        Self {
            desk,
            use_id,
            outcome: Outcome::NotSent,
            status: None,
            sent: Arc::new(AtomicU64::new(0)),
            received: 0,
            _place: place,
        }
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        let finish = Finish {
            use_id: self.use_id,
            outcome: self.outcome,
            status: self.status,
            sent: self.sent.load(Ordering::Relaxed),
            received: self.received,
        };
        let desk = self.desk.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move { desk.finish(finish).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            split("/broker/l_1/forge.example:3000/a//b%2F"),
            Some(("l_1", "forge.example:3000", "/a//b%2F"))
        );
        assert_eq!(
            split("/broker/l_1/forge.example"),
            Some(("l_1", "forge.example", "/"))
        );
        for bad in [
            "/",
            "/broker",
            "/broker/l_1",
            "/broker//h/x",
            "/broker/l_1//x",
            "/x/l_1/h/",
        ] {
            assert_eq!(split(bad), None, "{bad}");
        }
    }

    #[test]
    fn tokens() {
        let get = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).ok()?);
            agent_token(&h).map(|s| s.expose().to_owned())
        };
        assert_eq!(get("Bearer kh_abc").as_deref(), Some("kh_abc"));
        let basic = format!("Basic {}", STANDARD.encode("x:kh_abc"));
        assert_eq!(get(&basic).as_deref(), Some("kh_abc"));
        for bad in ["kh_abc", "Bearer abc", "Basic !!", "Digest kh_abc"] {
            assert_eq!(get(bad), None, "{bad}");
        }
    }
}
