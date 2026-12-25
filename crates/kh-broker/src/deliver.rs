//! `POST /deliveries/{id}`: a machine fetches the value of a delivery that the owner approved. Decision 0007.
//!
//! The value leaves here sealed to a key that only the machine's helper holds, so nothing between the two can read it.
//! The server says yes once for each delivery.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::desk::{Answer, Ask, Deliver, Delivery, READ_WITHIN_SECS, Secret};
use kh_core::model::KeyKind;
use kh_core::root::delivery::DeliveryDoc;
use kh_seal::{Purpose, seal};
use kh_vault::LoanToken;
use zeroize::Zeroizing;

use crate::attach::login;
use crate::http::{Broker, FROM_BROKER, Fail, fail, forwarded, guard, refusal};

/// The machine's token. An agent's `kh_` token is none.
fn machine_token(h: &HeaderMap) -> Option<Secret> {
    let token = h
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?
        .trim();
    (token.starts_with("khh_") && token.len() <= 200).then(|| Secret::new(token.to_owned()))
}

pub(crate) async fn deliver(
    b: &Arc<Broker>,
    peer: SocketAddr,
    req: &Parts,
) -> Result<Response, Fail> {
    let headers = &req.headers;
    guard(b, headers)?;
    let id = req
        .uri
        .path()
        .strip_prefix("/deliveries/")
        .filter(|id| !id.is_empty() && !id.contains('/') && req.uri.query().is_none())
        .ok_or_else(|| fail(StatusCode::NOT_FOUND, "not_found", "not found"))?;
    if req.method != Method::POST {
        return Err(fail(
            StatusCode::METHOD_NOT_ALLOWED,
            "bad_method",
            "a delivery is fetched with POST",
        ));
    }
    let token = machine_token(headers).ok_or_else(|| {
        fail(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "only a machine's helper fetches a delivery",
        )
    })?;
    // Taken before the server counts it, so a full broker doesn't use the delivery up.
    let Some(_place) = b.place(id) else {
        return Err(fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many requests are running; try again soon",
        ));
    };
    let began = Instant::now();
    let answer = b
        .desk
        .ask(&Ask::Deliver(Deliver {
            token,
            delivery: id.to_owned(),
            peer: peer.ip(),
            forwarded: forwarded(headers)?,
        }))
        .await;
    let delivery = match answer {
        Ok(Answer::Deliver(d)) => *d,
        other => return Err(refusal(other)),
    };
    let sealed = read_and_seal(b, id, delivery, began).await?;
    let body = serde_json::json!({ "sealed": STANDARD.encode(sealed) });
    let mut r = Response::new(Body::from(body.to_string()));
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    h.insert(FROM_BROKER, HeaderValue::from_static("delivery"));
    Ok(r)
}

async fn read_and_seal(b: &Broker, id: &str, d: Delivery, began: Instant) -> Result<Vec<u8>, Fail> {
    let not_sent = |message: &str| fail(StatusCode::BAD_GATEWAY, "not_sent", message);
    // The server has checked all this. A mistake there would send a value to the wrong place.
    let doc = DeliveryDoc::parse(&d.document)
        .ok()
        .filter(|doc| doc.id.to_string() == id && doc.rule.key == d.key)
        .ok_or_else(|| not_sent("the delivery does not match what was approved"))?;
    let mut seal_to = [0; 32];
    hex::decode_to_slice(&doc.seal_to, &mut seal_to)
        .map_err(|_| not_sent("the machine's one-time key can't be used"))?;
    if began.elapsed() >= Duration::from_secs(READ_WITHIN_SECS) {
        return Err(not_sent("the server took too long to answer"));
    }
    let token = LoanToken::from_zeroizing(d.loan_token.into_inner());
    let value = b.reader.read(&token, &d.key, d.use_id).await.map_err(|e| {
        tracing::warn!(error = %e, use_id = %d.use_id, "the vault read for a delivery failed");
        fail(
            StatusCode::BAD_GATEWAY,
            "vault_failed",
            "the vault did not give the key; ask for the delivery again",
        )
    })?;
    // A pasted value often ends in a newline.
    let value = value.expose().trim_end_matches(['\r', '\n']);
    let password: Zeroizing<String>;
    let value = if d.kind == KeyKind::Login {
        password = login(value)
            .ok_or_else(|| not_sent("the stored login has no password"))?
            .1;
        password.as_str()
    } else {
        value
    };
    let purpose = Purpose {
        host: doc.host,
        delivery: doc.id,
        document: &d.document,
    };
    seal(&seal_to, purpose, value.as_bytes()).map_err(|e| not_sent(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_machine_token_counts() {
        let get = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::AUTHORIZATION, HeaderValue::from_str(v).ok()?);
            machine_token(&h).map(|s| s.expose().to_owned())
        };
        assert_eq!(get("Bearer khh_abc").as_deref(), Some("khh_abc"));
        for bad in ["Bearer kh_abc", "khh_abc", "Basic khh_abc", "Bearer "] {
            assert_eq!(get(bad), None, "{bad}");
        }
    }
}
