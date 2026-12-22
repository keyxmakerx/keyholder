//! Response headers, host and origin checks, and keeping the UI and API credentials apart.

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use kh_core::desk::MARKER_HEADER;

use super::AppState;

/// No inline script or style, nothing from another origin, no framing.
pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; \
connect-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

pub async fn headers(req: Request, next: Next) -> Response {
    let is_asset = req.uri().path().starts_with("/static/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, "content-security-policy", CSP);
    set(h, "referrer-policy", "same-origin");
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "cross-origin-opener-policy", "same-origin");
    set(h, "cross-origin-resource-policy", "same-origin");
    set(
        h,
        "permissions-policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    if !is_asset {
        set(h, "cache-control", "no-store");
    }
    resp
}

pub fn refuse(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        msg,
    )
        .into_response()
}

pub fn is_unsafe(m: &Method) -> bool {
    !matches!(*m, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// The `Host` must be the configured one (this stops DNS rebinding), and any request that changes something
/// must come from the configured origin.
pub async fn origin_check(State(app): State<AppState>, mut req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        == Some(app.host_header.as_str());
    if !host_ok {
        return refuse(
            StatusCode::MISDIRECTED_REQUEST,
            "This is not the address Keyholder is configured for.",
        );
    }
    // The broker marks what it sends. Through another name for this server, an agent could
    // otherwise have it call here.
    if req.headers().contains_key(MARKER_HEADER) {
        return refuse(
            StatusCode::LOOP_DETECTED,
            "Keyholder does not answer its own broker.",
        );
    }
    let is_api = req.uri().path().starts_with("/api/");
    if is_unsafe(req.method()) && !is_api {
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok());
        if origin != Some(app.origin.as_str()) {
            return refuse(StatusCode::FORBIDDEN, "Cross-origin request refused.");
        }
        if let Some(site) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            && site != "same-origin"
        {
            return refuse(StatusCode::FORBIDDEN, "Cross-site request refused.");
        }
    }
    // The API ignores cookies and the UI ignores bearer tokens.
    if is_api {
        req.headers_mut().remove(header::COOKIE);
    } else {
        req.headers_mut().remove(header::AUTHORIZATION);
    }
    next.run(req).await
}

/// Reads a form body (already limited to 16 KiB) and puts it back, returning the `_csrf` field.
pub async fn take_form_csrf(req: Request) -> Result<(Request, Option<String>), Response> {
    let (parts, body) = req.into_parts();
    let bytes = axum::body::to_bytes(body, 16 * 1024)
        .await
        .map_err(|_| refuse(StatusCode::PAYLOAD_TOO_LARGE, "Request too large."))?;
    let token = url::form_urlencoded::parse(&bytes)
        .find(|(k, _)| k == "_csrf")
        .map(|(_, v)| v.into_owned());
    Ok((Request::from_parts(parts, Body::from(bytes)), token))
}
