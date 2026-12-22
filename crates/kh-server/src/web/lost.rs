//! Dead ends, for a person in a browser. A refusal is one line of plain text, which suits scripts and leaves a person
//! nowhere to go: an address with a stray `/`, a wizard step reopened from the browser's history, a session that ended.
//! A browser opening a page gets a way on instead; every other caller still gets the plain answer.

use askama::Template;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use super::see_other;

/// More than any refusal's text.
const MAX_TEXT: usize = 4 * 1024;

#[derive(Template)]
#[template(path = "lost.html")]
struct LostPage {
    title: &'static str,
    text: String,
}

fn title(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND => "There is no page here",
        s if s.is_server_error() => "Something went wrong",
        _ => "That didn't work",
    }
}

/// Whether a browser is opening a page. The pages' own scripts ask for `*/*` and show the text themselves.
fn opens_page(h: &HeaderMap) -> bool {
    h.get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
}

/// The same address without its trailing slashes. Only plain paths, so that the redirect can never name another host.
fn without_slash(path: &str) -> Option<&str> {
    let t = path.trim_end_matches('/');
    let plain = t.starts_with('/')
        && !t.contains("//")
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-'));
    (t != path && plain).then_some(t)
}

/// Where to send a browser that opened an address with nothing to show.
fn way_on(status: StatusCode, path: &str) -> Option<&str> {
    match status {
        StatusCode::NOT_FOUND => without_slash(path),
        // An address that only takes a form. Both pages send the browser on to where it belongs.
        StatusCode::METHOD_NOT_ALLOWED if path.starts_with("/setup/") => Some("/setup"),
        StatusCode::METHOD_NOT_ALLOWED => Some("/"),
        _ => None,
    }
}

pub async fn layer(req: Request, next: Next) -> Response {
    if !opens_page(req.headers()) {
        return next.run(req).await;
    }
    let get = req.method() == Method::GET;
    let path = req.uri().path().to_owned();
    let resp = next.run(req).await;
    let status = resp.status();
    if !status.is_client_error() && !status.is_server_error() {
        return resp;
    }
    if get && let Some(to) = way_on(status, &path) {
        return see_other(to);
    }
    let (mut parts, body) = resp.into_parts();
    let text = match axum::body::to_bytes(body, MAX_TEXT).await {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(_) => String::new(),
    };
    let page = LostPage {
        title: title(status),
        text,
    };
    let body = match page.render() {
        Ok(html) => {
            parts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            html
        }
        Err(e) => {
            tracing::error!(error = %e, "could not render the error page");
            page.text
        }
    };
    // The length was the old text's. The rest, such as a new session's cookie, stays.
    parts.headers.remove(header::CONTENT_LENGTH);
    Response::from_parts(parts, Body::from(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trailing_slash_never_leads_to_another_host() {
        assert_eq!(without_slash("/setup/"), Some("/setup"));
        assert_eq!(without_slash("/keys/new//"), Some("/keys/new"));
        for path in [
            "/",
            "//",
            "/setup",
            "//evil.example/",
            "/keys//evil/",
            "/\\evil/",
            "/%2fevil/",
            "/a.b/",
        ] {
            assert_eq!(without_slash(path), None, "{path}");
        }
    }
}
