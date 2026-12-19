//! Stylesheets, scripts and fonts, compiled into the binary. Nothing is ever loaded from a CDN.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

macro_rules! asset {
    ($path:literal, $mime:literal) => {
        (
            $path,
            $mime,
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/", $path))
                as &'static [u8],
        )
    };
}

static ASSETS: &[(&str, &str, &[u8])] = &[
    asset!("css/app.css", "text/css; charset=utf-8"),
    asset!("js/webauthn.js", "text/javascript; charset=utf-8"),
    asset!("js/pages.js", "text/javascript; charset=utf-8"),
    asset!(
        "fonts/bricolage-grotesque-latin-400-normal.woff2",
        "font/woff2"
    ),
    asset!(
        "fonts/bricolage-grotesque-latin-600-normal.woff2",
        "font/woff2"
    ),
    asset!(
        "fonts/bricolage-grotesque-latin-700-normal.woff2",
        "font/woff2"
    ),
    asset!("fonts/dm-mono-latin-400-normal.woff2", "font/woff2"),
    asset!("fonts/dm-mono-latin-500-normal.woff2", "font/woff2"),
];

pub async fn serve(Path(path): Path<String>) -> Response {
    match ASSETS.iter().find(|(p, _, _)| *p == path) {
        Some((_, mime, body)) => (
            [
                (header::CONTENT_TYPE, *mime),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            *body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
