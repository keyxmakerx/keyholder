//! Stylesheets, scripts and fonts, compiled into the binary. Nothing is ever loaded from a CDN.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

macro_rules! asset {
    ($path:literal, $mime:literal) => {
        (
            $path,
            $mime,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../web/static/",
                $path
            )) as &'static [u8],
        )
    };
}

/// Everything under `web/static/`, served at `/static/`.
static ASSETS: &[(&str, &str, &[u8])] = &[
    asset!("css/keyholder.css", "text/css; charset=utf-8"),
    asset!("js/theme.js", "text/javascript; charset=utf-8"),
    asset!("js/webauthn.js", "text/javascript; charset=utf-8"),
    asset!("js/pages.js", "text/javascript; charset=utf-8"),
    asset!("fonts/BricolageGrotesque.woff2", "font/woff2"),
    asset!("fonts/DMMono-Regular.woff2", "font/woff2"),
    asset!("fonts/DMMono-Medium.woff2", "font/woff2"),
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
