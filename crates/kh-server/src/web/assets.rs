//! Stylesheets, scripts, fonts and icons, compiled into the binary. Nothing is ever loaded from a CDN.

use axum::extract::Path;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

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
    asset!("fonts/Inter.woff2", "font/woff2"),
    asset!("fonts/JetBrainsMono.woff2", "font/woff2"),
    asset!("icons/icon.svg", "image/svg+xml"),
    asset!("icons/apple-touch-icon.png", "image/png"),
];

static VERSION: LazyLock<String> = LazyLock::new(|| {
    let mut h = Sha256::new();
    for (path, _, body) in ASSETS {
        h.update(path.as_bytes());
        h.update(Sha256::digest(body));
    }
    let hash = h.finalize();
    hash.iter().take(8).map(|b| format!("{b:02x}")).collect()
});

/// A hash of all of them. The templates add it to each address, so that a browser never uses the files of the version
/// before an update with the pages of the new one.
pub fn version() -> &'static str {
    &VERSION
}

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
