//! The axum application: state, router and the layers every request goes through.

pub mod assets;
pub mod client;
pub mod error;
pub mod lost;
pub mod ratelimit;
pub mod security;
pub mod session;

use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use tower_http::limit::RequestBodyLimitLayer;

pub use client::ClientIp;

use crate::auth::passkey::Passkeys;
use crate::config::Config;
use crate::events::Store;

/// Every request body is at most 16 KiB (spec 6.2), except where a machine's root rules are checked and signed.
pub const BODY_LIMIT: usize = 16 * 1024;

/// The limit where a body may hold a machine's whole root rules, with room for how JSON writes them.
const RULES_BODY_LIMIT: usize = 2 * kh_core::root::policy::MAX_SECTION_BYTES;

#[derive(Debug)]
pub struct App {
    pub cfg: Config,
    pub store: Store,
    pub passkeys: Passkeys,
    pub limiter: ratelimit::RateLimiter,
    /// API tokens that worked lately.
    pub known_tokens: ratelimit::Known,
    /// Makes the sessions of browsers that are not logged in.
    pub anonymous: session::AnonymousKey,
    pub http: reqwest::Client,
    /// The exact `Origin` header value that unsafe requests must carry.
    pub origin: String,
    /// The exact `Host` header value every request must carry.
    pub host_header: String,
    /// The lending core. `None` when no vault is configured: every lending call is halted.
    pub lending: Option<Arc<dyn crate::lending::Lending>>,
    /// The vault's seal state as the watcher last saw it. `None` when no vault is configured.
    pub seal: Option<tokio::sync::watch::Receiver<kh_vault::health::SealState>>,
    /// Seals and opens alert channel URLs. Derived from Keyholder's vault token; `None` without a vault.
    pub alert_key: Option<crate::sealed::AlertKey>,
    /// The vault client, for unsealing from the UI. `None` when no vault is configured.
    pub vault: Option<Arc<kh_vault::VaultClient>>,
    /// The `kh` builds of this release, from `clients.json`.
    pub clients: Vec<crate::api::ClientBuild>,
    /// Set while the wizard initialises and lays out a new vault; the server restarts in place once it is done.
    pub vault_setup: Option<Arc<crate::setup::vault::VaultSetup>>,
    /// What machines answered to the owner's signatures lately. It may hold what is in the owner's files.
    pub answers: crate::root::looks::Answers,
    /// What is known of `kh-watcher`, and a new service on its way there.
    pub watcher: crate::watch::desk::Watcher,
}

pub type AppState = Arc<App>;

impl App {
    pub fn new(cfg: Config, store: Store) -> anyhow::Result<AppState> {
        Self::with_lending(cfg, store, None, None)
    }

    /// The app with the lending core and the seal watcher's receiver, both `None` without a vault.
    pub fn with_lending(
        cfg: Config,
        store: Store,
        lending: Option<Arc<dyn crate::lending::Lending>>,
        seal: Option<tokio::sync::watch::Receiver<kh_vault::health::SealState>>,
    ) -> anyhow::Result<AppState> {
        Self::with_vault(cfg, store, lending, seal, None)
    }

    /// [`App::with_lending`], plus the vault client the unseal form uses.
    pub fn with_vault(
        cfg: Config,
        store: Store,
        lending: Option<Arc<dyn crate::lending::Lending>>,
        seal: Option<tokio::sync::watch::Receiver<kh_vault::health::SealState>>,
        vault: Option<Arc<kh_vault::VaultClient>>,
    ) -> anyhow::Result<AppState> {
        Ok(Arc::new(Self::build(cfg, store, lending, seal, vault)?))
    }

    /// The app in vault setup mode: no lending, no seal watcher, no vault token yet.
    pub fn for_vault_setup(
        cfg: Config,
        store: Store,
        setup: Arc<crate::setup::vault::VaultSetup>,
    ) -> anyhow::Result<AppState> {
        let mut app = Self::build(cfg, store, None, None, None)?;
        app.vault_setup = Some(setup);
        Ok(Arc::new(app))
    }

    fn build(
        cfg: Config,
        store: Store,
        lending: Option<Arc<dyn crate::lending::Lending>>,
        seal: Option<tokio::sync::watch::Receiver<kh_vault::health::SealState>>,
        vault: Option<Arc<kh_vault::VaultClient>>,
    ) -> anyhow::Result<Self> {
        let http = crate::alerts::http_client()?;
        let clients = match &cfg.clients_file {
            Some(p) => crate::api::read_clients(p)?,
            None => Vec::new(),
        };
        let alert_key = cfg.alert_key()?;
        Ok(App {
            alert_key,
            passkeys: Passkeys::new(cfg.rp_id(), cfg.origin.clone()),
            origin: cfg.origin_str(),
            host_header: cfg.host_header(),
            limiter: ratelimit::RateLimiter::default(),
            known_tokens: ratelimit::Known::default(),
            anonymous: session::AnonymousKey::default(),
            http,
            cfg,
            store,
            lending,
            seal,
            vault,
            clients,
            vault_setup: None,
            answers: crate::root::looks::Answers::default(),
            watcher: crate::watch::desk::Watcher::default(),
        })
    }
}

pub fn router(app: AppState) -> Router {
    let pages = Router::new()
        .route("/", get(crate::home::home))
        .route("/healthz", get(healthz))
        .route("/static/{*path}", get(assets::serve))
        .merge(crate::auth::routes::routes())
        .merge(crate::setup::routes::routes())
        .merge(crate::recovery::routes())
        .merge(crate::screens::routes())
        .fallback(not_found);
    let big = crate::auth::routes::big_routes().merge(crate::screens::big_routes());
    let limited = |routes: Router<AppState>, bytes| {
        routes
            .layer(axum::middleware::from_fn_with_state(
                app.clone(),
                session::layer,
            ))
            .layer(RequestBodyLimitLayer::new(bytes))
    };
    let pages = limited(pages, BODY_LIMIT)
        .merge(limited(big, RULES_BODY_LIMIT))
        .layer(axum::middleware::from_fn(lost::layer));
    // The agent API has no session and reads its own bodies, so its errors keep the contract's
    // shape; it shares the host check, the cookie stripping and the headers.
    pages
        .nest("/api", crate::api::routes())
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            security::origin_check,
        ))
        .layer(axum::middleware::from_fn(security::headers))
        .with_state(app)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Not found.",
    )
        .into_response()
}

/// Renders an askama template as a page.
pub fn page<T: askama::Template>(t: &T) -> Result<Response, error::AppError> {
    Ok(Html(t.render()?).into_response())
}

/// A 303 redirect, which turns a POST into a GET.
pub fn see_other(to: &str) -> Response {
    Redirect::to(to).into_response()
}

/// A redirect that also replaces the session cookie.
pub fn see_other_with_cookie(to: &str, cookie: HeaderValue) -> Response {
    let mut r = see_other(to);
    r.headers_mut().insert(header::SET_COOKIE, cookie);
    r
}

/// Shared fields for every page's frame.
#[derive(Debug, Clone)]
pub struct Chrome {
    pub title: String,
    pub csrf: String,
    pub page: &'static str,
    pub signed_in: bool,
    /// Requests waiting for a person, for the nav badge. Pages that don't count them show none.
    pub waiting: i64,
}

impl Chrome {
    pub fn new(title: impl Into<String>, page: &'static str, s: &session::Session) -> Self {
        Self {
            title: title.into(),
            csrf: s.csrf.clone(),
            page,
            signed_in: s.person().is_some(),
            waiting: 0,
        }
    }

    /// Whether the menu and "Shut it all down" are there. During setup they lead nowhere yet.
    #[must_use]
    pub fn in_app(&self) -> bool {
        self.signed_in && !self.page.starts_with("setup-")
    }
}
