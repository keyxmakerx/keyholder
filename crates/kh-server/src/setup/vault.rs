//! Step 1 of the wizard when the vault is new: initialise it, show the unseal keys once, lay it out, write
//! Keyholder's three tokens to the secrets folder, and revoke the root token.
//!
//! The server runs in this mode when the vault is configured (`KEYHOLDER_VAULT_ADDR`, `KEYHOLDER_SECRETS_DIR`) but the
//! lending token does not exist yet. Only a setup session (a redeemed setup code, no owner yet) can use it. This is
//! the one time Keyholder holds root (threat model): the root token lives only in memory, in [`Work`], until it is
//! revoked. The unseal keys are rendered into the one response that follows `sys/init` and are never stored,
//! logged or put in an event. Once the tokens are written and root is revoked, "I saved them" restarts the server
//! in place with its vault token, and the wizard goes on to the owner.

use std::fmt;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::{Mutex, Notify};

use kh_vault::init::{Initialized, MAX_SHARES, RootClient, Tokens, check_shares};
use kh_vault::{VaultClient, VaultError};

use super::routes::{StepView, progress};
use crate::auth::people;
use crate::config::VaultSetupConfig;
use crate::events::{Actor, Store, ev};
use crate::web::error::{AppError, AppResult};
use crate::web::session::{Kind, Session};
use crate::web::{AppState, Chrome, page, see_other};

/// How long to wait for a freshly unsealed vault to answer.
const ACTIVE_WAIT: Duration = Duration::from_secs(30);
/// The longest the setup root token lives: the init root token is traded for one this short right away.
const ROOT_TTL: Duration = Duration::from_secs(15 * 60);

/// The wizard's vault setup: the tokenless client, the work in progress, and the signal that restarts the server.
pub struct VaultSetup {
    pub cfg: VaultSetupConfig,
    client: VaultClient,
    reload: Arc<Notify>,
    work: Mutex<Option<Work>>,
}

impl fmt::Debug for VaultSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSetup")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl VaultSetup {
    /// # Errors
    /// The secrets folder is not writable, or the vault address is unsafe or its CA cannot be read.
    pub fn new(cfg: VaultSetupConfig, reload: Arc<Notify>) -> anyhow::Result<Self> {
        // Find out now, not after sys/init, that the tokens could not be written.
        let probe = cfg.secrets_dir.join(".keyholder-write-check");
        std::fs::write(&probe, b"")
            .and_then(|()| std::fs::remove_file(&probe))
            .map_err(|e| {
                anyhow::anyhow!(
                    "KEYHOLDER_SECRETS_DIR {} is not writable by Keyholder: {e}",
                    cfg.secrets_dir.display()
                )
            })?;
        let client = VaultClient::without_token(&cfg.vault)?;
        Ok(Self {
            cfg,
            client,
            reload,
            work: Mutex::new(None),
        })
    }

    /// The tokenless client, for `sys/seal-status` and `sys/init`.
    pub fn client(&self) -> &VaultClient {
        &self.client
    }
}

/// The unseal keys, kept in memory only until the owner types one back.
struct Keys {
    shares: Vec<zeroize::Zeroizing<String>>,
    threshold: u8,
    /// Which key the owner must type back, from 0.
    ask: usize,
    /// SHA-256 of that key.
    hash: [u8; 32],
}

/// What is done after `sys/init`. Held in memory only, and only by this process.
pub struct Work {
    /// The root token, until it is revoked: the init root until [`RootClient::bounded`] trades it for a short one.
    root: Option<RootClient>,
    bounded: bool,
    keys: Option<Keys>,
    unsealed: bool,
    laid_out: bool,
    tokens: Option<Tokens>,
    written: bool,
    /// The vault has no audit device, so token mints and reads are not matched against approvals.
    pub no_audit: bool,
    /// The last failure, in words for the person.
    pub error: Option<String>,
}

impl fmt::Debug for Work {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Work")
            .field("root", &self.root.as_ref().map(|_| "redacted"))
            .field("bounded", &self.bounded)
            .field("keys", &self.keys.as_ref().map(|_| "redacted"))
            .field("laid_out", &self.laid_out)
            .field("written", &self.written)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Work {
    /// Work for a vault that `sys/init` just answered. One key, picked at random, is the one to type back.
    fn new(root: Option<RootClient>, init: &Initialized) -> Self {
        let n = init.shares.len().max(1);
        let ask = usize::from(crate::util::random_bytes::<1>()[0]) % n;
        let hash = crate::util::sha256(
            init.shares
                .get(ask)
                .map(|k| k.as_bytes())
                .unwrap_or_default(),
        );
        Self {
            root,
            bounded: false,
            keys: Some(Keys {
                shares: init.shares.clone(),
                threshold: init.threshold,
                ask,
                hash,
            }),
            unsealed: false,
            laid_out: false,
            tokens: None,
            written: false,
            no_audit: false,
            error: None,
        }
    }

    /// Every step is done: the tokens are on disk and root is revoked.
    pub fn done(&self) -> bool {
        self.written && self.root.is_none()
    }

    /// The owner typed a key back, so the keys are gone from memory.
    pub fn confirmed(&self) -> bool {
        self.keys.is_none()
    }

    /// The steps still to do, in words.
    pub fn left(&self) -> Vec<&'static str> {
        let mut left = Vec::new();
        if !self.unsealed {
            left.push("Unseal the vault with the keys above");
        }
        if !self.laid_out {
            left.push("Lay out the vault: the key store, Keyholder's policies and the loan role");
        }
        if !self.written {
            left.push("Make Keyholder's three vault tokens and write them to the secrets folder");
        }
        if self.root.is_some() {
            left.push("Revoke the root token");
        }
        if self.keys.is_some() && self.done() {
            left.push("Type back one unseal key, to show it is saved");
        }
        left
    }
}

/// The failed step's name and the error, for the event and the page.
struct Failure {
    stage: &'static str,
    error: String,
}

fn fail(stage: &'static str) -> impl FnOnce(VaultError) -> Failure {
    move |e| Failure {
        stage,
        error: e.to_string(),
    }
}

/// Writes a token file as the owner only, through a temporary file and a rename, so a reader never sees half.
fn write_token(path: &Path, token: &kh_vault::VaultToken) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(token.expose().as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// Runs every step still to do, in order, and records each in the event chain. Safe to repeat after a failure.
pub async fn run(setup: &VaultSetup, w: &mut Work, store: &Store) -> anyhow::Result<()> {
    w.error = None;
    if let Err(f) = steps(setup, w, store).await {
        tracing::warn!(stage = f.stage, error = %f.error, "vault setup stopped");
        store
            .append_event(ev(
                "vault.setup_failed",
                Actor::System,
                None,
                json!({ "stage": f.stage, "error": f.error }),
            ))
            .await?;
        w.error = Some(format!("Could not {}: {}.", f.stage, f.error));
    }
    Ok(())
}

async fn steps(setup: &VaultSetup, w: &mut Work, store: &Store) -> Result<(), Failure> {
    let store_err = |e: kh_store::StoreError| Failure {
        stage: "record the step",
        error: e.to_string(),
    };
    if !w.unsealed {
        let p = setup
            .client
            .seal_progress()
            .await
            .map_err(fail("read the seal status"))?;
        if p.sealed {
            return Err(Failure {
                stage: "unseal the vault",
                error: "it is sealed. Unseal it with the keys, using the vault's own command line, then try again"
                    .into(),
            });
        }
        w.unsealed = true;
    }
    let Some(root) = w.root.as_ref() else {
        return Ok(());
    };
    root.wait_active(ACTIVE_WAIT)
        .await
        .map_err(fail("reach the unsealed vault"))?;
    if !w.bounded {
        let short = root
            .bounded(&setup.cfg.vault, ROOT_TTL)
            .await
            .map_err(fail("trade the root token for a short-lived one"))?;
        w.root = Some(short);
        w.bounded = true;
        store
            .append_event(ev(
                "vault.root_bounded",
                Actor::System,
                None,
                json!({ "ttl_secs": ROOT_TTL.as_secs() }),
            ))
            .await
            .map_err(store_err)?;
    }
    let Some(root) = w.root.as_ref() else {
        return Ok(());
    };
    if !w.laid_out {
        root.lay_out().await.map_err(fail("lay out the vault"))?;
        w.no_audit = !root
            .has_audit_device()
            .await
            .map_err(fail("list the audit devices"))?;
        w.laid_out = true;
        store
            .append_event(ev(
                "vault.laid_out",
                Actor::System,
                None,
                json!({ "audit_device": !w.no_audit }),
            ))
            .await
            .map_err(store_err)?;
    }
    if !w.written {
        if w.tokens.is_none() {
            w.tokens = Some(root.mint_tokens().await.map_err(fail("make the tokens"))?);
        }
        if let Some(t) = &w.tokens {
            let io = |e: std::io::Error| Failure {
                stage: "write the tokens to the secrets folder",
                error: e.to_string(),
            };
            // The lending token last: its file is what tells the server, on restart, that setup is done.
            write_token(&setup.cfg.observer_file(), &t.observer).map_err(io)?;
            write_token(&setup.cfg.snapshot_file(), &t.snapshot).map_err(io)?;
            write_token(&setup.cfg.lending_file(), &t.lending).map_err(io)?;
        }
        w.tokens = None;
        w.written = true;
        store
            .append_event(ev(
                "vault.tokens_written",
                Actor::System,
                None,
                json!({ "tokens": ["lending", "observer", "snapshot"] }),
            ))
            .await
            .map_err(store_err)?;
    }
    root.revoke().await.map_err(fail("revoke the root token"))?;
    w.root = None;
    store
        .append_event(ev("vault.root_revoked", Actor::System, None, json!({})))
        .await
        .map_err(store_err)?;
    Ok(())
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/setup/vault", get(vault_page))
        .route("/setup/vault/init", post(init))
        .route("/setup/vault/retry", post(retry))
        .route("/setup/vault/abandon", post(abandon))
        .route("/setup/vault/confirm", get(confirm_page))
        .route("/setup/vault/done", post(done))
        .route("/setup/vault/ready", get(ready))
}

/// What the page shows of [`Work`].
#[derive(Debug)]
pub struct StatusView {
    pub done: bool,
    pub error: Option<String>,
    pub left: Vec<&'static str>,
    pub no_audit: bool,
    pub root_held: bool,
}

impl StatusView {
    fn of(w: &Work) -> Self {
        Self {
            done: w.done(),
            error: w.error.clone(),
            left: w.left(),
            no_audit: w.no_audit,
            root_held: w.root.is_some(),
        }
    }
}

#[derive(Template)]
#[template(path = "setup_vault.html")]
struct VaultPage<'a> {
    c: Chrome,
    steps: Vec<StepView>,
    address: String,
    secrets_dir: String,
    /// `choose`, `initialized`, `unreachable`, `status`, `confirm` or `wait`.
    mode: &'static str,
    error: Option<String>,
    /// The unseal keys, shown until the owner types one back.
    shares: Vec<&'a str>,
    threshold: u8,
    total: usize,
    /// The key to type back, counted from 1.
    ask: usize,
    status: Option<StatusView>,
    max_shares: u8,
}

fn step_list(p: super::Progress) -> Vec<StepView> {
    super::routes::steps(p, 1)
}

/// A setup session on a server in vault setup mode, or where to send anyone else.
async fn setup_session(
    app: &AppState,
    s: &Session,
) -> AppResult<Result<Arc<VaultSetup>, Response>> {
    if people::owner_exists(app.store.pool()).await? {
        return Ok(Err(see_other(if s.person().is_some() {
            "/"
        } else {
            "/login"
        })));
    }
    if s.kind != Kind::Setup {
        return Ok(Err(see_other("/setup")));
    }
    match &app.vault_setup {
        Some(v) => Ok(Ok(v.clone())),
        None => Ok(Err(see_other("/setup/owner"))),
    }
}

impl<'a> VaultPage<'a> {
    async fn new(
        app: &AppState,
        s: &Session,
        vs: &VaultSetup,
        mode: &'static str,
    ) -> AppResult<Self> {
        Ok(Self {
            c: Chrome::new("Set up the vault", "setup-vault", s),
            steps: step_list(progress(app).await?),
            address: vs.client.address().to_owned(),
            secrets_dir: vs.cfg.secrets_dir.display().to_string(),
            mode,
            error: None,
            shares: Vec::new(),
            threshold: 0,
            total: 0,
            ask: 0,
            status: None,
            max_shares: MAX_SHARES,
        })
    }

    /// Fills in the work's state and, until one is typed back, its keys.
    fn with_work(mut self, w: &'a Work) -> Self {
        if let Some(k) = &w.keys {
            self.shares = k.shares.iter().map(|x| x.as_str()).collect();
            self.threshold = k.threshold;
            self.total = k.shares.len();
            self.ask = k.ask + 1;
        }
        self.status = Some(StatusView::of(w));
        self
    }
}

async fn vault_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(work) = vs.work.try_lock() else {
        return Err(AppError::Conflict(
            "Vault setup is running in another tab. Wait for it there.".into(),
        ));
    };
    if let Some(w) = work.as_ref() {
        let p = VaultPage::new(&app, &s, &vs, "status").await?.with_work(w);
        return page(&p);
    }
    drop(work);
    let mode = match vs.client.seal_progress().await {
        Ok(p) if !p.initialized => "choose",
        Ok(_) => "initialized",
        Err(e) => {
            tracing::warn!(error = %e, "vault setup: cannot reach the vault");
            "unreachable"
        }
    };
    page(&VaultPage::new(&app, &s, &vs, mode).await?)
}

#[derive(Deserialize)]
struct InitForm {
    shares: u8,
    threshold: u8,
}

async fn init(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<InitForm>,
) -> AppResult<Response> {
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(mut work) = vs.work.try_lock() else {
        return Err(AppError::Conflict("Vault setup is already running.".into()));
    };
    if work.is_some() {
        return Ok(see_other("/setup/vault"));
    }
    if let Err(e) = check_shares(f.shares, f.threshold) {
        let mut p = VaultPage::new(&app, &s, &vs, "choose").await?;
        p.error = Some(sentence(&e));
        return page(&p);
    }
    let initialized: Initialized = match vs.client.initialize(f.shares, f.threshold).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "vault setup: sys/init failed");
            let mut p = VaultPage::new(&app, &s, &vs, "choose").await?;
            p.error = Some(format!("The vault did not initialise: {e}."));
            return page(&p);
        }
    };
    app.store
        .append_event(ev(
            "vault.initialized",
            Actor::System,
            None,
            json!({ "shares": f.shares, "threshold": f.threshold }),
        ))
        .await?;
    // From here on the keys exist only in memory, so every failure below still shows them.
    let mut w = match initialized.root_client(&vs.cfg.vault) {
        Ok(root) => Work::new(Some(root), &initialized),
        Err(e) => {
            let mut w = Work::new(None, &initialized);
            w.error = Some(format!("Could not use the root token: {e}."));
            w
        }
    };
    if w.root.is_some() {
        match initialized.unseal(&vs.client).await {
            Ok(()) => {
                w.unsealed = true;
                run(&vs, &mut w, &app.store).await?;
            }
            Err(e) => w.error = Some(format!("Could not unseal the vault: {e}.")),
        }
    }
    drop(initialized);
    let w = work.insert(w);
    page(&VaultPage::new(&app, &s, &vs, "status").await?.with_work(w))
}

fn sentence(e: &VaultError) -> String {
    let t = match e {
        VaultError::Config(m) => m.clone(),
        other => other.to_string(),
    };
    let mut c = t.chars();
    match c.next() {
        Some(f) => format!("{}{}.", f.to_uppercase(), c.as_str()),
        None => String::new(),
    }
}

async fn retry(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(mut work) = vs.work.try_lock() else {
        return Err(AppError::Conflict("Vault setup is already running.".into()));
    };
    if let Some(w) = work.as_mut()
        && !w.done()
    {
        run(&vs, w, &app.store).await?;
    }
    Ok(see_other("/setup/vault"))
}

/// Gives up: revokes the root token if it still works, so no root token outlives this attempt.
async fn abandon(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(mut work) = vs.work.try_lock() else {
        return Err(AppError::Conflict("Vault setup is already running.".into()));
    };
    if let Some(w) = work.as_mut()
        && let Some(root) = w.root.as_ref()
    {
        match root.revoke().await {
            Ok(()) => {
                w.root = None;
                w.error = Some(
                    "Stopped. The root token is revoked. To finish by hand, make a new root token with your unseal \
                     keys and run deploy/openbao/setup.sh, as the deploy guide says."
                        .into(),
                );
                app.store
                    .append_event(ev("vault.root_revoked", Actor::System, None, json!({})))
                    .await?;
            }
            Err(e) => w.error = Some(format!("Could not revoke the root token: {e}.")),
        }
    }
    Ok(see_other("/setup/vault"))
}

/// Asks for one key back, without showing them.
async fn confirm_page(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(work) = vs.work.try_lock() else {
        return Err(AppError::Conflict("Vault setup is still running.".into()));
    };
    let Some(w) = work.as_ref().filter(|w| w.done() && !w.confirmed()) else {
        return Ok(see_other("/setup/vault"));
    };
    let mut p = VaultPage::new(&app, &s, &vs, "confirm").await?.with_work(w);
    p.shares.clear();
    page(&p)
}

#[derive(Deserialize)]
struct ConfirmForm {
    #[serde(default)]
    share: String,
}

async fn done(
    State(app): State<AppState>,
    s: Session,
    Form(f): Form<ConfirmForm>,
) -> AppResult<Response> {
    use subtle::ConstantTimeEq as _;
    let vs = match setup_session(&app, &s).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let Ok(mut work) = vs.work.try_lock() else {
        return Err(AppError::Conflict("Vault setup is still running.".into()));
    };
    let Some(w) = work.as_mut().filter(|w| w.done()) else {
        return Ok(see_other("/setup/vault"));
    };
    let share = zeroize::Zeroizing::new(f.share);
    if let Some(k) = &w.keys {
        let typed = crate::util::sha256(share.trim().as_bytes());
        if !bool::from(typed.as_slice().ct_eq(&k.hash)) {
            let mut p = VaultPage::new(&app, &s, &vs, "confirm").await?.with_work(w);
            p.shares.clear();
            p.error = Some(format!(
                "That is not key {}. Check the sheet you saved and type key {} exactly.",
                p.ask, p.ask
            ));
            return page(&p);
        }
        // Proven saved: the keys leave memory now.
        w.keys = None;
        app.store
            .append_event(ev("vault.keys_confirmed", Actor::System, None, json!({})))
            .await?;
    }
    drop(work);
    tracing::info!("vault setup done; restarting with the new vault token");
    vs.reload.notify_one();
    page(&VaultPage::new(&app, &s, &vs, "wait").await?)
}

/// Whether the server has restarted with its vault token. The waiting page polls it.
async fn ready(State(app): State<AppState>) -> Response {
    Json(json!({ "ready": app.vault.is_some() && app.vault_setup.is_none() })).into_response()
}
