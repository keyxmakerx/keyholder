//! The Keyholder server: web UI, setup wizard, passkeys and recovery commands.
//!
//! Spec: sections 4.1 and 6.2. Threat model: `docs/threat-model.md`.

pub mod alerts;
pub mod anchor;
pub mod anchor_log;
pub mod anchor_wire;
pub mod api;
pub mod asks;
pub mod audit;
pub mod auth;
pub mod config;
pub mod db;
pub mod db_file;
pub mod desk;
pub mod events;
pub mod home;
pub mod lending;
pub mod ops;
pub mod pauses;
pub mod recovery;
pub mod reset;
pub mod restored;
pub mod root;
pub mod screens;
pub mod seal;
pub mod sealed;
pub mod setup;
pub mod util;
pub mod watch;
pub mod web;

use std::net::SocketAddr;

/// Starts the drift check, the audit match and scheduled snapshots, where they are configured.
fn start_ops(
    cfg: &config::Config,
    store: &events::Store,
    seal: &tokio::sync::watch::Receiver<kh_vault::health::SealState>,
    lending: &std::sync::Arc<dyn lending::Lending>,
) -> anyhow::Result<()> {
    let http = alerts::http_client()?;
    let alert_key = cfg.alert_key()?.map(std::sync::Arc::new);
    ops::start_token_warnings(
        store.clone(),
        http.clone(),
        alert_key.clone(),
        cfg.utc_offset_minutes,
    );
    match &cfg.observer {
        Some(oc) => ops::start_drift(ops::DriftCheck {
            observer: std::sync::Arc::new(kh_vault::VaultClient::new(oc)?),
            store: store.clone(),
            http: http.clone(),
            alert_key: alert_key.clone(),
            seal: seal.clone(),
            allow_weak_vault: false,
            audit_file_in_vault: cfg.audit_file_in_vault.clone(),
        }),
        None => tracing::warn!(
            "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE is not set, so the vault's layout is never checked for drift"
        ),
    }
    match &cfg.audit_file {
        Some(path) => audit::start(audit::AuditMatch::new(
            path.clone(),
            lending.clone(),
            store.clone(),
            http.clone(),
            alert_key.clone(),
        )),
        None => tracing::warn!(
            "KEYHOLDER_VAULT_AUDIT_FILE is not set, so vault reads are never matched with approved loans"
        ),
    }
    match &cfg.snapshots {
        Some(sc) => ops::start_snapshots(
            std::sync::Arc::new(kh_vault::VaultClient::new(&sc.vault)?),
            sc,
            store.clone(),
            http,
            alert_key,
            seal.clone(),
        )?,
        None => tracing::warn!(
            "KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE and KEYHOLDER_SNAPSHOT_DIR are not set, so no vault snapshots are taken"
        ),
    }
    Ok(())
}

/// How long a stop waits for calls that are still open, such as an agent waiting for an answer. Docker kills a container
/// 10 seconds after it asked it to stop, and the last note and the database need some of that.
const DRAIN: std::time::Duration = std::time::Duration::from_secs(3);

/// Ctrl-C, or the SIGTERM that `docker stop` sends.
async fn asked_to_stop() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "SIGTERM can't be handled");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Opens the database, prepares the app and serves it until a shutdown signal.
///
/// With a vault but no tokens yet, it first serves the setup wizard's vault step; once that writes the tokens, it
/// reads its settings again and restarts in place, on the same address and database.
pub async fn serve(cfg: config::Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let store = db::open(&cfg.database_path()).await?;
    tokio::select! {
        r = serve_on(cfg.clone(), store.clone()) => r,
        e = db_file::replaced(&cfg, &store) => Err(e),
    }
}

async fn serve_on(cfg: config::Config, store: events::Store) -> anyhow::Result<()> {
    if !auth::people::owner_exists(store.pool()).await? {
        tracing::warn!(
            "Keyholder has no owner yet. Run `keyholder setup-code` inside the container to get a one-time \
             setup code, then open {} in a browser.",
            cfg.origin_str()
        );
    }
    let purge = store.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            tick.tick().await;
            if let Err(e) = auth::people::purge_expired(purge.pool()).await {
                tracing::warn!(error = %e, "could not purge expired sessions");
            }
        }
    });
    let stop = std::sync::Arc::new(tokio::sync::Notify::new());
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            asked_to_stop().await;
            // One waiter at a time; a stop that lands between two serves is kept for the next one.
            stop.notify_one();
        });
    }
    let bind = cfg.bind;
    // Bound once: the setup-mode serve and the full serve take turns on the same socket.
    let listener = std::net::TcpListener::bind(bind)?;
    listener.set_nonblocking(true)?;
    tracing::info!(address = %bind, "listening");
    let mut cfg = cfg;
    while let Some(vs) = cfg.vault_setup.clone() {
        tracing::warn!(
            secrets = %vs.secrets_dir.display(),
            "Keyholder has no vault token yet: the setup wizard will initialise and lay out the vault"
        );
        let reload = std::sync::Arc::new(tokio::sync::Notify::new());
        let setup = std::sync::Arc::new(setup::vault::VaultSetup::new(vs, reload.clone())?);
        let app = web::App::for_vault_setup(cfg, store.clone(), setup)?;
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (stop2, stopped2) = (stop.clone(), stopped.clone());
        axum::serve(
            tokio::net::TcpListener::from_std(listener.try_clone()?)?,
            web::router(app).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            tokio::select! {
                () = stop2.notified() => stopped2.store(true, std::sync::atomic::Ordering::SeqCst),
                () = reload.notified() => {}
            }
        })
        .await?;
        if stopped.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(());
        }
        cfg = config::Config::from_env()?;
    }
    let Some(built) = lending::connect(&cfg, &store).await? else {
        anyhow::bail!(
            "Keyholder needs a vault: set KEYHOLDER_VAULT_ADDR and KEYHOLDER_VAULT_TOKEN_FILE or KEYHOLDER_SECRETS_DIR \
             (and KEYHOLDER_VAULT_CA_FILE for https)"
        );
    };
    // The log is checked before anything is lent.
    let mut anchoring = anchor::Anchoring::new(
        cfg.anchor.as_ref(),
        store.clone(),
        alerts::http_client()?,
        cfg.alert_key()?.map(std::sync::Arc::new),
    )?;
    if cfg.anchor.is_none() {
        tracing::warn!(
            "KEYHOLDER_ANCHOR_URL is not set, so the event log has no copy outside this machine"
        );
    }
    // Before anything is served: an older copy may still trust what was taken away since.
    let mut noting = restored::Noting::new(
        built.vault.clone(),
        store.clone(),
        alerts::http_client()?,
        cfg.alert_key()?.map(std::sync::Arc::new),
    );
    noting.begin().await?;
    anchoring.check().await?;
    let noting = restored::start(noting);
    anchor::start(anchoring);
    pauses::start(
        pauses::Pauses::new(
            store.clone(),
            cfg.alert_key()?.map(std::sync::Arc::new),
            alerts::http_client()?,
        )
        .await?,
    );
    asks::start(
        asks::Asks::new(
            store.clone(),
            cfg.alert_key()?.map(std::sync::Arc::new),
            alerts::http_client()?,
            cfg.origin_str().to_owned(),
        )
        .await?,
    );
    start_ops(&cfg, &store, &built.seal, &built.lending)?;
    let app = web::App::with_vault(
        cfg,
        store,
        Some(built.lending),
        Some(built.seal),
        Some(built.vault),
    )?;
    match &app.cfg.broker {
        Some(b) => desk::start(app.clone(), b)?,
        None => tracing::warn!(
            "KEYHOLDER_BROKER_ORIGIN is not set, so there is no broker and agents cannot use what they are lent"
        ),
    }
    root::watch(app.clone());
    watch::start(app.clone());
    if let Some(w) = &app.cfg.watcher {
        watch::desk::start(app.clone(), w)?;
    }
    let db = app.store.clone();
    let (stopping, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = axum::serve(
        tokio::net::TcpListener::from_std(listener)?,
        web::router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        stop.notified().await;
        let _ = stopping.send(());
    });
    tokio::select! {
        r = served => r?,
        () = async {
            // An error means that `served` ended by itself, which the other branch sees.
            if stopped.await.is_err() {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(DRAIN).await;
        } => {}
    }
    // A copy made while Keyholder is stopped is then as new as the vault's note, and is one file.
    noting.last().await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), db.pool().close()).await;
    Ok(())
}
