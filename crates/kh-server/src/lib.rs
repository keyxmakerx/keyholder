//! The Keyholder server: web UI, setup wizard, passkeys and recovery commands.
//!
//! Spec: sections 4.1 and 6.2. Threat model: `docs/threat-model.md`.

pub mod alerts;
pub mod api;
pub mod auth;
pub mod config;
pub mod db;
pub mod events;
pub mod home;
pub mod lending;
pub mod ops;
pub mod recovery;
pub mod reset;
pub mod screens;
pub mod seal;
pub mod sealed;
pub mod setup;
pub mod util;
pub mod web;

use std::net::SocketAddr;

/// Starts the drift check and scheduled snapshots, where their tokens are configured.
fn start_ops(
    cfg: &config::Config,
    store: &events::Store,
    seal: &tokio::sync::watch::Receiver<kh_vault::health::SealState>,
) -> anyhow::Result<()> {
    let http = alerts::http_client()?;
    let alert_key = cfg.alert_key()?.map(std::sync::Arc::new);
    match &cfg.observer {
        Some(oc) => ops::start_drift(ops::DriftCheck {
            observer: std::sync::Arc::new(kh_vault::VaultClient::new(oc)?),
            store: store.clone(),
            http: http.clone(),
            alert_key: alert_key.clone(),
            seal: seal.clone(),
            allow_weak_vault: false,
        }),
        None => tracing::warn!(
            "KEYHOLDER_VAULT_OBSERVER_TOKEN_FILE is not set, so the vault's layout is never checked for drift"
        ),
    }
    match &cfg.snapshots {
        Some(sc) => ops::start_snapshots(
            std::sync::Arc::new(kh_vault::VaultClient::new(&sc.vault)?),
            sc,
            store.clone(),
            http,
            alert_key,
        )?,
        None => tracing::warn!(
            "KEYHOLDER_VAULT_SNAPSHOT_TOKEN_FILE and KEYHOLDER_SNAPSHOT_DIR are not set, so no vault snapshots are taken"
        ),
    }
    Ok(())
}

/// Opens the database, prepares the app and serves it until a shutdown signal.
pub async fn serve(cfg: config::Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let store = db::open(&cfg.database_path()).await?;
    if !auth::people::owner_exists(store.pool()).await? {
        tracing::warn!(
            "Keyholder has no owner yet. Run `keyholder setup-code` inside the container to get a one-time \
             setup code, then open {} in a browser.",
            cfg.origin_str()
        );
    }
    let bind = cfg.bind;
    let Some(built) = lending::connect(&cfg, &store).await? else {
        anyhow::bail!(
            "Keyholder needs a vault: set KEYHOLDER_VAULT_ADDR and KEYHOLDER_VAULT_TOKEN_FILE \
             (and KEYHOLDER_VAULT_CA_FILE for https)"
        );
    };
    start_ops(&cfg, &store, &built.seal)?;
    let app = web::App::with_vault(
        cfg,
        store,
        Some(built.lending),
        Some(built.seal),
        Some(built.vault),
    )?;
    let purge = app.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            tick.tick().await;
            if let Err(e) = auth::people::purge_expired(purge.store.pool()).await {
                tracing::warn!(error = %e, "could not purge expired sessions");
            }
        }
    });
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(address = %bind, "listening");
    axum::serve(
        listener,
        web::router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;
    Ok(())
}
