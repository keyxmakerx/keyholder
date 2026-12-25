//! `keyholder-broker`: carries agents' requests to the services their loans are for.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kh_broker::config::Config;
use kh_broker::desk::Desk;
use kh_broker::forward::Forwarder;
use kh_broker::http::{Broker, router};
use kh_vault::LoanReader;
use tokio::signal::unix::{SignalKind, signal};

fn main() -> anyhow::Result<()> {
    // Values that agents must not see pass through here.
    kh_core::quiet::no_dumps()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve())
}

async fn serve() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stdout)
        .init();
    let cfg = Config::from_env()?;
    let reader = LoanReader::new(&cfg.vault, cfg.vault_ca.as_deref(), Duration::from_secs(10))
        .map_err(|e| anyhow::anyhow!("vault settings: {e}"))?;
    let broker = Broker::new(
        Desk::new(cfg.socket.clone(), cfg.server_uid),
        reader,
        Forwarder::new(),
        cfg.host_header(),
        cfg.never(),
    );
    let listener = tokio::net::TcpListener::bind(cfg.bind).await?;
    tracing::info!(address = %cfg.bind, "listening");
    axum::serve(
        listener,
        router(Arc::new(broker)).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        // Docker stops a container with SIGTERM.
        let mut term = match signal(SignalKind::terminate()) {
            Ok(t) => t,
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                return std::future::pending().await;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    })
    .await?;
    Ok(())
}
