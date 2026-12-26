//! `keyholder-watcher`: carries what an AI did, in the stricter form, to the AI service that the owner connected.

use kh_watcher::claude_code::ClaudeCode;
use kh_watcher::config::Config;
use kh_watcher::desk::Desk;
use kh_watcher::keep::Keep;
use kh_watcher::measure;
use kh_watcher::run::Watcher;
use kh_watcher::service::Services;
use tokio::signal::unix::{SignalKind, signal};

fn main() -> anyhow::Result<()> {
    // The service's key is in memory.
    kh_core::quiet::no_dumps()?;
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cfg = Config::from_env()?;
    let claude = cfg
        .claude
        .map(|program| ClaudeCode::new(program, cfg.claude_dir));
    let services = Services::new(cfg.ca.as_deref())?.and_claude_code(claude);
    let keep = Keep::new(cfg.dir);
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None => {}
        Some("measure") => return measure::command(&args[1..], &services, keep.load()?).await,
        Some(_) => anyhow::bail!("Usage: keyholder-watcher [measure]"),
    }
    let watcher = Watcher::new(Desk::new(cfg.socket, cfg.server_uid), keep, services)?;
    let mut term = signal(SignalKind::terminate())?;
    tracing::info!("started");
    tokio::select! {
        () = watcher.run() => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    Ok(())
}
