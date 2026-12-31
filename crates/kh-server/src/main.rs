//! `keyholder`: the server, and the commands an owner runs inside the container.
//!
//! The commands print to the terminal that ran them, not to the log. Nothing here ever prints a key, a token
//! or a recovery code that already exists.

#![allow(clippy::print_stdout)]

use std::io::{BufRead as _, Write as _};

use clap::{Parser, Subcommand};
use serde_json::json;

use kh_server::auth::people;
use kh_server::config::Config;
use kh_server::db::{self, settings};
use kh_server::events::{Actor, ev};
use kh_server::{alerts, anchor, recovery, restored, screens, setup};

#[derive(Parser)]
#[command(
    name = "keyholder",
    version,
    about = "Lend AI agents credentials, with a passkey tap."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (the default).
    Serve,
    /// Print a one-time setup code, good for 15 minutes, to start the setup wizard.
    SetupCode,
    /// Get back in after losing every passkey. Asks for the recovery code and prints a single-use link.
    Recover {
        /// The person to recover, by name or id. Needed only when there is more than one person.
        #[arg(long)]
        person: Option<String>,
    },
    /// Stop asking for a PIN or fingerprint on every passkey tap, for authenticators that cannot do it.
    NoPin {
        /// Turn the requirement back on.
        #[arg(long)]
        restore: bool,
    },
    /// Walk the event chain, compare it with the outside copy if there is one, and re-verify every signed step-up.
    Verify,
    /// Keep an outside copy of another machine's Keyholder log: its event hashes, never its events. Run this on a
    /// machine and account that Keyholder does not share.
    AnchorLog {
        /// The address to listen on. Only Keyholder needs to reach it.
        #[arg(long, default_value = "0.0.0.0:8099")]
        bind: std::net::SocketAddr,
        /// The folder to keep anchors in.
        #[arg(long, default_value = "/data")]
        dir: std::path::PathBuf,
        /// The key shared with Keyholder: 64 hex digits, from `openssl rand -hex 32`.
        #[arg(long, env = "KEYHOLDER_ANCHOR_KEY_FILE")]
        key_file: std::path::PathBuf,
    },
    /// Start over when every passkey and the recovery sheet are lost. Takes back every loan, pauses every
    /// identity, removes every person, passkey and recovery code, and prints a fresh setup code.
    ResetOwner,
    /// Run this after you put a backup of Keyholder's database back. It ends every AI token and loan, pauses every AI,
    /// signs everyone out, and lists the passkeys and machines for you to check.
    Restored,
}

fn main() -> anyhow::Result<()> {
    kh_core::quiet::no_dumps()?;
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run(cli))
}

fn init_logging() {
    // JSON lines on stdout, for the log stack.
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,sqlx=warn".into()),
        )
        .with_writer(std::io::stdout)
        .init();
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let command = cli.command.unwrap_or(Command::Serve);
    // Runs without any of Keyholder's own settings: it is on another machine.
    if let Command::AnchorLog {
        bind,
        dir,
        key_file,
    } = &command
    {
        init_logging();
        return kh_server::anchor_log::serve(*bind, dir, key_file).await;
    }
    let cfg = Config::from_env()?;
    match command {
        Command::AnchorLog { .. } => Ok(()),
        Command::Serve => {
            init_logging();
            kh_server::serve(cfg).await
        }
        Command::SetupCode => setup_code(&cfg).await,
        Command::Recover { person } => recover(&cfg, person).await,
        Command::NoPin { restore } => no_pin(&cfg, restore).await,
        Command::Verify => verify(&cfg).await,
        Command::ResetOwner => reset_owner(&cfg).await,
        Command::Restored => restored(&cfg).await,
    }
}

async fn open(cfg: &Config) -> anyhow::Result<kh_server::events::Store> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    db::open(&cfg.database_path()).await
}

async fn setup_code(cfg: &Config) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    let code = setup::issue_code(store.pool()).await?;
    store
        .append_event(ev("setup.code_issued", Actor::System, None, json!({})))
        .await?;
    println!("Setup code: {code}");
    println!(
        "It works once and expires in 15 minutes. Open {} and enter it.",
        cfg.origin_str()
    );
    Ok(())
}

fn prompt(question: &str) -> anyhow::Result<String> {
    print!("{question}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

async fn alert(cfg: &Config, store: &kh_server::events::Store, title: &str, message: &str) {
    let key = match cfg.alert_key() {
        Ok(k) => k,
        Err(e) => {
            println!("Could not read the vault token to open alert channels: {e}");
            None
        }
    };
    match alerts::http_client() {
        Ok(http) => {
            let (ok, failed) = alerts::notify_all(
                store.pool(),
                key.as_ref(),
                &http,
                alerts::Weight::Important,
                title,
                message,
            )
            .await;
            println!(
                "Alert sent to {ok} channel(s){}.",
                if failed > 0 {
                    format!(", {failed} failed")
                } else {
                    String::new()
                }
            );
        }
        Err(e) => println!("Could not send alerts: {e}"),
    }
}

async fn recover(cfg: &Config, who: Option<String>) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    // The code on an old sheet may work again in an older copy.
    if restored::state(&store).await?.behind_at.is_some() {
        anyhow::bail!(
            "This is an older copy of Keyholder's database. Run keyholder restored first."
        );
    }
    let all = people::all(store.pool()).await?;
    let person = match (&who, all.as_slice()) {
        (_, []) => anyhow::bail!("Nobody has been set up yet. Use keyholder setup-code instead."),
        (None, [only]) => only.clone(),
        (None, _) => {
            anyhow::bail!("There is more than one person. Pass --person with a name or id.")
        }
        (Some(w), list) => list
            .iter()
            .find(|p| p.id.to_string() == *w || p.display_name == *w)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("No person called {w}."))?,
    };
    // The recovery code is read from the terminal, never from the command line, so it stays out of shell history.
    let typed = prompt("Recovery code from the recovery sheet: ")?;
    if !recovery::use_code(store.pool(), &typed).await? {
        store
            .append_event(ev(
                "recovery.refused",
                Actor::Recovery,
                Some(person.id.to_string()),
                json!({ "reason": "wrong recovery code" }),
            ))
            .await?;
        alert(
            cfg,
            &store,
            "Keyholder: recovery refused",
            "Someone ran keyholder recover with a wrong recovery code.",
        )
        .await;
        anyhow::bail!("That recovery code is wrong or was already used.");
    }
    let mut tx = store.begin_write().await?;
    let token = recovery::issue_link(tx.conn(), &person.id).await?;
    tx.append_event(ev(
        "recovery.used",
        Actor::Recovery,
        Some(person.id.to_string()),
        json!({ "link_minutes": recovery::LINK_TTL.whole_minutes() }),
    ))
    .await?;
    tx.commit().await?;
    alert(
        cfg,
        &store,
        "Keyholder: recovery started",
        &format!(
            "A recovery link was issued for {}. If this was not you, shut Keyholder down now.",
            person.display_name
        ),
    )
    .await;
    println!(
        "Open this link within 15 minutes to add a new passkey for {}:",
        person.display_name
    );
    println!("{}/recover/{token}", cfg.origin_str());
    println!("The recovery code is now used up. Make a new one in Settings afterwards.");
    Ok(())
}

async fn no_pin(cfg: &Config, restore: bool) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    let (value, kind, title, msg) = if restore {
        (
            "true",
            "auth.pin_required",
            "Keyholder: PIN required again",
            "Every passkey tap needs a PIN or fingerprint again.",
        )
    } else {
        let answer = prompt(
            "Passkey taps will no longer need a PIN or fingerprint. Anyone holding your authenticator could approve.\nType no-pin to confirm: ",
        )?;
        if answer != "no-pin" {
            anyhow::bail!("Not changed.");
        }
        (
            "false",
            "auth.pin_not_required",
            "Keyholder: PIN no longer required",
            "keyholder no-pin was run: passkey taps no longer need a PIN or fingerprint.",
        )
    };
    let mut tx = store.begin_write().await?;
    settings::set(tx.conn(), settings::REQUIRE_UV, value).await?;
    tx.append_event(ev(kind, Actor::Recovery, None, json!({})))
        .await?;
    tx.commit().await?;
    alert(cfg, &store, title, msg).await;
    println!("{msg}");
    Ok(())
}

async fn reset_owner(cfg: &Config) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    println!("This removes every person, passkey, session and recovery code.");
    println!(
        "Every loan is taken back, every pending request expires and every AI identity is paused."
    );
    println!(
        "Alert channels and the event history are kept. Setup starts again from a new setup code."
    );
    let answer = prompt("Type reset-owner to confirm: ")?;
    if answer != "reset-owner" {
        anyhow::bail!("Nothing was changed.");
    }
    let lending = kh_server::lending::build(cfg, &store)?;
    let s =
        kh_server::reset::reset_owner(&store, lending.as_ref().map(|b| b.lending.as_ref())).await?;
    alert(
        cfg,
        &store,
        "Keyholder: owner reset",
        &format!(
            "keyholder reset-owner was run on the host. {} loan(s) taken back, {} identity(ies) paused, \
             {} person(s) removed. If this was not you, the host is compromised: shut Keyholder down now.",
            s.loans_ended, s.identities_paused, s.people_removed
        ),
    )
    .await;
    println!(
        "Done: {} loan(s) ended, {} request(s) expired, {} identity(ies) paused, {} person(s) and {} passkey(s) removed.",
        s.loans_ended,
        s.requests_expired,
        s.identities_paused,
        s.people_removed,
        s.passkeys_removed
    );
    match s.shutdown {
        Some(d) => {
            println!(
                "Lending is shut down: {} token(s) revoked at the vault, the vault {}.",
                d.revoked,
                if d.sealed {
                    "is sealed"
                } else {
                    "could not be sealed: seal it by hand"
                }
            );
            if (d.revoked as usize) < s.loans_ended {
                println!(
                    "The other tokens are queued and revoked once the vault answers; lending stays halted until then."
                );
            }
            println!("After setup, unseal the vault and reopen lending from the web UI.");
        }
        None if s.loans_ended > 0 => println!(
            "No vault is configured, so loans ended in Keyholder's records only. Revoke their tokens in the vault by hand."
        ),
        None => {}
    }
    let code = setup::issue_code(store.pool()).await?;
    store
        .append_event(ev("setup.code_issued", Actor::Recovery, None, json!({})))
        .await?;
    println!("Setup code: {code}");
    println!(
        "It works once and expires in 15 minutes. Open {} and enter it.",
        cfg.origin_str()
    );
    println!("AI identities stay paused until an owner resumes them.");
    Ok(())
}

async fn restored(cfg: &Config) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    let Some(vc) = &cfg.vault else {
        anyhow::bail!(
            "Keyholder has no vault set, so there is nothing to compare its database with."
        );
    };
    let vault = kh_vault::VaultClient::new(vc)?;
    let known = restored::known(&store, &vault).await?;
    println!("Run this after you put a backup of Keyholder's database back.");
    match (&restored::state(&store).await?.finding, &known) {
        (Some(what), _) => println!("{what}"),
        (None, Some(m)) => match restored::differs(&store, m).await? {
            Some(what) => println!("{what}"),
            None => println!(
                "The vault does not know of anything newer than this database. That is also so if the vault was put back \
                 with it."
            ),
        },
        (None, None) => println!("The vault has no note of an earlier database."),
    }
    println!(
        "It ends every AI token and loan, pauses every AI identity and signs everyone out. Keys, limits and the event \
         history stay as they are in this copy."
    );
    let keys = restored::trusted(&store).await?;
    println!();
    let remove = if keys.is_empty() {
        println!("This copy has no passkeys.");
        Vec::new()
    } else {
        println!(
            "These passkeys can log in and approve in this copy, also ones you removed after it was made:"
        );
        for (i, k) in keys.iter().enumerate() {
            println!(
                "  {}. {}, {}, added {}",
                i + 1,
                k.person,
                k.nickname,
                k.created_at
            );
        }
        let typed = prompt("Numbers of the passkeys to remove, or Enter to keep them all: ")?;
        restored::picked(&typed, &keys)
            .ok_or_else(|| anyhow::anyhow!("Type numbers from the list. Nothing was changed."))?
    };
    let machines = restored::machines(&store).await?;
    println!();
    let gone = if machines.is_empty() {
        println!("This copy has no machines.");
        Vec::new()
    } else {
        println!(
            "These machines can ask for access in this copy, also ones you removed after it was made:"
        );
        let day = |ms| screens::fmt::date(ms, cfg.utc_offset_minutes);
        for (i, m) in machines.iter().enumerate() {
            let seen = m
                .last_seen_at
                .map_or_else(|| "never".into(), |ms| format!("on {}", day(ms)));
            println!(
                "  {}. {}, added on {}, last seen {seen}",
                i + 1,
                m.name,
                day(m.enrolled_at)
            );
        }
        let typed = prompt("Numbers of the machines to remove, or Enter to keep them all: ")?;
        restored::picked(&typed, &machines)
            .ok_or_else(|| anyhow::anyhow!("Type numbers from the list. Nothing was changed."))?
    };
    if prompt("Type restored to confirm: ")? != "restored" {
        anyhow::bail!("Nothing was changed.");
    }
    let s = restored::restore(&store, known.as_ref(), &remove, &gone).await?;
    let files = kh_vault::tokenfile::TokenFiles::open(
        cfg.data_dir.join("loan-tokens"),
        vault.token_file_key(),
    )?;
    for l in &s.loans {
        if let Err(e) = files.delete(*l) {
            println!("Could not delete the token file of loan {l}: {e}");
        }
    }
    alert(
        cfg,
        &store,
        "Keyholder: running on a restored database",
        &format!(
            "keyholder restored was run. {} AI token(s) ended, {} identity(ies) paused, {} loan(s) taken back, {} \
             passkey(s) and {} machine(s) removed. If this was not you, shut Keyholder down now. {}",
            s.tokens,
            s.identities,
            s.loans.len(),
            s.passkeys,
            s.machines,
            restored::machines_text(&store).await?
        ),
    )
    .await;
    println!(
        "Done: {} AI token(s) ended, {} identity(ies) paused, {} loan(s) and {} request(s) ended, {} browser(s) signed \
         out, {} passkey(s) and {} machine(s) removed.",
        s.tokens,
        s.identities,
        s.loans.len(),
        s.requests,
        s.sessions,
        s.passkeys,
        s.machines
    );
    if s.codes > 0 {
        println!(
            "The recovery code in this copy was used or replaced since, so it no longer works. Make a new one in Settings."
        );
    } else {
        println!(
            "If you used or replaced your recovery code after the backup was made, make a new one in Settings now."
        );
    }
    if !settings::require_uv(store.pool()).await? {
        println!(
            "In this copy, passkey taps need no PIN or fingerprint. Turn that back on with keyholder no-pin --restore."
        );
    }
    println!("Then log in at {} and:", cfg.origin_str());
    println!(
        "  - look through each AI's limits, the machines' rules and where each key may be sent: changes after the backup are gone;"
    );
    println!("  - give each AI a new token, and resume it.");
    Ok(())
}

async fn verify(cfg: &Config) -> anyhow::Result<()> {
    let store = open(cfg).await?;
    let outside = match &cfg.anchor {
        None => {
            println!(
                "No outside copy is set (KEYHOLDER_ANCHOR_URL), so events cut off the end can't be found."
            );
            Vec::new()
        }
        Some(a) => anchor::Client::new(a, alerts::http_client()?)?
            .fetch()
            .await
            .map_err(|e| e.context("the outside copy of the log did not answer"))?,
    };
    match anchor::compare(&store, &outside).await? {
        Ok(head) => println!(
            "Event chain: {} events, all links intact, {} outside anchor(s). Head hash {}",
            head.seq,
            outside.len(),
            head.hash
        ),
        Err(m) => anyhow::bail!("Event chain did not verify: {}", m.what),
    }
    for r in outside.iter().filter(|r| r.from.is_some()) {
        println!(
            "The outside copy was told at event {} that it differs from this log after event {}.",
            r.seq,
            r.from.unwrap_or(0)
        );
    }
    let passkeys = kh_server::auth::passkey::Passkeys::new(cfg.rp_id(), cfg.origin.clone());
    type Row = (String, String, String, Vec<u8>, Vec<u8>, String, bool);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, credential_json, terms_text, terms_hash, nonce, assertion_json, uv_required FROM step_up_proofs ORDER BY created_at",
    )
    .fetch_all(store.pool())
    .await?;
    let mut bad = 0;
    for (id, cred, terms_text, terms_hash, nonce, assertion, uv_required) in &rows {
        let result = match (
            serde_json::from_str(cred),
            <[u8; 32]>::try_from(nonce.as_slice()),
        ) {
            (Ok(cred), Ok(nonce)) => kh_server::auth::stepup::verify_proof(
                &passkeys,
                terms_text,
                terms_hash,
                &nonce,
                assertion,
                &cred,
                *uv_required,
            ),
            _ => Err(kh_server::auth::stepup::ProofError::Parse),
        };
        if let Err(e) = result {
            println!("Step-up {id}: {e}");
            bad += 1;
        }
    }
    println!("Step-ups: {} checked, {bad} failed.", rows.len());
    if bad > 0 {
        anyhow::bail!("Some step-up proofs did not verify.");
    }
    Ok(())
}
