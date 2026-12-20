//! `kh`, the client that AI agents use to ask for and use keys.
//!
//! There is no command that prints a value, and there must never be one
//! (spec 4.4). Values go to a command's environment (`kh run`) or to a new
//! 0600 file (`kh get --to-file`).

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use kh_cli::api::{Api, KeyRequest, NewKeyRequest, RequestBrief};
use kh_cli::config::{Settings, Sources};
use kh_cli::getfile::GetArgs;
use kh_cli::run::{RunArgs, check_text};
use kh_cli::wait::Waited;
use kh_cli::{Error, duration, output};
use kh_core::text::TextField;
use kh_core::{KeyKind, LoanId, RequestId, RequestState};
use serde_json::Value;

#[derive(Parser, Debug)]
#[command(
    name = "kh",
    version,
    about = "Ask Keyholder for a key, wait for a person to approve, and use it without seeing it.",
    after_help = "No kh command prints a value. Use `kh run` to put it in a command's environment, \
                  or `kh get --to-file` to write it to a new file with mode 0600."
)]
struct Cli {
    /// Keyholder's address, such as https://keyholder.lan.
    #[arg(long, env = "KH_URL", global = true, hide_env_values = true)]
    server: Option<String>,
    /// The file holding this agent's kh_ token (mode 0600).
    #[arg(long, env = "KH_TOKEN_FILE", global = true)]
    token_file: Option<PathBuf>,
    /// A CA certificate file to trust instead of the public roots.
    #[arg(long, env = "KH_CA_FILE", global = true)]
    ca_file: Option<PathBuf>,
    /// Print one JSON object per result instead of sentences.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Show this identity, its ceiling, and whether it is paused.
    Whoami,
    /// Show open and recent requests and loans.
    Status,
    /// Ask for an existing key, or with --new for one that doesn't exist yet.
    Request(RequestCmd),
    /// Wait until a request is decided. Exit 0 if approved, 3 if not, 4 if still pending.
    Wait {
        /// The request id, r_….
        id: String,
        /// Give up after this long, such as 15m.
        #[arg(long, default_value = "30m")]
        timeout: String,
        #[arg(long, hide = true, default_value_t = 1000)]
        min_interval_ms: u64,
    },
    /// Cancel one of your pending requests.
    Cancel {
        /// The request id, r_….
        id: String,
    },
    /// Give a loan back early.
    Return {
        /// The loan id, l_….
        id: String,
    },
    /// Say that a loan's key did not work. This ends the loan; a person may then invite one retry.
    Report {
        /// The loan id, l_….
        loan: String,
        /// What went wrong, in at least 15 characters. Never put the value in it.
        #[arg(long)]
        note: String,
    },
    /// Spend one use: run a command with the value in its environment only.
    Run(RunCmd),
    /// Spend one use: write the value to a new file with mode 0600.
    Get(GetCmd),
}

#[derive(Args, Debug)]
struct RequestCmd {
    /// The key, by id (k_…) or name.
    #[arg(required_unless_present = "new", conflicts_with = "new")]
    key: Option<String>,
    /// Ask for a key that doesn't exist yet.
    #[arg(long, requires_all = ["service", "kind"])]
    new: bool,
    /// For --new: the service the key is for.
    #[arg(long, requires = "new")]
    service: Option<String>,
    /// For --new: password, login, api-key, token, ssh-key, certificate, env or text.
    #[arg(long, requires = "new")]
    kind: Option<String>,
    /// For --new: the access needed, such as "read-only".
    #[arg(long, requires = "new")]
    access: Option<String>,
    /// How long the loan should last, such as 2h.
    #[arg(long = "for", value_name = "DURATION")]
    duration: String,
    /// How many reads the loan should allow.
    #[arg(long)]
    uses: u32,
    /// Why, in at least 15 characters. Shown to the approver as your claim.
    #[arg(long)]
    why: String,
    /// Use the retry a person invited after a report: the id of the request whose loan did not work.
    #[arg(long, value_name = "REQUEST_ID", conflicts_with = "new")]
    retry_of: Option<String>,
    /// Wait for the decision, as `kh wait` does.
    #[arg(long)]
    wait: bool,
    /// With --wait: give up after this long.
    #[arg(long, default_value = "30m", requires = "wait")]
    timeout: String,
}

#[derive(Args, Debug)]
struct RunCmd {
    /// The key, by id (k_…) or name.
    key: String,
    /// Why this use is needed, in at least 15 characters.
    #[arg(long)]
    why: String,
    /// The environment variable for the value. A login gets NAME_USERNAME and
    /// NAME_PASSWORD; an env key sets its own variables.
    #[arg(long, default_value = kh_cli::envfile::DEFAULT_VAR)]
    env: String,
    /// Use this loan rather than the one that expires first.
    #[arg(long)]
    loan: Option<String>,
    /// The command to run, after --.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Args, Debug)]
struct GetCmd {
    /// The key, by id (k_…) or name.
    key: String,
    /// Why this use is needed, in at least 15 characters.
    #[arg(long)]
    why: String,
    /// The new file to write. It must not exist.
    #[arg(long, value_name = "PATH", required = true)]
    to_file: PathBuf,
    /// For a key with several fields, the one to write.
    #[arg(long)]
    field: Option<String>,
    /// Use this loan rather than the one that expires first.
    #[arg(long)]
    loan: Option<String>,
}

fn main() {
    let cli = Cli::parse();
    let code = match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            output::note(&format!("kh: {e}"));
            e.exit_code()
        }
    };
    std::process::exit(code);
}

fn connect(cli: &Cli) -> Result<Api, Error> {
    let settings = Settings::load(Sources {
        server: cli.server.clone(),
        token_file: cli.token_file.clone(),
        token: std::env::var("KH_TOKEN").ok(),
        ca_file: cli.ca_file.clone(),
    })?;
    Api::new(settings)
}

fn dispatch(cli: Cli) -> Result<i32, Error> {
    // Checks that need no server come first, so a bad argument costs nothing.
    match &cli.cmd {
        Cmd::Request(r) => {
            check_text(TextField::Reason, &r.why)?;
            if let Some(k) = &r.key {
                check_text(TextField::KeyRef, k)?;
            }
            if let Some(id) = &r.retry_of {
                parse_request_id(id)?;
            }
        }
        Cmd::Report { loan, note } => {
            parse_loan_id(loan)?;
            check_text(TextField::Reason, note)
                .map_err(|e| Error::Usage(e.to_string().replacen("the reason", "the note", 1)))?;
            if let Some(why) = kh_cli::secretlike::looks_secret(note) {
                return Err(Error::Usage(format!(
                    "the note looks like it holds a secret ({why}); describe what failed without the value"
                )));
            }
        }
        Cmd::Run(r) => check_text(TextField::Reason, &r.why)?,
        Cmd::Get(g) => check_text(TextField::Reason, &g.why)?,
        _ => {}
    }
    let api = connect(&cli)?;
    match &cli.cmd {
        Cmd::Whoami => {
            show_value(cli.json, &api.whoami()?);
            Ok(0)
        }
        Cmd::Status => {
            show_value(cli.json, &api.status()?);
            Ok(0)
        }
        Cmd::Request(r) => request(&api, cli.json, r),
        Cmd::Wait {
            id,
            timeout,
            min_interval_ms,
        } => wait(
            &api,
            cli.json,
            parse_request_id(id)?,
            timeout,
            Duration::from_millis(*min_interval_ms),
        ),
        Cmd::Cancel { id } => {
            let (brief, v) = api.cancel(parse_request_id(id)?)?;
            show_request(cli.json, &brief, &v);
            Ok(0)
        }
        Cmd::Report { loan, note } => {
            let v = api.report(parse_loan_id(loan)?, note)?;
            if cli.json {
                output::json(&v);
            } else {
                output::line(&format!(
                    "Loan {} is reported as not working and has ended. A person may invite one retry; \
                     then ask again with --retry-of and the loan's request id.",
                    output::clean(loan, 40)
                ));
            }
            Ok(0)
        }
        Cmd::Return { id } => {
            let v = api.give_back(parse_loan_id(id)?)?;
            if cli.json {
                output::json(&v);
            } else {
                let how = v
                    .get("revocation")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                output::line(&format!(
                    "Loan {} is given back; the vault token is {}.",
                    output::clean(id, 40),
                    output::clean(how, 20)
                ));
            }
            Ok(0)
        }
        Cmd::Run(r) => kh_cli::run::run(
            &api,
            &RunArgs {
                key: r.key.clone(),
                loan: r.loan.as_deref().map(parse_loan_id).transpose()?,
                why: r.why.clone(),
                env: r.env.clone(),
                argv: r.command.clone(),
            },
        ),
        Cmd::Get(g) => {
            kh_cli::getfile::get(
                &api,
                &GetArgs {
                    key: g.key.clone(),
                    loan: g.loan.as_deref().map(parse_loan_id).transpose()?,
                    why: g.why.clone(),
                    to_file: g.to_file.clone(),
                    field: g.field.clone(),
                },
            )?;
            Ok(0)
        }
    }
}

/// The shortest loan the API accepts (`Terms.duration_secs`).
const MIN_LOAN_SECS: u32 = 60;
/// The longest: the vault's loan role caps every token at 24 hours.
const MAX_LOAN_SECS: u32 = 86_400;

fn request(api: &Api, json: bool, r: &RequestCmd) -> Result<i32, Error> {
    let duration_secs = duration::parse_secs(&r.duration)?;
    if !(MIN_LOAN_SECS..=MAX_LOAN_SECS).contains(&duration_secs) {
        return Err(Error::Usage(
            "--for must be between 1m and 24h: the vault refuses a token shorter than a minute, \
             and caps every loan at a day"
                .into(),
        ));
    }
    if r.uses == 0 {
        return Err(Error::Usage("--uses must be at least 1".into()));
    }
    let (brief, v) = if r.new {
        let service = r.service.as_deref().unwrap_or_default();
        check_text(TextField::ServiceName, service)?;
        if let Some(a) = &r.access {
            check_text(TextField::AccessWanted, a)?;
        }
        let kind_text = r.kind.as_deref().unwrap_or_default().replace('-', "_");
        let kind = KeyKind::parse(&kind_text).ok_or_else(|| {
            Error::Usage(format!(
                "unknown kind '{}'; use password, login, api-key, token, ssh-key, certificate, env or text",
                output::clean(&kind_text, 30)
            ))
        })?;
        api.request_new(&NewKeyRequest {
            service,
            kind,
            access: r.access.as_deref(),
            duration_secs,
            uses: r.uses,
            reason: &r.why,
        })?
    } else {
        api.request_key(&KeyRequest {
            key: r.key.as_deref().unwrap_or_default(),
            duration_secs,
            uses: r.uses,
            reason: &r.why,
            retry_of: r
                .retry_of
                .as_deref()
                .map(parse_request_id)
                .transpose()?
                .map(|id| id.to_string()),
        })?
    };
    if r.wait && brief.state == RequestState::Pending {
        if !json {
            output::note(&format!(
                "kh: request {} is waiting for a person",
                output::clean(&brief.id, 40)
            ));
        }
        let id = parse_request_id(&brief.id)?;
        return wait(api, json, id, &r.timeout, Duration::from_secs(1));
    }
    show_request(json, &brief, &v);
    Ok(request_exit(&brief, false))
}

fn wait(api: &Api, json: bool, id: RequestId, timeout: &str, min: Duration) -> Result<i32, Error> {
    let timeout = Duration::from_secs(u64::from(duration::parse_secs(timeout)?));
    match kh_cli::wait::wait(api, id, timeout, min)? {
        Waited::Decided(b, v) => {
            show_request(json, &b, &v);
            Ok(request_exit(&b, false))
        }
        Waited::StillPending(b, v) => {
            show_request(json, &b, &v);
            Ok(request_exit(&b, true))
        }
    }
}

fn request_exit(b: &RequestBrief, waited_out: bool) -> i32 {
    match b.state {
        RequestState::Approved => 0,
        RequestState::Pending if waited_out => 4,
        RequestState::Pending => 0,
        _ => 3,
    }
}

fn show_request(json: bool, b: &RequestBrief, v: &Value) {
    if json {
        output::json(v);
        return;
    }
    let id = output::clean(&b.id, 40);
    let line = match b.state {
        RequestState::Pending => format!("Request {id} is waiting for a person. Run: kh wait {id}"),
        RequestState::Approved => match &b.loan {
            Some(l) => format!(
                "Request {id} was approved: loan {} with {} uses until {}.",
                output::clean(&l.id, 40),
                l.uses_left,
                output::clean(&l.expires_at, 40)
            ),
            None => format!("Request {id} was approved."),
        },
        RequestState::Refused => match &b.refusal {
            Some(r) => format!(
                "Request {id} was refused by the ceiling ({}): {}",
                output::clean(&r.rule, 40),
                output::clean(&r.message, 300)
            ),
            None => format!("Request {id} was refused by the ceiling."),
        },
        other => format!("Request {id} is {other}."),
    };
    output::line(&line);
    if let Some(note) = &b.decision_note {
        output::line(&format!("The approver wrote: {}", output::clean(note, 500)));
    }
}

fn show_value(json: bool, v: &Value) {
    if json {
        output::json(v);
    } else {
        let pretty = serde_json::to_string_pretty(v).unwrap_or_default();
        output::line(&output::clean_multiline(&pretty));
    }
}

fn parse_request_id(id: &str) -> Result<RequestId, Error> {
    RequestId::parse(id).map_err(|_| {
        Error::Usage(format!(
            "'{}' is not a request id (r_…)",
            output::clean(id, 40)
        ))
    })
}

fn parse_loan_id(id: &str) -> Result<LoanId, Error> {
    LoanId::parse(id).map_err(|_| {
        Error::Usage(format!(
            "'{}' is not a loan id (l_…)",
            output::clean(id, 40)
        ))
    })
}
