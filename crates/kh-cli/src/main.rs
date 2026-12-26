//! `kh`, the client that AI agents use to ask for and use keys.
//!
//! No `kh` command receives a stored value, and none ever will: Keyholder never
//! hands a stored secret to an agent. `kh` asks for loans, waits for a person,
//! sends requests through Keyholder's broker, which adds the key, and gives
//! loans back.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use kh_cli::api::{Api, KeyRequest, NewKeyRequest, RequestBrief};
use kh_cli::config::{Settings, Sources};
use kh_cli::wait::Waited;
use kh_cli::{Error, broker, deliver, duration, folder, output, ssh, sudo, used, visit};
use kh_core::text::{TextField, validate};
use kh_core::{KeyKind, LoanId, RequestId, RequestState};
use serde_json::Value;

#[derive(Parser, Debug)]
#[command(
    name = "kh",
    version,
    about = "Ask Keyholder for a loan of a key, use it through the broker, and give it back.",
    after_help = "No kh command receives a stored value: Keyholder never hands one to an agent."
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
    /// Send one request on a loan. The broker adds the key. Exit 22 if the service answers 400 or more.
    Send(SendCmd),
    /// Run git on a loan: addresses on the loan's hosts go through the broker, which adds the key.
    #[command(after_help = "Example: kh git l_… clone https://git.example/me/app.git")]
    Git {
        /// The loan id, l_….
        loan: String,
        /// What to run, such as clone https://git.example/me/app.git.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<OsString>,
    },
    /// Print the broker address for a service's address, for other tools. They send your kh_ token as a bearer
    /// token, or as the password of basic auth.
    Url {
        /// The loan id, l_….
        loan: String,
        /// The service's address, https://….
        url: String,
    },
    /// Answer git as a credential helper, for the broker's address only. `kh git` sets this up.
    GitCredential {
        /// What git asks: get, store or erase.
        action: String,
    },
    /// Ask to run something as root on this machine: one of the owner's tasks, or with --once an exact command.
    /// The owner approves each run. You get its exit code, never its output.
    #[command(after_help = "Examples:\n  \
        kh sudo restart-site unit=nginx.service --why 'The new site config is in place'\n  \
        kh sudo --once --file conf=./app.conf --why '…' -- /usr/bin/install -m 644 {conf} /etc/app/app.conf\n\n\
        Exit codes: the command's own if it ran. 120 refused, 121 declined, 122 not approved in time, 123 the\n\
        helper or Keyholder failed (nothing ran in any of these), 124 it ran but was ended, or its result isn't\n\
        known. With --json, one object on standard output says which it was.")]
    Sudo(SudoCmd),
    /// Ask for a folder on this machine for some time.
    ///
    /// The owner approves each one. Files that look like secrets are left out, and the folder closes by itself.
    #[command(
        args_conflicts_with_subcommands = true,
        after_help = "Examples:\n  \
        site=\"$(kh folder /srv/projects/site --write --for 2h --why 'Fix the broken links')\"\n  \
        (cd \"$site\" && make test)\n  \
        kh folder list\n  \
        kh folder done g_…\n\n\
        Programs that are still in the folder when it closes are ended, so don't stay there yourself.\n\n\
        Only the place where the folder is goes to standard output. Exit codes: 0 done, 120 refused, 121 declined,\n\
        122 not approved in time, 123 the helper or Keyholder failed, 124 the helper went away while it opened."
    )]
    Folder(FolderCmd),
    /// Have the value of a key put where a service on this machine finds it.
    ///
    /// The owner approves each one. You never see the value, only where the service finds it.
    #[command(
        args_conflicts_with_subcommands = true,
        after_help = "Examples:\n  \
        kh deliver list\n  \
        kh deliver db-password --why 'The site needs the new database password'\n\n\
        Only the place where the service finds the value goes to standard output. Exit codes: 0 done, 120 refused,\n\
        121 declined, 122 not approved in time, 123 the helper or Keyholder failed, 124 the helper went away while it\n\
        wrote."
    )]
    Deliver(DeliverCmd),
    /// Get into another machine for some time.
    ///
    /// The owner approves each visit. The connection goes to the machine itself, and at the end every program that you
    /// started there is ended.
    #[command(
        args_conflicts_with_subcommands = true,
        after_help = "Examples:\n  \
        kh ssh key                      # once: the owner puts it in the machine's rules\n  \
        kh ssh web --for 30m --why 'Find out why the site is slow' -- uptime\n  \
        kh ssh web -- 'df -h | head'    # again, in the visit that is open\n  \
        kh ssh list\n  \
        kh ssh done s_…\n\n\
        The words after -- are joined and read by the shell there, as with ssh. With --json, nothing is run: the answer\n\
        names the settings file (ssh_config) and the host (ssh_host) for ssh -F, scp -F and the like.\n\n\
        Exit codes: those of ssh, or, if it was never started: 120 refused, 121 declined, 122 not approved in time,\n\
        123 the machine or Keyholder failed, 124 it was over already."
    )]
    Ssh(SshCmd),
    /// Give a loan back early.
    Return {
        /// The loan id, l_….
        id: String,
    },
    /// Say in one to three very short points what you used an access for, once it is over.
    ///
    /// Nobody makes you, but the owner would like to know. They see it as your claim, beside what was recorded.
    #[command(
        after_help = "Example: kh used l_… 'Pushed release tag v0.4.1' 'Checked the build status'"
    )]
    Used {
        /// The id of the loan, folder, visit or root run: l_…, g_…, s_… or x_….
        id: String,
        /// The points, each at most 80 characters. Never put a value in them.
        #[arg(required = true, num_args = 1..=3, value_name = "POINT")]
        points: Vec<String>,
    },
    /// Say that a loan's key did not work. This ends the loan; a person may then invite one retry.
    Report {
        /// The loan id, l_….
        loan: String,
        /// What went wrong, in at least 15 characters. Never put the value in it.
        #[arg(long)]
        note: String,
    },
}

#[derive(Args, Debug)]
struct SendCmd {
    /// The loan id, l_….
    loan: String,
    /// The method, such as GET.
    method: String,
    /// The service's address, https://….
    url: String,
    /// A header to send, as 'Name: value'. May be repeated.
    #[arg(short = 'H', long = "header", value_name = "HEADER")]
    headers: Vec<String>,
    /// The body.
    #[arg(short = 'd', long)]
    data: Option<String>,
    /// Send this file as the body, or - for standard input.
    #[arg(long, value_name = "FILE", conflicts_with = "data")]
    data_file: Option<PathBuf>,
    /// Also show the answer's headers, on standard error.
    #[arg(short = 'i', long)]
    include: bool,
}

#[derive(Args, Debug)]
struct SudoCmd {
    /// The task's name and its inputs as name=value. With --once: -- and then the program's whole path and its
    /// arguments, where {name} stands for a file given with --file.
    #[arg(required = true, value_name = "TASK")]
    words: Vec<String>,
    /// Ask for one exact command. Only if the owner allows this identity to.
    #[arg(long)]
    once: bool,
    /// An input file, as name=path. The owner sees all of it, and the command gets a copy. May be repeated.
    #[arg(long = "file", value_name = "NAME=PATH")]
    files: Vec<String>,
    /// Why, in at least 15 characters. Shown to the owner as your claim.
    #[arg(long)]
    why: String,
    #[arg(long, hide = true)]
    socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct FolderCmd {
    #[command(subcommand)]
    what: Option<FolderWhat>,
    #[command(flatten)]
    ask: Option<FolderAsk>,
    #[arg(long, hide = true, global = true)]
    socket: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DeliverCmd {
    #[command(subcommand)]
    what: Option<DeliverWhat>,
    /// The name of the delivery, as `kh deliver list` shows it.
    name: Option<String>,
    /// Why, in at least 15 characters. Shown to the owner as your claim.
    #[arg(long, requires = "name")]
    why: Option<String>,
    #[arg(long, hide = true, global = true)]
    socket: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum DeliverWhat {
    /// Show what this account may ask for, and what is delivered.
    List,
}

#[derive(Subcommand, Debug)]
enum FolderWhat {
    /// Show the folders that this account has now.
    List,
    /// Give a folder back early.
    Done {
        /// The loan id, g_….
        id: String,
    },
}

#[derive(Args, Debug)]
struct SshCmd {
    #[command(subcommand)]
    what: Option<SshWhat>,
    #[command(flatten)]
    ask: Option<SshAsk>,
}

#[derive(Args, Debug)]
struct SshAsk {
    /// The machine's name in Keyholder.
    machine: String,
    /// The account there. Needed only if the owner's rules name several for you.
    #[arg(long)]
    account: Option<String>,
    /// The machine's address, if its name doesn't lead there. It is remembered.
    #[arg(long, value_name = "ADDRESS")]
    at: Option<String>,
    /// For how long, such as 30m or 2h. Not needed while a visit is open.
    #[arg(long = "for", value_name = "TIME", requires = "why")]
    time: Option<String>,
    /// Why, in at least 15 characters. Shown to the owner as your claim.
    #[arg(long, requires = "time")]
    why: Option<String>,
    /// What to run there. Without it, you get a shell.
    #[arg(last = true)]
    command: Vec<String>,
}

#[derive(Subcommand, Debug)]
enum SshWhat {
    /// Show your visits that are open or waiting.
    List,
    /// End a visit early, or give up a request.
    Done {
        /// The visit's id, s_….
        id: String,
    },
    /// Show this AI's public key and its fingerprint, for the owner to put in a machine's rules.
    ///
    /// The first call makes the key pair. The private half stays on this machine.
    Key {
        /// Make another pair. The owner has to accept it on every machine again.
        #[arg(long)]
        new: bool,
    },
}

#[derive(Args, Debug)]
struct FolderAsk {
    /// The folder's whole real path.
    path: String,
    /// Ask to write to it too.
    #[arg(long)]
    write: bool,
    /// For how long, such as 30m or 2h.
    #[arg(long = "for", value_name = "TIME")]
    time: String,
    /// A file in it that looks like a secret and is needed all the same. May be repeated.
    #[arg(long = "include", value_name = "PATH")]
    include: Vec<String>,
    /// Why, in at least 15 characters. Shown to the owner as your claim.
    #[arg(long)]
    why: String,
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
    /// How many requests the loan should allow. One git clone or push is several.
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

/// Whether to ask what an access was for: an answer needs `kh`'s settings, which the helper's commands do without.
fn can_ask(cli: &Cli) -> bool {
    !cli.json && connect(cli).is_ok()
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
        Cmd::Used { id, points } => used::check(id, points)?,
        Cmd::Ssh(SshCmd { ask: Some(a), .. }) => {
            if let Some(why) = &a.why {
                check_text(TextField::Reason, why)?;
            }
            a.time.as_deref().map(duration::parse_secs).transpose()?;
        }
        // The helper on this machine takes this, not Keyholder, and it goes by the account. So no token is needed.
        Cmd::Sudo(s) => {
            check_text(TextField::Reason, &s.why)?;
            let ask = sudo::ask(&sudo::Asked {
                words: &s.words,
                once: s.once,
                files: &s.files,
                why: &s.why,
            })?;
            let (code, over) = sudo::run(&ask, s.socket.clone(), cli.json);
            if let Some(id) = over.filter(|_| can_ask(&cli)) {
                used::ask(&id);
            }
            return Ok(code);
        }
        Cmd::Deliver(d) => {
            let ask = match (&d.what, &d.name, &d.why) {
                (Some(DeliverWhat::List), ..) => deliver::list(),
                (None, Some(name), Some(why)) => {
                    check_text(TextField::Reason, why)?;
                    deliver::ask(name, why)
                }
                _ => {
                    return Err(Error::Usage(
                        "say which delivery and --why, or list".to_owned(),
                    ));
                }
            };
            return Ok(deliver::run(&ask, d.socket.clone(), cli.json));
        }
        Cmd::Folder(f) => {
            let ask = match (&f.what, &f.ask) {
                (Some(FolderWhat::List), _) => folder::list(),
                (Some(FolderWhat::Done { id }), _) => folder::done(id)?,
                (None, Some(a)) => {
                    check_text(TextField::Reason, &a.why)?;
                    folder::ask(&folder::Asked {
                        path: &a.path,
                        write: a.write,
                        secs: duration::parse_secs(&a.time)?,
                        include: &a.include,
                        why: &a.why,
                    })?
                }
                (None, None) => {
                    return Err(Error::Usage(
                        "say which folder, or list, or done".to_owned(),
                    ));
                }
            };
            let code = folder::run(&ask, f.socket.clone(), cli.json);
            if let (0, Some(FolderWhat::Done { id })) = (code, &f.what)
                && can_ask(&cli)
            {
                used::ask(id);
            }
            return Ok(code);
        }
        _ => {}
    }
    let api = connect(&cli)?;
    match &cli.cmd {
        Cmd::Sudo(_) | Cmd::Folder(_) | Cmd::Deliver(_) => Ok(0),
        Cmd::Whoami => {
            show_value(cli.json, &api.whoami()?);
            Ok(0)
        }
        Cmd::Ssh(SshCmd {
            what: Some(SshWhat::List),
            ..
        }) => visit::list(&api, cli.json),
        Cmd::Ssh(SshCmd {
            what: Some(SshWhat::Done { id }),
            ..
        }) => visit::done(&api, id, cli.json),
        Cmd::Ssh(SshCmd {
            what: None,
            ask: Some(a),
        }) => {
            let secs = a.time.as_deref().map(duration::parse_secs).transpose()?;
            let asked = visit::Asked {
                machine: &a.machine,
                account: a.account.as_deref(),
                at: a.at.as_deref(),
                terms: secs.zip(a.why.as_deref()),
                command: &a.command,
            };
            visit::run(&api, &asked, cli.json)
        }
        Cmd::Ssh(SshCmd { what: None, .. }) => Err(Error::Usage(
            "say which machine, or key, list or done".to_owned(),
        )),
        Cmd::Ssh(SshCmd {
            what: Some(SshWhat::Key { new }),
            ..
        }) => {
            let key = ssh::key(&api, *new)?;
            let (line, print) = (key.to_string(), key.fingerprint());
            if cli.json {
                output::json(&serde_json::json!({ "public_key": line, "fingerprint": print }));
            } else {
                output::line(&line);
                output::line(&print);
                output::note(
                    "kh: the owner puts this key in a machine's rules, and compares the fingerprint there",
                );
            }
            Ok(0)
        }
        Cmd::Status => {
            let v = api.status()?;
            show_value(cli.json, &v);
            if !cli.json {
                used::ask_all(&v);
            }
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
        Cmd::Send(s) => send(&api, cli.ca_file.as_deref(), s),
        Cmd::Git { loan, args } => git(&api, &cli, parse_loan_id(loan)?, args),
        Cmd::Url { loan, url } => {
            let u = broker::address(&broker::origin(&api)?, parse_loan_id(loan)?, url)?;
            output::line(u.as_str());
            Ok(0)
        }
        Cmd::GitCredential { action } => {
            // Git also offers to store and erase. There is nothing to keep.
            if action == "get" {
                let mut asked = String::new();
                std::io::stdin()
                    .take(64 * 1024)
                    .read_to_string(&mut asked)
                    .map_err(|e| Error::io("cannot read what git asks", e))?;
                broker::git_credential(&api, &asked, &mut std::io::stdout().lock())?;
            }
            Ok(0)
        }
        Cmd::Cancel { id } => {
            let (brief, v) = api.cancel(parse_request_id(id)?)?;
            show_request(cli.json, &brief, &v);
            Ok(0)
        }
        Cmd::Used { id, points } => {
            let v = api.used(id, points)?;
            if cli.json {
                output::json(&v);
            } else {
                output::line("Thank you. The owner sees it beside what was recorded.");
            }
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
                if v["loan"]["uses_made"].as_u64() > Some(0) {
                    used::ask(id);
                }
            }
            Ok(0)
        }
    }
}

/// The exit code when the service itself answered with an error, as `curl --fail` has it.
const SERVICE_ERROR: i32 = 22;

fn send(api: &Api, ca_file: Option<&Path>, s: &SendCmd) -> Result<i32, Error> {
    let body = match (&s.data, &s.data_file) {
        (Some(d), _) => Some(d.clone().into()),
        (None, Some(f)) if f.as_os_str() == "-" => {
            Some(reqwest::blocking::Body::new(std::io::stdin()))
        }
        (None, Some(f)) => {
            let file =
                File::open(f).map_err(|e| Error::io(format!("cannot open {}", f.display()), e))?;
            Some(file.into())
        }
        (None, None) => None,
    };
    let answer = broker::send(
        api,
        broker::Send {
            loan: parse_loan_id(&s.loan)?,
            method: &s.method,
            url: &s.url,
            headers: &s.headers,
            body,
            ca_file,
        },
    )?;
    let status = answer.status;
    if s.include {
        output::note(&format!("{status}"));
        for (k, v) in &answer.headers {
            let v = String::from_utf8_lossy(v.as_bytes());
            output::note(&format!("{k}: {}", output::clean(&v, 4096)));
        }
    }
    answer.copy_to(&mut std::io::stdout().lock())?;
    if status >= 400 {
        output::note(&format!("kh: the service answered {status}"));
        return Ok(SERVICE_ERROR);
    }
    Ok(0)
}

fn git(api: &Api, cli: &Cli, loan: LoanId, args: &[OsString]) -> Result<i32, Error> {
    let hosts = broker::hosts(api, loan)?;
    let me = std::env::current_exe().map_err(|e| Error::io("cannot find kh itself", e))?;
    let me = me
        .to_str()
        .ok_or_else(|| Error::Config("the path to kh is not text".into()))?;
    let absolute = |p: &PathBuf| {
        std::path::absolute(p).map_err(|e| Error::io(format!("cannot find {}", p.display()), e))
    };
    let ca = cli.ca_file.as_ref().map(absolute).transpose()?;
    let settings = broker::git_settings(
        &broker::origin(api)?,
        loan,
        &hosts,
        me,
        ca.as_ref().and_then(|p| p.to_str()),
    );
    let already = std::env::var("GIT_CONFIG_COUNT").ok();
    let mut cmd = std::process::Command::new("git");
    cmd.args(args)
        .envs(broker::git_environment(&settings, already.as_deref()));
    // Git runs kh again to ask for the credential, in a folder of its own choosing.
    if let Some(s) = &cli.server {
        cmd.env("KH_URL", s);
    }
    if let Some(f) = &cli.token_file {
        cmd.env("KH_TOKEN_FILE", absolute(f)?);
    }
    if let Some(f) = &ca {
        cmd.env("KH_CA_FILE", f);
    }
    let status = cmd.status().map_err(|e| Error::io("cannot run git", e))?;
    Ok(status.code().unwrap_or(1))
}

/// Checks an argument the way the server will, so a bad one costs no call.
fn check_text(field: TextField, text: &str) -> Result<(), Error> {
    validate(field, text).map_err(|e| Error::Usage(e.to_string()))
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
