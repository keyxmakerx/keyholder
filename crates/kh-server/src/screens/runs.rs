//! The card for a run as root: what will run, from the document the owner signs, with every argument and file whole,
//! then the agent's reason, labelled as its claim. Decision 0003.

use std::collections::BTreeMap;

use askama::Template;
use axum::extract::{Path, State};
use axum::response::Response;
use kh_core::id::RootRunId;
use kh_core::root::command::{Warning, base_name};
use kh_core::root::policy::Section;
use kh_core::root::run::{RunDoc, base_env, file_path};
use kh_core::root::shown::has_lookalike_risk;

use super::now::Ask;
use super::requests::{Decided, Fact, Flag, state_words, times};
use super::root_query::{self, RunRow};
use super::said::{self, SaidView};
use super::{BESIDE, chrome, fmt, halt_note, lending, person_or_redirect};
use crate::auth::lend_actions::app_error;
use crate::auth::routes::require_person;
use crate::root::actions::root_error;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// What a list calls the request.
fn what(r: &RunRow) -> String {
    if r.task == kh_core::root::policy::ONE_OFF {
        "a one-off command".into()
    } else {
        r.task.clone()
    }
}

impl Ask {
    /// A waiting run, as the lists show it.
    pub fn for_run(r: &RunRow, now: i64) -> Self {
        Self {
            href: format!("/runs/{}", r.id),
            who: r.identity.clone(),
            what: what(r),
            verb: "asks for",
            line: format!(
                "as root on {} · waiting {}",
                r.machine,
                fmt::duration(((now - r.created_ms) / 60_000).max(1) * 60)
            ),
        }
    }
}

impl Decided {
    /// A run that was decided, as the list shows it.
    pub fn for_run(r: &RunRow, now: i64) -> Self {
        Self {
            href: format!("/runs/{}", r.id),
            who: r.identity.clone(),
            what: format!("{} on {}", what(r), r.machine),
            state: how(r, now),
            when: fmt::ago(r.decided_ms.unwrap_or(r.created_ms), now),
        }
    }
}

/// Why the policy refused it, in words.
fn rule_words(rule: &str) -> String {
    match rule {
        "account_not_allowed" => "its account may not ask for root there".into(),
        "task_not_allowed" => "it may not ask for that task".into(),
        "one_off_not_allowed" => "it may only ask for named tasks".into(),
        "input_not_allowed" => "an input was missing or not allowed".into(),
        "cannot_be_shown" => "it held something that can't be shown to you".into(),
        "files_too_big" => "its files were too many or too big".into(),
        "command_never_allowed" => "shells and inline code are never allowed".into(),
        "alarm" => "it is on the alarm list".into(),
        "policy_mismatch" => "the machine and Keyholder hold different rules".into(),
        "beside_keyholder" => BESIDE.into(),
        "flood_brake" => "it asked too often".into(),
        other => other.replace('_', " "),
    }
}

/// Where a request stands, and how the run went.
pub fn how(r: &RunRow, now: i64) -> String {
    let Some(run) = &r.run else {
        return match r.state.as_str() {
            "approved" if now - r.created_ms > kh_lend::ROOT_TTL_MS => {
                "approved, never started".into()
            }
            "approved" => "approved, not started yet".into(),
            "refused" => format!(
                "refused: {}",
                r.rule.as_deref().map(rule_words).unwrap_or_default()
            ),
            s => state_words(s).into(),
        };
    };
    match (run.outcome.as_deref(), run.exit_code) {
        (None, _) => "running".into(),
        (Some("exited"), Some(c)) => format!("ran, exit code {c}"),
        (Some("killed"), _) => "started, and something ended it".into(),
        (Some("timed_out"), _) => "ran out of time and was ended".into(),
        (Some("not_started"), _) => "not started: something had changed on the machine".into(),
        _ => "started, and its machine never said how it ended".into(),
    }
}

/// One argument, whole.
#[derive(Debug)]
pub struct Arg {
    pub text: String,
    /// Where it comes from, when it is not your task's own text.
    pub note: Option<String>,
}

/// An input file, whole.
#[derive(Debug)]
pub struct File {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub lines: usize,
    pub contents: String,
}

/// Whether text has a gap long enough to push the rest of it out of sight.
fn has_gap(text: &str) -> bool {
    let (mut lines, mut blanks) = (0, 0);
    for c in text.chars() {
        match c {
            '\n' => {
                lines += 1;
                blanks = 0;
            }
            c if c.is_whitespace() => blanks += 1,
            _ => (lines, blanks) = (0, 0),
        }
        if lines >= 10 || blanks >= 80 {
            return true;
        }
    }
    false
}

fn arguments(doc: &RunDoc, section: Option<&Section>) -> Vec<Arg> {
    let task = section.and_then(|s| s.tasks.get(&doc.task));
    doc.args
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let file = doc
                .files
                .keys()
                .find(|f| a.ends_with(&file_path(doc.id, f)));
            let input = task
                .and_then(|t| t.args.get(i))
                .and_then(|t| t.split_once('{'))
                .and_then(|(_, n)| n.strip_suffix('}'));
            let note = match (file, input) {
                (Some(f), _) => Some(format!("the file “{f}”, shown whole here")),
                (None, Some(n)) => Some(format!("the AI chose the “{n}” in this")),
                (None, None) if a.is_empty() => Some("empty".into()),
                (None, None) => None,
            };
            Arg {
                text: a.clone(),
                note,
            }
        })
        .collect()
}

fn flags(doc: &RunDoc, files: &[File], before: i64) -> Vec<Flag> {
    let flag = |t: String, d: &str| Flag {
        title: t,
        detail: (!d.is_empty()).then(|| d.to_owned()),
    };
    let mut out = Vec::new();
    if doc.is_one_off() {
        out.push(flag(
            "This is not one of your tasks.".into(),
            "The AI wrote this command itself. Read every argument and file before you approve.",
        ));
    } else if before == 0 {
        out.push(flag(
            "You have not approved this task for it here before.".into(),
            "",
        ));
    }
    let (asked, real) = (base_name(&doc.program.asked), base_name(&doc.program.path));
    let name = if asked == real {
        asked.to_owned()
    } else {
        format!("{asked} (really {real})")
    };
    let warnings = doc.warnings();
    if warnings.contains(&Warning::StartsPrograms) {
        out.push(flag(
            format!("{name} can start other programs."),
            "What those do is not on this card.",
        ));
    }
    if warnings.contains(&Warning::BringsThingsIn) {
        out.push(flag(
            format!("{name} can unpack, install or fetch things."),
            "What it brings in is not on this card.",
        ));
    }
    if !files.is_empty() {
        out.push(flag(
            "It uses files that the AI wrote.".into(),
            "Read them whole on this page. If one names another file or program, check that the AI can't change that one.",
        ));
    }
    let texts = || {
        doc.args
            .iter()
            .chain([&doc.program.asked, &doc.program.path])
            .chain(files.iter().map(|f| &f.contents))
    };
    if texts().any(|t| has_lookalike_risk(t)) {
        out.push(flag(
            "It holds letters from outside plain English.".into(),
            "Some look the same as others, so a name may not be the one it seems to be.",
        ));
    }
    if texts().any(|t| has_gap(t)) {
        out.push(flag(
            "There is a long gap in it.".into(),
            "Read on after the gap. Text could be placed there to go unseen.",
        ));
    }
    out
}

#[derive(Template)]
#[template(path = "run.html")]
struct CardPage {
    c: Chrome,
    halt: Option<super::HaltView>,
    id: String,
    who: String,
    machine: String,
    machine_href: String,
    eyebrow: String,
    asked: String,
    pending: bool,
    outcome: Option<String>,
    said: Option<SaidView>,
    title: String,
    /// The run document's parts. `None` when the machine refused before it wrote one.
    run: Option<RunView>,
    flags: Vec<Flag>,
    reason: String,
    /// Why it can't be approved now.
    blocked: Option<String>,
}

#[derive(Debug)]
struct RunView {
    program: String,
    /// The real file, when it isn't the path above.
    real: Option<String>,
    interpreter: Option<String>,
    args: Vec<Arg>,
    env: Vec<String>,
    files: Vec<File>,
    facts: Vec<Fact>,
    details: Vec<Fact>,
}

fn run_view(doc: &RunDoc, section: Option<&Section>, contents: Vec<(String, String)>) -> RunView {
    let base = base_env();
    let extra: BTreeMap<_, _> = doc
        .env
        .iter()
        .filter(|(k, v)| base.get(*k) != Some(*v))
        .collect();
    let fact = |dt, dd: String, muted: Option<String>| Fact { dt, dd, muted };
    let hash = |dt, s: &str| Fact::new(dt, format!("SHA-256 {s}"));
    let pairs = |m: &mut dyn Iterator<Item = (&String, &String)>| {
        m.map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>()
    };
    let mut details = vec![Fact::new("Task", doc.task.as_str())];
    if !doc.inputs.is_empty() {
        let filled = pairs(&mut doc.inputs.iter()).join(", ");
        details.push(Fact::new("The AI filled in", filled));
    }
    details.push(hash("Program file", &doc.program.sha256));
    if let Some(i) = &doc.program.interpreter {
        details.push(hash("Interpreter", &i.sha256));
    }
    for (name, f) in &doc.files {
        details.push(hash("File", &format!("{} {name}", f.sha256)));
    }
    let every = pairs(&mut doc.env.iter().filter(|(k, _)| !extra.contains_key(k)));
    details.extend([
        Fact::new("Variables that every run gets", every.join(" ")),
        Fact::new("Rules", format!("version {}", doc.serial)),
        Fact::new("Request", doc.id.to_string()),
        Fact::new("Machine", doc.host.to_string()),
        Fact::new("AI identity", doc.identity.to_string()),
        Fact::new("AI's account", format!("{} ({})", doc.account, doc.uid)),
        Fact::new("One-time number", doc.nonce.as_str()),
        Fact::new("Form", format!("version {}", doc.v)),
    ]);
    RunView {
        program: doc.program.asked.clone(),
        real: (doc.program.path != doc.program.asked).then(|| doc.program.path.clone()),
        interpreter: doc.program.interpreter.as_ref().map(|i| i.path.clone()),
        args: arguments(doc, section),
        env: pairs(&mut extra.iter().map(|(k, v)| (*k, *v))),
        files: contents
            .into_iter()
            .map(|(name, contents)| {
                let known = doc.files.get(&name);
                File {
                    path: file_path(doc.id, &name),
                    size: known.map_or(0, |f| f.size),
                    lines: contents.lines().count(),
                    name,
                    contents,
                }
            })
            .collect(),
        facts: vec![
            fact("Runs in", doc.dir.clone(), None),
            fact(
                "Time limit",
                match i64::from(doc.timeout_secs) {
                    s if s % 60 == 0 => fmt::duration(s),
                    s => format!("{s} s"),
                },
                None,
            ),
            fact(
                "Asked by",
                format!("the account {}", doc.account),
                Some("The machine itself saw which account asked.".into()),
            ),
            fact(
                "The AI gets",
                "The exit code only.".into(),
                Some("The output stays on the machine, for root to read.".into()),
            ),
        ],
        details,
    }
}

/// `GET /runs/{id}`.
pub async fn card(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let id = RootRunId::parse(&id).map_err(|_| AppError::NotFound)?;
    let pool = app.store.pool();
    let key = id.to_string();
    let r = root_query::one(pool, &key)
        .await?
        .ok_or(AppError::NotFound)?;
    let now = fmt::now_ms();
    let offset = app.cfg.utc_offset_minutes;
    let pending = r.state == "pending";
    let doc: Option<String> = sqlx::query_scalar("SELECT run_doc FROM root_requests WHERE id = ?")
        .bind(&key)
        .fetch_one(pool)
        .await?;
    let doc = doc
        .map(|t| RunDoc::parse(&t))
        .transpose()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("a stored run document: {e}")))?;
    let section = match &doc {
        Some(d) => {
            let serial = i64::try_from(d.serial).unwrap_or(0);
            root_query::section(pool, &r.host_id, serial).await?
        }
        None => None,
    };
    let run = match &doc {
        Some(d) => Some(run_view(
            d,
            section.as_ref(),
            root_query::files(pool, &key).await?,
        )),
        None => None,
    };
    let flags = match (&doc, &run) {
        (Some(d), Some(v)) if pending => {
            flags(d, &v.files, root_query::approved_before(pool, &key).await?)
        }
        _ => Vec::new(),
    };
    let blocked = if pending {
        let mut conn = pool.acquire().await?;
        match lending(&app)?.root_approvable(&mut conn, id).await {
            Ok(_) => None,
            Err(e) => match root_error(e) {
                AppError::Internal(e) => return Err(AppError::Internal(e)),
                e => Some(e.to_string()),
            },
        }
    } else {
        None
    };
    let title = section
        .as_ref()
        .and_then(|s| s.tasks.get(&r.task))
        .map_or_else(
            || {
                let w = what(&r);
                w.strip_prefix("a one-off")
                    .map_or(w.clone(), |c| format!("One-off{c}"))
            },
            |t| t.title.clone(),
        );
    let left = r.created_ms + kh_lend::ROOT_TTL_MS - now;
    let said = said::of(pool, &r.id, now).await?;
    page(&CardPage {
        c: chrome(&app, format!("{} asks for root", r.identity), "run", &s).await?,
        halt: halt_note(&app).await,
        id: key,
        machine_href: format!("/machines/{}", r.host_id),
        eyebrow: if pending {
            "Root request · waiting for you".into()
        } else {
            "Root request".into()
        },
        asked: if pending {
            format!(
                "Asked at {}. It expires in {}.",
                fmt::clock(r.created_ms, offset),
                fmt::duration((left / 60_000).max(1) * 60)
            )
        } else {
            format!(
                "Asked at {}, {}.",
                fmt::clock(r.created_ms, offset),
                fmt::ago(r.created_ms, now)
            )
        },
        said,
        outcome: (!pending).then(|| outcome(&r, now)),
        pending,
        title,
        run,
        flags,
        blocked,
        who: r.identity,
        machine: r.machine,
        reason: r.reason,
    })
}

/// The panel at the top of a request that is over.
fn outcome(r: &RunRow, now: i64) -> String {
    let mut o = how(r, now);
    if let Some(first) = o.get(..1).map(str::to_uppercase) {
        o.replace_range(..1, &first);
    }
    o.push('.');
    if let Some(run) = &r.run
        && let (Some(ms), Some(bytes)) = (run.duration_ms, run.output_bytes)
    {
        o.push_str(&format!(
            " It took {}. It printed {bytes} bytes, which stay on the machine.",
            if ms < 1000 {
                "under a second".into()
            } else {
                fmt::duration(ms / 1000)
            }
        ));
    }
    o
}

/// `POST /runs/{id}/decline`, a plain form. Declining needs no passkey.
pub async fn decline(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    let id = RootRunId::parse(&id).map_err(|_| AppError::NotFound)?;
    lending(&app)?
        .root_decline(id, person)
        .await
        .map_err(app_error)?;
    Ok(see_other("/requests"))
}

/// How often the AI ran things there, for the machine's page.
pub fn asked_line(n: usize) -> String {
    match i64::try_from(n).unwrap_or(i64::MAX) {
        0 => "Nothing was asked for here yet.".into(),
        50.. => "The last 50 requests.".into(),
        n => format!("Asked {}.", times(n)),
    }
}

#[cfg(test)]
mod tests {
    use super::has_gap;

    #[test]
    fn long_gaps_are_pointed_out() {
        assert!(!has_gap("server {\n        listen 80;\n\n\n}\n"));
        assert!(has_gap(&format!("harmless{}rm", "\n".repeat(10))));
        assert!(has_gap(&format!("harmless{}rm", " \n".repeat(10))));
        assert!(has_gap(&format!("harmless{}rm", " ".repeat(80))));
    }
}
