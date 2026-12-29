//! Machines with a root helper: adding and removing one, the passkeys they trust, and each machine's rules.
//!
//! Nothing on these pages can widen what a machine allows by itself. A machine takes on new rules or a new passkey
//! only when the owner accepts them at its console. Decision 0003.

use askama::Template;
use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use kh_core::activity::Recording;
use kh_core::id::{HostId, IdentityId};
use kh_core::root::command::{Warning, base_name, check_command};
use kh_core::root::delivery::{DeliveryRule, Reader, Target};
use kh_core::root::policy::{Grant, Input, Section, Task};
use kh_core::root::ssh::SshRule;
use kh_lend::Recorded;
use kh_proof::enrol::fingerprint;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

use super::deliveries::{self, DeliveryRow, Standing};
use super::folders::{self, FolderRow};
use super::root_query::{self, MachineRow, RunRow};
use super::visits::{self, Open, VisitRow};
use super::{chrome, fmt, person_or_redirect, query, runs};
use crate::auth::people;
use crate::auth::routes::require_person;
use crate::root::{Rules, check_newest, newest_serial, next_policy, remove_host};
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page, see_other};

/// A machine in words.
#[derive(Debug)]
pub struct MachineView {
    pub id: String,
    pub name: String,
    pub status: String,
    /// What its rules wait for, if anything.
    pub rules: String,
    /// The owner has something to do there.
    pub needs: bool,
    pub enrolled: bool,
    pub low_disk: Option<String>,
    /// Why what the AIs do there isn't known to be recorded, once the machine is added.
    pub unrecorded: Option<String>,
    /// Since when lost records wait for the owner.
    pub lost: Option<String>,
}

/// Whether the owner has to do something about recording, and in words what is wrong.
fn unrecorded(m: &MachineRow, now: i64) -> (bool, Option<String>) {
    let stored = match (&m.recording, m.recording_since, m.recording_said) {
        (Some(state), Some(since), Some(said)) => Some((state.as_str(), since, said)),
        _ => None,
    };
    match Recorded::of(stored, now) {
        _ if m.enrolled_at.is_none() => (false, None),
        Recorded::Yes { .. } => (false, None),
        Recorded::No {
            why: why @ Recording::BesideKeyholder,
            ..
        } => (true, Some(why.words().to_owned())),
        Recorded::No { why, since } => (
            true,
            Some(format!(
                "Recording stopped {}. {}",
                fmt::ago(since, now),
                why.words()
            )),
        ),
        // A machine that is turned off needs nobody, and says so in its status.
        Recorded::Unknown { .. } => (
            false,
            Some("Whether recording works there isn't known.".into()),
        ),
    }
}

impl MachineView {
    fn new(m: &MachineRow, now: i64) -> Self {
        let waits =
            m.enrolled_at.is_some() && m.serial.is_some_and(|s| m.accepted_serial.unwrap_or(0) < s);
        let status = match (m.enrolled_at, m.last_seen_at, m.code_until) {
            (None, _, Some(until)) if until > now => format!(
                "Waiting for you to type its code there. The code runs out {}.",
                fmt::ahead(until, now)
            ),
            (None, _, _) => "Its code ran out. Add it again.".into(),
            (Some(_), Some(t), _) => format!("Last heard from {}", fmt::ago(t, now)),
            (Some(t), None, _) => {
                format!("Added {}, not heard from since", fmt::ago(t, now))
            }
        };
        let rules = match (m.serial, m.accepted_serial) {
            (None, _) => "No rules yet, so nothing runs there.".into(),
            (Some(s), Some(a)) if a >= s => format!("Version {s}, in force"),
            (Some(s), _) => format!("Version {s}, not accepted at the machine yet"),
        };
        let (stopped, unrecorded) = unrecorded(m, now);
        Self {
            id: m.id.clone(),
            name: m.name.clone(),
            status,
            rules,
            needs: waits || m.low_disk_at.is_some() || stopped,
            enrolled: m.enrolled_at.is_some(),
            low_disk: m.low_disk_at.map(|t| fmt::ago(t, now)),
            unrecorded,
            lost: m.lost_at.map(|t| fmt::ago(t, now)),
        }
    }
}

/// An owner's passkey, as a machine's console names it.
#[derive(Debug)]
struct KeyView {
    id: String,
    owner: String,
    nickname: String,
    fingerprint: String,
    state: String,
    vouch: bool,
}

async fn keys(app: &AppState, machines: &[MachineRow]) -> AppResult<Vec<KeyView>> {
    let pool = app.store.pool();
    let vouched = root_query::vouched(pool).await?;
    let mut out = Vec::new();
    for p in people::owners(pool).await? {
        let owner = people::get(pool, &p).await?.map(|p| p.display_name);
        let theirs = people::passkeys_for(pool, &p).await?;
        for k in theirs {
            let made = time::OffsetDateTime::parse(
                &k.created_at,
                &time::format_description::well_known::Rfc3339,
            )
            .map_or(0, |t| t.unix_timestamp() * 1000);
            let without = machines
                .iter()
                .filter(|m| m.enrolled_at.is_some_and(|t| t < made))
                .count();
            let known = vouched.contains(&k.id);
            let state = match (without, known) {
                (0, _) => "Your machines learned it when you added them.".to_owned(),
                (_, true) => "Vouched for. Run “sudo kh-hostd trust accept” on each machine that was there before it.".to_owned(),
                (1, false) => "Newer than one of your machines, which doesn't trust it.".to_owned(),
                (n, false) => format!("Newer than {n} of your machines, which don't trust it."),
            };
            out.push(KeyView {
                fingerprint: fingerprint(&k.cred),
                id: k.id,
                owner: owner.clone().unwrap_or_default(),
                nickname: k.nickname,
                state,
                vouch: without > 0 && !known,
            });
        }
    }
    if out.len() < 2 {
        // A passkey can't vouch for itself.
        out.iter_mut().for_each(|k| k.vouch = false);
    }
    Ok(out)
}

#[derive(Template)]
#[template(path = "machines.html")]
struct ListPage {
    c: Chrome,
    machines: Vec<MachineView>,
    keys: Vec<KeyView>,
    origin: String,
}

/// `GET /machines`.
pub async fn list(State(app): State<AppState>, s: Session) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let now = fmt::now_ms();
    let rows = root_query::machines(app.store.pool()).await?;
    page(&ListPage {
        c: chrome(&app, "Machines", "machines", &s).await?,
        machines: rows.iter().map(|m| MachineView::new(m, now)).collect(),
        keys: keys(&app, &rows).await?,
        origin: app.origin.clone(),
    })
}

/// A request on the machine's page.
#[derive(Debug)]
struct Asked {
    href: String,
    who: String,
    task: String,
    how: String,
    when: String,
}

impl Asked {
    fn new(r: &RunRow, now: i64) -> Self {
        Self {
            href: format!("/runs/{}", r.id),
            who: r.identity.clone(),
            task: r.task.clone(),
            how: runs::how(r, now),
            when: fmt::ago(r.created_ms, now),
        }
    }

    fn folder(r: &FolderRow, now: i64) -> Self {
        Self {
            href: format!("/folders/{}", r.id),
            who: r.identity.clone(),
            task: r.shown(),
            how: folders::how(r, now),
            when: fmt::ago(r.created_at, now),
        }
    }

    fn visit(r: &VisitRow, now: i64) -> Self {
        Self {
            href: format!("/visits/{}", r.id),
            who: r.identity.clone(),
            task: format!("SSH as {}", r.account),
            how: visits::how(r, now),
            when: fmt::ago(r.created_at, now),
        }
    }

    fn delivery(r: &DeliveryRow, now: i64) -> Self {
        Self {
            href: format!("/deliveries/{}", r.id),
            who: r.identity.clone(),
            task: r.what(),
            how: deliveries::how(r, now),
            when: fmt::ago(r.created_at, now),
        }
    }
}

/// Where a delivery goes, in a line.
fn delivery_line(r: &DeliveryRule) -> String {
    let to = match &r.to {
        Target::Credential { name } => format!("as the credential {name}"),
        Target::File { path, reader } => match reader {
            Reader::User(u) => format!("in {path}, for the user {u}"),
            Reader::Group(g) => format!("in {path}, for the group {g}"),
        },
    };
    let restart = if r.restart { ", which restarts" } else { "" };
    format!("{} to {}{restart}, {to}", r.key_name, r.service)
}

/// Who may ask for what, in a line.
#[derive(Debug)]
struct MayAsk {
    account: String,
    identity: String,
    tasks: String,
    one_off: bool,
    /// Each folder, and how.
    folders: Vec<(String, String)>,
    ssh: Option<SshLine>,
    /// The names of the deliveries.
    deliveries: String,
}

/// How an AI may log in, for the machine's page.
#[derive(Debug)]
struct SshLine {
    how: String,
    fingerprint: String,
    /// The AI has another key now, so it is refused.
    old_key: bool,
}

impl SshLine {
    fn new(rule: &SshRule, now: Option<&String>) -> Self {
        let from: Vec<&str> = rule.from.iter().map(String::as_str).collect();
        let from = match from[..] {
            [] => "any address".to_owned(),
            _ => from.join(", "),
        };
        let most = fmt::duration(i64::from(rule.max_minutes) * 60);
        Self {
            how: format!("{most} at most, from {from}"),
            fingerprint: rule.key().map(|k| k.fingerprint()).unwrap_or_default(),
            old_key: now.is_some_and(|k| *k != rule.key),
        }
    }
}

/// A task, in the lines the machine's page shows.
#[derive(Debug)]
struct TaskLine {
    name: String,
    title: String,
    command: String,
}

fn command(t: &Task) -> String {
    std::iter::once(t.program.as_str())
        .chain(t.args.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Template)]
#[template(path = "machine.html")]
struct ShowPage {
    c: Chrome,
    m: MachineView,
    /// What the newest rules add to those in force there. The console prints the same lines, from the machine's own copy.
    waiting: Vec<String>,
    may_ask: Vec<MayAsk>,
    tasks: Vec<TaskLine>,
    /// The name of each delivery, and where it goes.
    may_deliver: Vec<(String, String)>,
    alarms: Vec<String>,
    leave_out: Vec<String>,
    visits: Vec<Open>,
    deliveries: Vec<Standing>,
    asked: Vec<Asked>,
    asked_line: String,
}

fn host_id(id: &str) -> AppResult<HostId> {
    HostId::parse(id).map_err(|_| AppError::NotFound)
}

async fn section(app: &AppState, id: HostId) -> AppResult<Section> {
    let mut conn = app.store.pool().acquire().await?;
    kh_lend::root::newest_section(&mut conn, id)
        .await
        .map_err(crate::auth::lend_actions::app_error)
}

/// `GET /machines/{id}`.
pub async fn show(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let host = host_id(&id)?;
    let pool = app.store.pool();
    let now = fmt::now_ms();
    let row = root_query::machine(pool, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    let newest = section(&app, host).await?;
    let accepted = row.accepted_serial.unwrap_or(0);
    let waiting = if row.enrolled_at.is_some() && row.serial.is_some_and(|s| accepted < s) {
        // The machine drops what each newer version takes away as it hears of it, so only the rest waits.
        let accepted_one = root_query::section(pool, &id, accepted)
            .await?
            .unwrap_or_else(|| Section::empty(host));
        root_query::sections_after(pool, &id, accepted)
            .await?
            .iter()
            .fold(accepted_one, |now, s| now.in_force(s))
            .difference(&newest)
    } else {
        Vec::new()
    };
    let names: BTreeMap<String, String> = root_query::identity_names(pool)
        .await?
        .into_iter()
        .collect();
    let runs = root_query::on_machine(pool, &id).await?;
    let lent = folders::on_machine(pool, &id).await?;
    let let_in = visits::on_machine(pool, &id).await?;
    let delivered = deliveries::on_machine(pool, &id).await?;
    let keys = root_query::ssh_keys(pool).await?;
    let mut asked: Vec<(i64, Asked)> = runs
        .iter()
        .map(|r| (r.created_ms, Asked::new(r, now)))
        .chain(lent.iter().map(|r| (r.created_at, Asked::folder(r, now))))
        .chain(let_in.iter().map(|r| (r.created_at, Asked::visit(r, now))))
        .chain(
            delivered
                .iter()
                .map(|r| (r.created_at, Asked::delivery(r, now))),
        )
        .collect();
    asked.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    asked.truncate(50);
    page(&ShowPage {
        c: chrome(&app, row.name.clone(), "machine", &s).await?,
        m: MachineView::new(&row, now),
        waiting,
        may_ask: newest
            .accounts
            .iter()
            .map(|(account, g)| MayAsk {
                account: account.clone(),
                identity: names
                    .get(&g.identity.to_string())
                    .cloned()
                    .unwrap_or_default(),
                tasks: g.tasks.iter().cloned().collect::<Vec<_>>().join(", "),
                one_off: g.one_off,
                folders: g
                    .folders
                    .iter()
                    .map(|(path, r)| {
                        let how = if r.write {
                            "read and write"
                        } else {
                            "read only"
                        };
                        let most = fmt::duration(i64::from(r.max_minutes) * 60);
                        (path.clone(), format!("{how}, {most} at most"))
                    })
                    .collect(),
                ssh: g
                    .ssh
                    .as_ref()
                    .map(|s| SshLine::new(s, keys.get(&g.identity.to_string()))),
                deliveries: g.deliveries.iter().cloned().collect::<Vec<_>>().join(", "),
            })
            .collect(),
        tasks: newest
            .tasks
            .iter()
            .map(|(name, t)| TaskLine {
                name: name.clone(),
                title: t.title.clone(),
                command: command(t),
            })
            .collect(),
        may_deliver: newest
            .deliveries
            .iter()
            .map(|(name, r)| (name.clone(), delivery_line(r)))
            .collect(),
        alarms: newest.alarms.into_iter().collect(),
        leave_out: newest.leave_out.into_iter().collect(),
        visits: Open::all(pool, now, |r| r.host_id == id).await?,
        deliveries: Standing::all(pool, (now, app.cfg.utc_offset_minutes), |r| r.host_id == id)
            .await?,
        asked_line: runs::asked_line(asked.len()),
        asked: asked.into_iter().map(|(_, a)| a).collect(),
    })
}

/// `POST /machines/{id}/remove`, a plain form. No passkey: it only takes access away.
pub async fn remove(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    let person = require_person(&s)?;
    remove_host(&app.store, host_id(&id)?, person).await?;
    // Agents that wait for an answer there hear that it is over.
    if let Some(l) = &app.lending {
        l.root_decided();
    }
    Ok(see_other("/machines"))
}

/// A task as the form shows it. Lists are one to a line.
#[derive(Debug, Default)]
struct TaskForm {
    name: String,
    title: String,
    program: String,
    args: String,
    inputs: Vec<InputForm>,
    env: String,
    dir: String,
    timeout: u32,
}

#[derive(Debug)]
struct InputForm {
    name: String,
    kind: &'static str,
    values: String,
    min: i64,
    max: i64,
}

impl InputForm {
    fn new(name: &str, i: &Input) -> Self {
        let mut f = Self {
            name: name.to_owned(),
            kind: "choice",
            values: String::new(),
            min: 0,
            max: 100,
        };
        match i {
            Input::Choice { values } => f.values = values.join("\n"),
            Input::Int { min, max } => (f.kind, f.min, f.max) = ("int", *min, *max),
            Input::Name {} => f.kind = "name",
            Input::File {} => f.kind = "file",
        }
        f
    }
}

impl TaskForm {
    fn new(name: &str, t: &Task) -> Self {
        let env: Vec<String> = t.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        Self {
            name: name.to_owned(),
            title: t.title.clone(),
            program: t.program.clone(),
            args: t.args.join("\n"),
            inputs: t.inputs.iter().map(|(n, i)| InputForm::new(n, i)).collect(),
            env: env.join("\n"),
            dir: t.dir.clone(),
            timeout: t.timeout_secs,
        }
    }
}

/// An account as the form shows it.
#[derive(Debug, Default)]
struct GrantForm {
    account: String,
    identity: String,
    /// The tasks it may ask for, with a space between.
    tasks: String,
    one_off: bool,
    folders: Vec<FolderForm>,
    ssh: SshForm,
    /// The deliveries it may ask for, with a space between.
    deliveries: String,
}

/// How an AI may log in, as the form shows it. The addresses are one to a line.
#[derive(Debug)]
struct SshForm {
    on: bool,
    key: String,
    minutes: u32,
    from: String,
}

impl Default for SshForm {
    fn default() -> Self {
        Self {
            on: false,
            key: String::new(),
            minutes: 60,
            from: String::new(),
        }
    }
}

impl SshForm {
    fn new(r: &SshRule) -> Self {
        Self {
            on: true,
            key: r.key.clone(),
            minutes: r.max_minutes,
            from: r.from.iter().cloned().collect::<Vec<_>>().join("\n"),
        }
    }
}

/// A delivery as the form shows it.
#[derive(Debug, Default)]
struct DeliveryForm {
    name: String,
    key: String,
    /// What the key was called when the rule was written.
    key_name: String,
    /// The key can't be chosen any more.
    key_gone: bool,
    service: String,
    file: bool,
    credential: String,
    path: String,
    group: bool,
    reader: String,
    restart: bool,
}

impl DeliveryForm {
    fn new(name: &str, r: &DeliveryRule, keys: &[KeyChoice]) -> Self {
        let mut f = Self {
            name: name.to_owned(),
            key: r.key.to_string(),
            key_name: r.key_name.clone(),
            key_gone: !keys.iter().any(|k| k.id == r.key.to_string()),
            service: r.service.clone(),
            restart: r.restart,
            ..Self::default()
        };
        match &r.to {
            Target::Credential { name } => f.credential.clone_from(name),
            Target::File { path, reader } => {
                f.file = true;
                f.path.clone_from(path);
                f.group = matches!(reader, Reader::Group(_));
                reader.name().clone_into(&mut f.reader);
            }
        }
        f
    }
}

/// A key to choose.
#[derive(Debug)]
struct KeyChoice {
    id: String,
    name: String,
    folder: Option<String>,
}

/// An AI identity to choose, with the SSH key it showed Keyholder, if any.
#[derive(Debug)]
struct Who {
    id: String,
    name: String,
    ssh_key: String,
}

/// A folder on the owner's list, as the form shows it.
#[derive(Debug)]
struct FolderForm {
    path: String,
    write: bool,
    minutes: u32,
}

impl GrantForm {
    fn new(account: &str, g: &Grant) -> Self {
        Self {
            account: account.to_owned(),
            identity: g.identity.to_string(),
            tasks: g.tasks.iter().cloned().collect::<Vec<_>>().join(" "),
            one_off: g.one_off,
            folders: g
                .folders
                .iter()
                .map(|(path, r)| FolderForm {
                    path: path.clone(),
                    write: r.write,
                    minutes: r.max_minutes,
                })
                .collect(),
            ssh: g.ssh.as_ref().map(SshForm::new).unwrap_or_default(),
            deliveries: g.deliveries.iter().cloned().collect::<Vec<_>>().join(" "),
        }
    }
}

#[derive(Template)]
#[template(path = "machine_rules.html")]
struct RulesPage {
    c: Chrome,
    id: String,
    name: String,
    serial: i64,
    identities: Vec<Who>,
    grants: Vec<GrantForm>,
    tasks: Vec<TaskForm>,
    alarms: String,
    leave_out: String,
    deliveries: Vec<DeliveryForm>,
    keys: Vec<KeyChoice>,
    /// One empty row of each kind, which the page copies.
    blank_grant: [GrantForm; 1],
    blank_task: [TaskForm; 1],
    blank_input: [InputForm; 1],
    blank_folder: [FolderForm; 1],
    blank_delivery: [DeliveryForm; 1],
}

/// `GET /machines/{id}/rules`.
pub async fn rules_page(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let host = host_id(&id)?;
    let pool = app.store.pool();
    let row = root_query::machine(pool, &id)
        .await?
        .ok_or(AppError::NotFound)?;
    // The serial first: if a policy lands in between, the check refuses this page's change.
    let serial = newest_serial(&mut *pool.acquire().await?).await?;
    let now = section(&app, host).await?;
    let mut ssh_keys = root_query::ssh_keys(pool).await?;
    // A marker key is never delivered, so it can't be chosen.
    let keys: Vec<KeyChoice> = query::keys(pool)
        .await?
        .into_iter()
        .filter(|k| !k.canary)
        .map(|k| KeyChoice {
            id: k.id,
            name: k.name,
            folder: k.folder,
        })
        .collect();
    page(&RulesPage {
        c: chrome(&app, format!("Rules for {}", row.name), "machine-rules", &s).await?,
        id,
        name: row.name,
        serial,
        identities: root_query::identity_names(pool)
            .await?
            .into_iter()
            .map(|(id, name)| Who {
                ssh_key: ssh_keys.remove(&id).unwrap_or_default(),
                id,
                name,
            })
            .collect(),
        grants: now
            .accounts
            .iter()
            .map(|(a, g)| GrantForm::new(a, g))
            .collect(),
        tasks: now.tasks.iter().map(|(n, t)| TaskForm::new(n, t)).collect(),
        deliveries: now
            .deliveries
            .iter()
            .map(|(n, r)| DeliveryForm::new(n, r, &keys))
            .collect(),
        keys,
        alarms: now.alarms.into_iter().collect::<Vec<_>>().join("\n"),
        leave_out: now.leave_out.into_iter().collect::<Vec<_>>().join("\n"),
        blank_grant: [GrantForm::default()],
        blank_task: [TaskForm {
            dir: "/".into(),
            timeout: 60,
            ..TaskForm::default()
        }],
        blank_input: [InputForm::new("", &Input::Choice { values: Vec::new() })],
        blank_folder: [FolderForm {
            path: String::new(),
            write: false,
            minutes: 120,
        }],
        blank_delivery: [DeliveryForm::default()],
    })
}

/// New rules for one machine, before they are signed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    rules: Rules,
    after: i64,
}

/// What the owner should think about for a new or changed task.
fn task_warnings(t: &Task) -> Vec<String> {
    let name = base_name(&t.program);
    let found = check_command(&t.program, &t.args).unwrap_or_default();
    let mut out = Vec::new();
    if found.contains(&Warning::StartsPrograms) {
        out.push(format!(
            "{name} can start other programs, and those run as root too."
        ));
    }
    if found.contains(&Warning::BringsThingsIn) {
        out.push(format!(
            "{name} can unpack, install or fetch things. What it brings in is not checked."
        ));
    }
    if t.inputs.values().any(|i| matches!(i, Input::File {})) {
        out.push(
            "It uses a file that the AI writes. You read that file each time before you approve."
                .into(),
        );
    }
    out
}

/// `POST /machines/{id}/rules/check`: whether the rules are valid, and what they change. Saves nothing.
pub async fn check(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
    Json(d): Json<Draft>,
) -> AppResult<Response> {
    require_person(&s)?;
    let host = host_id(&id)?;
    let mut conn = app.store.pool().acquire().await?;
    check_newest(&mut conn, d.after).await?;
    let sections = next_policy(&mut conn, &BTreeMap::from([(host, d.rules)])).await?;
    drop(conn);
    let (_, new) = sections
        .into_iter()
        .find(|(_, s)| s.host == host)
        .ok_or(AppError::NotFound)?;
    let old = section(&app, host).await?;
    let names: BTreeMap<String, String> = root_query::identity_names(app.store.pool())
        .await?
        .into_iter()
        .collect();
    let lines = old.difference(&new);
    let tasks: Vec<_> = new
        .tasks
        .iter()
        .filter(|(n, t)| old.tasks.get(*n) != Some(*t))
        .map(|(name, t)| {
            json!({
                "name": name, "title": t.title, "command": command(t), "warnings": task_warnings(t),
            })
        })
        .collect();
    let one_off: Vec<&String> = new
        .accounts
        .iter()
        .filter(|(a, g)| g.one_off && !old.accounts.get(*a).is_some_and(|o| o.one_off))
        .map(|(a, _)| a)
        .collect();
    let writes: Vec<_> = new
        .accounts
        .iter()
        .flat_map(|(a, g)| g.folders.iter().map(move |(p, r)| (a, p, r)))
        .filter(|(a, p, r)| {
            let was = old.accounts.get(*a).and_then(|o| o.folders.get(*p));
            r.write && !was.is_some_and(|o| o.write)
        })
        .map(|(a, p, _)| json!({ "account": a, "path": p }))
        .collect();
    // The key is the AI's whole way in, so the owner compares each new one.
    let ssh_keys: Vec<_> = new
        .accounts
        .iter()
        .filter_map(|(a, g)| Some((a, g.identity, g.ssh.as_ref()?)))
        .filter(|(a, who, r)| {
            let was = old.accounts.get(*a);
            !was.is_some_and(|o| o.identity == *who && o.ssh.as_ref().is_some_and(|o| o.key == r.key))
        })
        .map(|(a, who, r)| {
            let who = names.get(&who.to_string());
            json!({ "account": a, "identity": who, "fingerprint": r.key().map(|k| k.fingerprint()) })
        })
        .collect();
    // A service that shows its value to the AI is the one thing no check sees, so the owner thinks about each new way.
    let to_services: Vec<_> = new
        .deliveries
        .iter()
        .filter(|(n, r)| {
            let may = |s: &Section| -> BTreeSet<IdentityId> {
                let g = s.accounts.values();
                g.filter(|g| g.deliveries.contains(*n))
                    .map(|g| g.identity)
                    .collect()
            };
            let was = old.deliveries.get(*n);
            !was.is_some_and(|o| o.key == r.key && o.service == r.service && o.to == r.to)
                || !may(&new).is_subset(&may(&old))
        })
        .map(|(n, r)| json!({ "name": n, "key": r.key_name, "service": r.service }))
        .collect();
    let widens = !old.in_force(&new).difference(&new).is_empty();
    Ok(Json(json!({
        "changes": lines,
        "widens": widens,
        "tasks": tasks,
        "one_off": one_off,
        "writes": writes,
        "ssh_keys": ssh_keys,
        "deliveries": to_services,
    }))
    .into_response())
}
