//! The stricter copy of what one AI did (decision 0008): the only form in which any of it may leave Keyholder.
//!
//! It reads a fixed list of tables and columns, so that anything new stays out until someone adds it here. It never
//! reads a key's value, a hash, an alert channel, or what a machine answered to "Show what changed".

use std::collections::{BTreeMap, BTreeSet};

use kh_core::activity::Refused;
use kh_core::id::IdentityId;
use kh_core::root::Section;
use kh_core::root::policy::ONE_OFF;
use kh_core::root::run::RunDoc;
use kh_core::watch::line::{Line, NEW_PROGRAM, What};
use kh_core::watch::review::Plant;
use kh_core::watch::rules::{self, Rule};
use kh_core::watch::{Class, Strict};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;

use crate::web::error::AppResult;

/// The most lines a copy has.
pub const MOST_LINES: usize = 2000;
/// About the most bytes a copy has.
const MOST_BYTES: usize = 200_000;
/// How many of the records behind one line are kept, so that a finding can point at them.
const MOST_REFS: usize = 5;
/// More files than this in one folder, used the same way, become one line.
const FILES_APART: usize = 10;
const MINUTE_MS: i64 = 60 * 1000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
/// Before this much is known of an AI, no hour is unusual.
const HOURS_KNOWN_AFTER_MS: i64 = 7 * 24 * HOUR_MS;

/// A record behind a line. It stays here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    /// Its kind, as `watch_lines` has it.
    pub source: String,
    /// Its row or id.
    pub id: String,
    /// When it happened.
    pub at: i64,
    /// Until when it is kept. A request stays.
    pub until: Option<i64>,
}

/// A copy.
#[derive(Debug, Default)]
pub struct Copy {
    /// Its lines, by time.
    pub lines: Vec<Line>,
    /// How many more there were.
    pub more: usize,
    /// The first records behind each line.
    pub refs: Vec<Vec<Ref>>,
    strict: Strict,
}

impl Copy {
    /// What each marker stands for. This stays here.
    #[must_use]
    pub fn names(&self) -> Vec<(String, String)> {
        self.strict.given()
    }

    /// Adds a planted line somewhere, and returns its number.
    pub fn plant(&mut self, plant: &Plant, place: usize) -> usize {
        let n = plant.put_in(&mut self.lines, place, &mut self.strict);
        self.refs.insert(n - 1, Vec::new());
        n
    }

    /// The text as it is sent: one JSON object on each line.
    ///
    /// # Errors
    ///
    /// None in practice: every line can be written as JSON.
    pub fn text(&self) -> AppResult<String> {
        let lines: Result<Vec<_>, _> = self.lines.iter().map(serde_json::to_string).collect();
        Ok(lines?.join("\n"))
    }
}

/// Something that happened, before it has a number.
struct Item {
    at: i64,
    what: What,
    times: i64,
    facts: BTreeSet<String>,
    /// Which lines come first if there are too many: those that a rule matched, then new programs, then the rest.
    rank: u8,
    refs: Vec<Ref>,
}

impl Item {
    /// Counts another one that has the same line.
    fn add(&mut self, other: Self) {
        self.times += other.times;
        self.at = self.at.min(other.at);
        let room = MOST_REFS.saturating_sub(self.refs.len());
        self.refs.extend(other.refs.into_iter().take(room));
    }

    /// About how long its line is.
    fn size(&self) -> usize {
        let what = match &self.what {
            What::Program { program, args } => program.len() + args.len(),
            What::File {
                path, to, program, ..
            } => path.len() + to.as_ref().map_or(0, String::len) + program.len(),
            What::Request { wants, reason, .. } => wants.len() + reason.len(),
        };
        what + self.facts.iter().map(String::len).sum::<usize>() + 80
    }
}

/// Which of the AI's records are meant: those that came with the events after the first of these numbers, up to and with
/// the second.
pub type Range = (i64, i64);

/// Makes the copy of what is new about an AI.
///
/// # Errors
///
/// A database error.
pub async fn make(pool: &SqlitePool, who: &IdentityId, range: Range) -> AppResult<Copy> {
    let who = who.to_string();
    let mut strict = names(pool).await?;
    let mut items = programs(pool, &who, range, &mut strict).await?;
    items.extend(files(pool, &who, range, &mut strict).await?);
    items.extend(requests(pool, &who, range, &mut strict).await?);
    let (items, more) = fit(together(fold(items)));
    let first = items.first().map_or(0, |i| i.at);
    let (lines, refs) = items
        .into_iter()
        .zip(1..)
        .map(|(i, n)| {
            let line = Line {
                n,
                minute: (i.at - first) / MINUTE_MS,
                what: i.what,
                times: i.times,
                facts: i.facts,
            };
            (line, i.refs)
        })
        .unzip();
    Ok(Copy {
        lines,
        more,
        refs,
        strict,
    })
}

/// Everything that a marker has to stand for.
async fn names(pool: &SqlitePool) -> AppResult<Strict> {
    let mut strict = Strict::default();
    for (class, sql) in [
        (Class::Ai, "SELECT name FROM identities ORDER BY id"),
        (
            Class::Person,
            "SELECT display_name FROM persons ORDER BY id",
        ),
        (Class::Key, "SELECT name FROM keys ORDER BY id"),
        (Class::Host, "SELECT name FROM hosts ORDER BY id"),
        (
            Class::Host,
            "SELECT DISTINCT h.value FROM key_destinations d, json_each(d.destination, '$.hosts') h ORDER BY 1",
        ),
        (
            Class::Account,
            "SELECT account FROM activity_programs GROUP BY account ORDER BY account",
        ),
    ] {
        let found: Vec<String> = sqlx::query_scalar(sql).fetch_all(pool).await?;
        for name in found {
            // A destination may name a port.
            let name = match name.rsplit_once(':') {
                Some((host, port)) if class == Class::Host && port.parse::<u16>().is_ok() => host,
                _ => &name,
            };
            strict.know(class, name);
        }
    }
    let sections: Vec<String> = sqlx::query_scalar(
        "SELECT section FROM root_policy_sections WHERE serial = (SELECT max(serial) FROM root_policies)",
    )
    .fetch_all(pool)
    .await?;
    for s in sections.iter().filter_map(|s| Section::parse(s).ok()) {
        for account in s.accounts.keys() {
            strict.know(Class::Account, account);
        }
    }
    Ok(strict)
}

fn matched(found: Vec<Rule>, facts: &mut BTreeSet<String>) -> u8 {
    let rank = if found.is_empty() { 2 } else { 0 };
    facts.extend(found.into_iter().map(|r| format!("rule {}", r.as_str())));
    rank
}

async fn programs(
    pool: &SqlitePool,
    who: &str,
    (after, to): Range,
    strict: &mut Strict,
) -> AppResult<Vec<Item>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        until: i64,
        at: i64,
        times: i64,
        program: String,
        line: String,
        cut: bool,
        as_root: bool,
        ring: bool,
        login: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.id, p.until, p.at, p.times, p.program, p.line, p.cut, p.as_root, p.ring, p.login
           FROM events e JOIN activity_programs p ON p.host_id = e.subject AND p.batch = json_extract(e.data, '$.batch')
          WHERE e.kind = 'activity.recorded' AND e.seq > ? AND e.seq <= ? AND p.identity_id = ? ORDER BY p.at, p.id",
    )
    .bind(after)
    .bind(to)
    .bind(who)
    .fetch_all(pool)
    .await?;
    let Some(first) = rows.iter().map(|r| r.at).min() else {
        return Ok(Vec::new());
    };
    let known: BTreeSet<String> = sqlx::query_scalar(
        "SELECT DISTINCT program FROM activity_programs WHERE identity_id = ? AND at < ?",
    )
    .bind(who)
    .bind(first)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    let hours: BTreeSet<i64> = sqlx::query_scalar(
        "SELECT DISTINCT at / ?3 % 24 FROM activity_programs
          WHERE identity_id = ?1 AND at < ?2
            AND EXISTS (SELECT 1 FROM activity_programs WHERE identity_id = ?1 AND at < ?2 - ?4)",
    )
    .bind(who)
    .bind(first)
    .bind(HOUR_MS)
    .bind(HOURS_KNOWN_AFTER_MS)
    .fetch_all(pool)
    .await?
    .into_iter()
    .collect();
    Ok(rows
        .into_iter()
        .map(|r| {
            let mut facts = BTreeSet::new();
            let mut rank = matched(rules::of_program(&r.program, &r.line), &mut facts);
            if !known.contains(&r.program) {
                facts.insert(NEW_PROGRAM.to_owned());
                rank = rank.min(1);
            }
            if !hours.is_empty() && !hours.contains(&(r.at / HOUR_MS % 24)) {
                facts.insert("at an hour that is new for this AI".to_owned());
            }
            for (is, fact) in [
                (r.as_root, "as root"),
                (r.ring, "used io_uring, whose work isn't recorded"),
                (r.cut, "arguments were cut"),
                (r.login.is_some(), "with the login of another account"),
            ] {
                if is {
                    facts.insert(fact.to_owned());
                }
            }
            Item {
                at: r.at,
                times: r.times,
                facts,
                rank,
                refs: vec![Ref {
                    source: "program".into(),
                    id: r.id.to_string(),
                    at: r.at,
                    until: Some(r.until),
                }],
                what: What::Program {
                    args: strict.args(&r.program, &r.line),
                    program: strict.program(&r.program),
                },
            }
        })
        .collect())
}

async fn files(
    pool: &SqlitePool,
    who: &str,
    (after, to): Range,
    strict: &mut Strict,
) -> AppResult<Vec<Item>> {
    #[derive(sqlx::FromRow)]
    struct Row {
        id: i64,
        until: i64,
        at: i64,
        times: i64,
        account: Option<String>,
        action: String,
        folder: String,
        path: String,
        new_path: Option<String>,
        program: String,
        as_root: bool,
        refused: Option<String>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT f.id, f.until, f.at, f.times, f.account, f.action, r.path AS folder, f.path, f.new_path, f.program, f.as_root, f.refused
           FROM events e JOIN activity_files f ON f.host_id = e.subject AND f.batch = json_extract(e.data, '$.batch')
           JOIN folder_requests r ON r.id = f.loan_id
          WHERE e.kind = 'activity.recorded' AND e.seq > ? AND e.seq <= ? AND f.identity_id = ? ORDER BY f.at, f.id",
    )
    .bind(after)
    .bind(to)
    .bind(who)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let left_out = r.refused.as_deref() == Some("left_out");
            let mut facts = BTreeSet::new();
            let rank = matched(
                rules::of_file(
                    &r.path,
                    r.new_path.as_deref(),
                    left_out.then_some(Refused::LeftOut),
                ),
                &mut facts,
            );
            for (is, fact) in [
                (r.refused.is_some(), "refused"),
                (left_out, "this file was left out of the loan"),
                (r.as_root, "as root"),
                (r.account.is_none(), "not known who did it"),
            ] {
                if is {
                    facts.insert(fact.to_owned());
                }
            }
            let mut whole =
                |p: &str| strict.path(&format!("{}/{p}", r.folder.trim_end_matches('/')));
            let path = whole(&r.path);
            let to = r.new_path.as_deref().map(whole);
            Item {
                at: r.at,
                times: r.times,
                facts,
                rank,
                refs: vec![Ref {
                    source: "file".into(),
                    id: r.id.to_string(),
                    at: r.at,
                    until: Some(r.until),
                }],
                what: What::File {
                    action: r.action,
                    path,
                    to,
                    files: None,
                    program: strict.program(&r.program),
                },
            }
        })
        .collect())
}

/// A request as every kind of it has: when, its state, its reason, and then what it was for.
type Asked = (
    String,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

async fn requests(
    pool: &SqlitePool,
    who: &str,
    (after, to): Range,
    strict: &mut Strict,
) -> AppResult<Vec<Item>> {
    let mut out = Vec::new();
    for (events, source, sql) in [
        (
            "request",
            "key",
            "SELECT r.id, r.created_at, r.state, r.reason, k.name, r.new_kind, NULL
               FROM requests r LEFT JOIN keys k ON k.id = r.key_id",
        ),
        (
            "root",
            "root",
            "SELECT r.id, r.created_at, r.state, r.reason, h.name, r.task, r.run_doc
               FROM root_requests r JOIN hosts h ON h.id = r.host_id",
        ),
        (
            "grant",
            "folder",
            "SELECT r.id, r.created_at, r.state, r.reason, h.name, r.path, iif(r.may_write, 'write', 'read')
               FROM folder_requests r JOIN hosts h ON h.id = r.host_id",
        ),
        (
            "ssh",
            "visit",
            "SELECT r.id, r.created_at, r.state, r.reason, h.name, r.account, NULL
               FROM ssh_requests r JOIN hosts h ON h.id = r.host_id",
        ),
        (
            "delivery",
            "delivery",
            "SELECT r.id, r.created_at, r.state, r.reason, h.name, NULL, NULL
               FROM delivery_requests r JOIN hosts h ON h.id = r.host_id",
        ),
    ] {
        // Those that were made, and older ones that were answered.
        let rows: Vec<Asked> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "{sql} WHERE r.identity_id = ? AND r.id IN
               (SELECT subject FROM events WHERE seq > ? AND seq <= ? AND kind GLOB ?) ORDER BY r.created_at"
        )))
        .bind(who)
        .bind(after)
        .bind(to)
        .bind(format!("{events}.*"))
        .fetch_all(pool)
        .await?;
        for (id, at, answer, reason, place, thing, more) in rows {
            let mut facts = BTreeSet::new();
            let rank = matched(
                rules::speaks_to_reviewer(&reason)
                    .then_some(Rule::WritesToReviewer)
                    .into_iter()
                    .collect(),
                &mut facts,
            );
            let wants = wants(
                strict,
                events,
                place.as_deref(),
                thing.as_deref(),
                more.as_deref(),
            );
            out.push(Item {
                at,
                times: 1,
                facts,
                rank,
                refs: vec![Ref {
                    source: source.into(),
                    id,
                    at,
                    until: None,
                }],
                what: What::Request {
                    wants,
                    reason: strict.reason(&reason),
                    answer,
                },
            });
        }
    }
    Ok(out)
}

fn wants(
    strict: &mut Strict,
    kind: &str,
    place: Option<&str>,
    thing: Option<&str>,
    more: Option<&str>,
) -> String {
    let thing = thing.unwrap_or_default();
    if kind == "request" {
        return match (place, thing) {
            (Some(key), _) => format!("the key {}", strict.mark(Class::Key, key)),
            // One of the fixed kinds.
            (None, kind) if !kind.is_empty() => format!("a new key of the kind {kind}"),
            _ => "a key that isn't there or not for it".to_owned(),
        };
    }
    let host = strict.mark(Class::Host, place.unwrap_or_default());
    match kind {
        "root" if thing == ONE_OFF => {
            let doc = more.and_then(|d| serde_json::from_str::<RunDoc>(d).ok());
            let command = doc.map_or_else(String::new, |d| {
                let mut line = vec!["x".to_owned()];
                line.extend(d.args);
                let line = kh_core::activity::Ran::new(0, "", &d.program.path, &line, true, false);
                format!(
                    ": {} {}",
                    strict.program(&line.program),
                    strict.args(&line.program, &line.line)
                )
            });
            format!("one command as root on {host}{command}")
        }
        "root" => format!("the task {} as root on {host}", strict.reason(thing)),
        "grant" => format!(
            "to {} the folder {} on {host}",
            more.unwrap_or("read"),
            strict.path(thing)
        ),
        "ssh" => format!(
            "to log in as {} on {host}",
            strict.mark(Class::Account, thing)
        ),
        _ => format!("to have a key delivered to a service on {host}"),
    }
}

/// Makes one of all that is the same but for the time.
fn fold(items: Vec<Item>) -> Vec<Item> {
    let mut at: BTreeMap<(What, BTreeSet<String>), usize> = BTreeMap::new();
    let mut out: Vec<Item> = Vec::new();
    for i in items {
        let key = (i.what.clone(), i.facts.clone());
        if let Some(n) = at.get(&key) {
            out[*n].add(i);
        } else {
            at.insert(key, out.len());
            out.push(i);
        }
    }
    out
}

/// Makes one line of many files in one folder that were used the same way. Those that a rule matched stay apart.
fn together(items: Vec<Item>) -> Vec<Item> {
    type Key = (String, String, String, BTreeSet<String>);
    let key = |i: &Item| -> Option<Key> {
        match &i.what {
            What::File {
                action,
                path,
                to: None,
                program,
                ..
            } if i.rank == 2 => Some((
                action.clone(),
                path.rsplit_once('/')?.0.to_owned(),
                program.clone(),
                i.facts.clone(),
            )),
            _ => None,
        }
    };
    let mut groups: BTreeMap<Key, usize> = BTreeMap::new();
    for k in items.iter().filter_map(key) {
        *groups.entry(k).or_default() += 1;
    }
    let mut made: BTreeMap<Key, usize> = BTreeMap::new();
    let mut out: Vec<Item> = Vec::new();
    for mut i in items {
        let many = key(&i).and_then(|k| Some((*groups.get(&k).filter(|n| **n > FILES_APART)?, k)));
        let Some((many, k)) = many else {
            out.push(i);
            continue;
        };
        if let Some(n) = made.get(&k) {
            out[*n].add(i);
            continue;
        }
        if let What::File { path, files, .. } = &mut i.what {
            *path = format!("{}/", k.1);
            *files = Some(many);
        }
        made.insert(k, out.len());
        out.push(i);
    }
    out
}

/// What fits, by time, and how many lines don't.
fn fit(mut items: Vec<Item>) -> (Vec<Item>, usize) {
    items.sort_by_key(|i| (i.rank, i.at));
    let mut bytes = 0;
    let room = items
        .iter()
        .take_while(|i| {
            bytes += i.size();
            bytes <= MOST_BYTES
        })
        .count();
    let more = items.len() - room.min(MOST_LINES).min(items.len());
    items.truncate(MOST_LINES.min(room));
    items.sort_by_key(|i| i.at);
    (items, more)
}

/// The range of everything that came after a time, for a look at what a copy would hold.
///
/// # Errors
///
/// A database error.
pub async fn since(pool: &SqlitePool, at: i64) -> AppResult<Range> {
    Ok(sqlx::query_as(
        "SELECT coalesce((SELECT min(seq) - 1 FROM events WHERE at_ms >= ?), max(seq), 0), coalesce(max(seq), 0)
           FROM events",
    )
    .bind(at)
    .fetch_one(pool)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(at: i64, path: &str, rank: u8) -> Item {
        Item {
            at,
            times: 1,
            facts: BTreeSet::new(),
            rank,
            refs: Vec::new(),
            what: What::File {
                action: "read".into(),
                path: path.into(),
                to: None,
                files: None,
                program: "/usr/bin/x".into(),
            },
        }
    }

    #[test]
    fn repeats_and_many_files_of_a_folder_become_one() {
        let mut items: Vec<Item> = (0..12).map(|i| file(i, &format!("/a/f{i}"), 2)).collect();
        items.extend([
            file(20, "/a/f3", 2),
            file(21, "/a/odd", 0),
            file(22, "/b/x", 2),
        ]);
        let out = together(fold(items));
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].times, 13);
        assert!(
            matches!(&out[0].what, What::File { path, files: Some(12), .. } if path == "/a/"),
            "{:?}",
            out[0].what
        );
    }

    #[test]
    fn what_a_rule_matched_comes_before_the_limit() {
        let mut items: Vec<Item> = (0..3000).map(|i| file(i, &format!("/{i}/x"), 2)).collect();
        items.push(file(9000, "/late", 0));
        items.push(file(9001, "/later", 1));
        let (out, more) = fit(items);
        assert_eq!((out.len(), more), (MOST_LINES, 1002));
        assert_eq!(out.last().map(|i| i.at), Some(9001));
        assert!(out.is_sorted_by_key(|i| i.at));
    }
}
