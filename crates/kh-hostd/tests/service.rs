//! A request from an agent's account to the end of its run, with a Keyholder that can lie.
//!
//! Needs root and cgroup v2, like `root.rs`. The agent is the account `nobody`, in a process of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Cgroups, Key, ORIGIN, copy, host, root, safe_dir, script};
use kh_core::activity::Batch;
use kh_core::id::{HostId, IdentityId, RootRunId};
use kh_core::root::talk::{Ask, MAX_ASK_BYTES, MAX_SAY_BYTES, Say, What, receive, send};
use kh_core::root::{RunDoc, Section};
use kh_hostd::recording::{Ready, Stop};
use kh_hostd::records::{Records, Report};
use kh_hostd::run::Runner;
use kh_hostd::service::{Net, Service};
use kh_hostd::trust::{Trust, TrustFile};
use kh_hostd::wire::{Call, NewPolicy, Reply};
use kh_proof::enrol::Answer;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

/// How the stand-in Keyholder behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mood {
    Honest,
    /// Says "approved" with a signature over another run.
    Forges,
    /// Says "approved" with no signature.
    JustSaysSo,
    Declines,
    Expires,
    RefusesStart,
    Halted,
    /// Changes the program between the approval and the start.
    Swaps,
    LosesResults,
    TakesNoSummaries,
}

struct Fake {
    mood: Mutex<Mood>,
    key: Mutex<Key>,
    section: Section,
    program: PathBuf,
    run: Mutex<Option<String>>,
    calls: Mutex<Vec<String>>,
    results: Mutex<Vec<Report>>,
}

impl Net for Fake {
    fn call(&self, call: Call) -> Reply {
        let name = serde_json::to_value(&call).unwrap()["call"]
            .as_str()
            .unwrap()
            .to_owned();
        let state = |s: &str, proof| Reply::State {
            state: s.to_owned(),
            proof,
        };
        let mood = *self.mood.lock().unwrap();
        let mut key = self.key.lock().unwrap();
        let mut note = name;
        let reply = match call {
            Call::Policy => Reply::Policy {
                policy: Some(NewPolicy {
                    section: Some(self.section.text()),
                    proof: key.policy(&[&self.section]),
                }),
                passkeys: vec!["pk_1".to_owned()],
                trusts: vec![],
            },
            Call::Ask { run, .. } => {
                *self.run.lock().unwrap() = Some(run);
                state("pending", None)
            }
            Call::Wait { .. } => {
                let mut doc = RunDoc::parse(self.run.lock().unwrap().as_ref().unwrap()).unwrap();
                match mood {
                    Mood::Declines => state("declined", None),
                    Mood::Expires => state("expired", None),
                    Mood::JustSaysSo => state("approved", None),
                    _ => {
                        if mood == Mood::Forges {
                            doc.nonce = "00".repeat(32);
                        }
                        if mood == Mood::Swaps {
                            fs::write(&self.program, "#!/bin/sh\necho other\n").unwrap();
                        }
                        let t = key.terms("root.approve").with("run", doc.text());
                        state("approved", Some(key.sign(&t.text())))
                    }
                }
            }
            Call::Start { .. } if mood == Mood::RefusesStart => Reply::No {
                code: "identity_paused".to_owned(),
            },
            Call::Start { .. } if mood == Mood::Halted => Reply::No {
                code: "lending_halted".to_owned(),
            },
            Call::Result { .. } if mood == Mood::LosesResults => Reply::Unreachable,
            Call::Result { report, .. } => {
                self.results.lock().unwrap().push(report);
                Reply::Done
            }
            Call::Activity { .. } if mood == Mood::TakesNoSummaries => Reply::No {
                code: "batch_out_of_order".to_owned(),
            },
            Call::Status { recording, .. } => {
                note = format!("status {}", recording.unwrap().as_str());
                Reply::Done
            }
            Call::Refused { rule, .. } => {
                note = format!("refused {rule}");
                Reply::Done
            }
            _ => Reply::Done,
        };
        self.calls.lock().unwrap().push(note);
        reply
    }
}

/// Stands in for the recording, which has its own test.
#[derive(Debug, Default)]
struct Gate {
    stopped: AtomicBool,
    /// Whether it had already stopped when the request came.
    before: AtomicBool,
    /// Summaries that Keyholder doesn't have.
    unsent: Mutex<Vec<Batch>>,
}

impl Ready for Gate {
    fn ready(&self, account: &str) -> Result<(), Stop> {
        assert_eq!(account, "nobody");
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Stop::NoDaemon);
        }
        Ok(())
    }

    fn last(&self) -> Result<(), Stop> {
        if self.before.load(Ordering::SeqCst) {
            return Err(Stop::NoDaemon);
        }
        Ok(())
    }

    fn unsent(&self, to: HostId) -> io::Result<Option<Batch>> {
        assert_eq!(to, host(1));
        Ok(self.unsent.lock().unwrap().first().cloned())
    }

    fn delivered(&self, _: HostId, number: u64) -> io::Result<()> {
        assert_eq!(self.unsent.lock().unwrap().remove(0).number, number);
        Ok(())
    }
}

struct World {
    dir: TempDir,
    net: Arc<Fake>,
    service: Arc<Service<Arc<Fake>>>,
    gate: Arc<Gate>,
    _cgroups: Cgroups,
}

impl World {
    fn new(text: &str) -> Self {
        let dir = safe_dir();
        let program = PathBuf::from(script(dir.path(), "job", text));
        let mut key = Key::new("pk_1");
        let section: Section = serde_json::from_value(json!({
            "host": host(1), "serial": 1,
            "accounts": { "nobody": {
                "identity": IdentityId::from_parts(1, [1; 10]).unwrap(), "tasks": ["job", "show"], "one_off": true } },
            "tasks": {
                "job": { "title": "Job", "program": program, "args": ["{who}"],
                    "inputs": { "who": { "type": "name" } }, "timeout_secs": 10 },
                "show": { "title": "Show", "program": program, "args": ["{conf}"],
                    "inputs": { "conf": { "type": "file" } }, "timeout_secs": 10 },
            },
            "alarms": [],
        }))
        .unwrap();
        let mut t = Trust::new(Answer {
            host: host(1),
            name: "web-1".to_owned(),
            origin: ORIGIN.to_owned(),
            rp_id: "keyholder.example".to_owned(),
            passkeys: vec![key.known.clone()],
            server_random: String::new(),
        })
        .unwrap();
        t.add_account("nobody", 65534);
        t.take_policy(&key.policy(&[&section]), Some(&section.text()))
            .unwrap();
        t.accept_policy(&t.pending_mark()).unwrap();
        let trust = TrustFile::new(dir.path().join("trust.json"));
        trust.create(&t).unwrap();
        let net = Arc::new(Fake {
            mood: Mutex::new(Mood::Honest),
            key: Mutex::new(key),
            section,
            program,
            run: Mutex::default(),
            calls: Mutex::default(),
            results: Mutex::default(),
        });
        let cgroups = Cgroups::new();
        let gate = Arc::new(Gate::default());
        let service = Arc::new(Service {
            net: net.clone(),
            trust,
            records: Records::open(&dir.path().join("records")).unwrap(),
            recording: gate.clone(),
            runner: Runner {
                cgroups: cgroups.0.clone(),
                starter: env!("CARGO_BIN_EXE_kh-hostd").into(),
            },
            running: Mutex::default(),
            busy: Mutex::default(),
        });
        Self {
            dir,
            net,
            service,
            gate,
            _cgroups: cgroups,
        }
    }

    fn mood(&self, m: Mood) {
        *self.net.mood.lock().unwrap() = m;
        self.net.calls.lock().unwrap().clear();
    }

    fn called(&self, what: &str) -> bool {
        self.net.calls.lock().unwrap().iter().any(|c| c == what)
    }

    /// Asks as `uid`, from a process of its own, and returns all that the helper says.
    fn ask_as(&self, uid: u32, groups: &[u32], ask: &Ask) -> Vec<Say> {
        let socket = self.dir.path().join("sock");
        let _ = fs::remove_file(&socket);
        let l = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666)).unwrap();
        // The build folder may be closed to others.
        let me = self.dir.path().join("client");
        if !me.exists() {
            copy(&std::env::current_exe().unwrap(), &me);
        }
        // `groups` isn't stable in std, so a small tool sets them. Busybox's has no such option, and there the first
        // one is the main group instead.
        let list: Vec<String> = groups.iter().map(u32::to_string).collect();
        let tool = !groups.is_empty()
            && Command::new("setpriv")
                .args(["--clear-groups", "true"])
                .output()
                .is_ok_and(|o| o.status.success());
        let mut c = if tool {
            let mut c = Command::new("setpriv");
            c.arg(format!("--reuid={uid}"))
                .arg(format!("--regid={uid}"))
                .arg(format!("--groups={}", list.join(",")))
                .arg(&me);
            c
        } else {
            let mut c = Command::new(&me);
            c.gid(groups.first().copied().unwrap_or(uid)).uid(uid);
            c
        };
        c.args(["--exact", "the_agents_side", "--ignored", "--nocapture"])
            .env("KH_TEST_SOCKET", &socket)
            .env("KH_TEST_ASK", serde_json::to_string(ask).unwrap())
            .stdout(Stdio::piped());
        let child = c.spawn().unwrap();
        let (s, _) = l.accept().unwrap();
        self.service.serve(s);
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| {
                l.split_once("SAY ")
                    .map(|(_, j)| serde_json::from_str(j).unwrap())
            })
            .collect()
    }

    fn ask(&self, ask: &Ask) -> Say {
        self.ask_as(65534, &[], ask).pop().unwrap()
    }

    /// Everything the program printed, over all runs.
    fn printed(&self) -> String {
        let mut all = String::new();
        for e in fs::read_dir(self.dir.path().join("records/output")).unwrap() {
            all += &fs::read_to_string(e.unwrap().path()).unwrap();
        }
        all
    }
}

/// Not a test of its own: `ask_as` starts it as another account.
#[test]
#[ignore = "started by the other tests"]
fn the_agents_side() {
    let Some(socket) = std::env::var_os("KH_TEST_SOCKET") else {
        return;
    };
    let ask: Ask = serde_json::from_str(&std::env::var("KH_TEST_ASK").unwrap()).unwrap();
    let mut s = UnixStream::connect(socket).unwrap();
    // The helper may end the connection before it reads anything.
    let _ = send(&mut s, &ask, MAX_ASK_BYTES);
    while let Ok(say) = receive::<Say>(&mut s, MAX_SAY_BYTES) {
        println!("\nSAY {}", serde_json::to_string(&say).unwrap());
    }
}

fn task(name: &str, inputs: &[(&str, &str)], files: &[(&str, &str)]) -> Ask {
    let map = |v: &[(&str, &str)]| -> BTreeMap<String, String> {
        v.iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    };
    Ask {
        reason: "a reason".to_owned(),
        what: What::Task {
            name: name.to_owned(),
            inputs: map(inputs),
        },
        files: map(files),
    }
}

fn job() -> Ask {
    task("job", &[("who", "me")], &[])
}

fn one_off(program: &str, args: &[&str]) -> Ask {
    Ask {
        reason: "a reason".to_owned(),
        what: What::OneOff {
            program: program.to_owned(),
            args: args.iter().map(ToString::to_string).collect(),
        },
        files: BTreeMap::new(),
    }
}

fn rule(s: &Say) -> &str {
    match s {
        Say::Refused { rule, .. } => rule,
        other => panic!("not refused: {other:?}"),
    }
}

#[test]
fn an_approved_run_tells_the_agent_only_its_exit_code() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho secret $1; id -u; exit 4\n");
    let said = w.ask_as(65534, &[], &job());
    assert!(
        matches!(
            said.as_slice(),
            [
                Say::Received,
                Say::Waiting { .. },
                Say::Starting,
                Say::Exited { code: 4 }
            ]
        ),
        "{said:?}"
    );
    assert_eq!(w.printed(), "secret me\n0\n");
    let r = w.net.results.lock().unwrap().pop().unwrap();
    assert_eq!(
        (r.outcome.as_str(), r.exit_code, r.output_bytes),
        ("exited", Some(4), 12)
    );
    assert_eq!(w.service.records.open_run().unwrap(), None);

    // A file goes in as the helper's own copy, and is gone afterwards.
    let w = World::new("#!/bin/sh\nstat -c '%u %a' \"$1\"; cat \"$1\"\n");
    let say = w.ask(&task("show", &[], &[("conf", "a=1\n")]));
    assert_eq!(say, Say::Exited { code: 0 });
    assert_eq!(w.printed(), "0 600\na=1\n");
    let run = RunDoc::parse(w.net.run.lock().unwrap().as_ref().unwrap()).unwrap();
    assert!(
        !Path::new("/run/kh-hostd/in")
            .join(run.id.to_string())
            .exists()
    );
}

#[test]
fn nothing_keyholder_says_replaces_the_owners_signature() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho ran\n");
    w.mood(Mood::Forges);
    assert_eq!(rule(&w.ask(&job())), "approval_not_valid");
    // It wasn't even asked to record a start.
    assert!(!w.called("start"));
    w.mood(Mood::JustSaysSo);
    assert!(matches!(w.ask(&job()), Say::Failed { started: false, .. }));
    w.mood(Mood::Declines);
    assert_eq!(w.ask(&job()), Say::Declined);
    w.mood(Mood::RefusesStart);
    assert_eq!(rule(&w.ask(&job())), "identity_paused");
    w.mood(Mood::Halted);
    let halted = w.ask(&job());
    assert!(
        matches!(&halted, Say::Failed { started: false, message, .. } if message.contains("stopped everything")),
        "{halted:?}"
    );
    w.mood(Mood::Expires);
    assert_eq!(w.ask(&job()), Say::Expired);
    assert!(!w.called("cancel"));
    w.mood(Mood::Swaps);
    assert_eq!(rule(&w.ask(&job())), "program_changed");
    assert!(!w.called("start"));
    assert_eq!(w.printed(), "");
}

#[test]
fn what_is_not_allowed_never_reaches_the_owner_as_a_request() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho ran\n");
    let theirs = w.dir.path().join("theirs");
    fs::write(&theirs, "x").unwrap();
    std::os::unix::fs::chown(&theirs, Some(65534), None).unwrap();
    for (ask, want) in [
        (task("other", &[], &[]), "task_not_allowed"),
        (task("job", &[("who", "a b")], &[]), "input_not_allowed"),
        (task("show", &[], &[("../x", "a")]), "input_not_allowed"),
        (
            task("show", &[], &[("conf", "a\u{202e}b")]),
            "cannot_be_shown",
        ),
        (one_off("/bin/sh", &["-c", "id"]), "command_never_allowed"),
        (one_off("/usr/sbin/useradd", &["eve"]), "alarm"),
        (
            one_off("/usr/bin/cp", &[theirs.to_str().unwrap(), "/srv/x"]),
            "path_can_change",
        ),
        (one_off(theirs.to_str().unwrap(), &[]), "program_not_safe"),
    ] {
        w.mood(Mood::Honest);
        assert_eq!(rule(&w.ask(&ask)), want, "{ask:?}");
        assert!(
            w.called(&format!("refused {want}")) && !w.called("ask"),
            "{want}"
        );
    }
    assert!(!Path::new("/run/kh-hostd/x").exists());
    assert_eq!(w.printed(), "");
}

#[test]
fn only_the_added_account_without_root_groups_is_heard() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho ran\n");
    for uid in [0, 1] {
        assert_eq!(
            rule(w.ask_as(uid, &[], &job()).last().unwrap()),
            "account_not_added"
        );
    }
    assert!(w.net.calls.lock().unwrap().is_empty());
    // The same account, in a process that was given another group.
    let disk = fs::read_to_string("/etc/group").unwrap();
    let disk = disk
        .lines()
        .find_map(|l| l.strip_prefix("disk:x:"))
        .unwrap();
    let disk = disk.split(':').next().unwrap().parse().unwrap();
    for g in [disk, 0] {
        let said = w.ask_as(65534, &[g], &job());
        assert_eq!(rule(said.last().unwrap()), "account_has_root", "{g}");
    }
    w.service
        .trust
        .with(|t| t.remove_account("nobody"))
        .unwrap();
    assert_eq!(rule(&w.ask(&job())), "account_not_added");
}

#[test]
fn each_round_reports_the_recording_and_sends_what_waits() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let batch = |number| Batch {
        number,
        from: 1,
        to: 1,
        ran: vec![],
        more: 0,
        record_sha256: "00".repeat(32),
    };
    *w.gate.unsent.lock().unwrap() = (1..=25).map(batch).collect();
    // Not all at once, and then it says that it can't rest yet.
    assert!(!w.service.tick());
    assert_eq!(w.gate.unsent.lock().unwrap().len(), 5);
    assert!(w.called("status on"));
    w.gate.before.store(true, Ordering::SeqCst);
    w.mood(Mood::Honest);
    assert!(w.service.tick());
    assert!(w.called("status no_daemon"));
    assert!(w.gate.unsent.lock().unwrap().is_empty());
    // One that Keyholder doesn't take stays.
    w.mood(Mood::TakesNoSummaries);
    *w.gate.unsent.lock().unwrap() = vec![batch(26)];
    assert!(w.service.tick());
    assert_eq!(w.gate.unsent.lock().unwrap().len(), 1);
}

#[test]
fn nothing_starts_while_recording_has_stopped() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\ncat /proc/self/loginuid\n");
    let refused = |w: &World| {
        let Say::Failed {
            message, started, ..
        } = w.ask(&job())
        else {
            panic!("it ran");
        };
        assert!(
            message.contains("recording has stopped") && !started,
            "{message}"
        );
        // Keyholder has no start that waits for a result.
        assert!(!w.called("start"));
    };
    // It stopped while the owner was reading.
    w.gate.stopped.store(true, Ordering::SeqCst);
    refused(&w);
    assert!(w.called("ask"));
    // It had stopped before, so the owner isn't asked.
    w.mood(Mood::Honest);
    w.gate.before.store(true, Ordering::SeqCst);
    refused(&w);
    assert!(!w.called("ask"));
    w.gate.stopped.store(false, Ordering::SeqCst);
    w.gate.before.store(false, Ordering::SeqCst);
    assert_eq!(w.ask(&job()), Say::Exited { code: 0 });
    // What a run starts is recorded as this account's too.
    assert_eq!(w.printed(), "65534");
}

#[test]
fn an_undelivered_result_stops_the_next_run() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho ran\n");
    w.mood(Mood::LosesResults);
    assert_eq!(w.ask(&job()), Say::Exited { code: 0 });
    assert!(matches!(w.ask(&job()), Say::Failed { started: false, .. }));
    assert_eq!(w.printed(), "ran\n");
    w.mood(Mood::Honest);
    assert!(w.service.deliver().unwrap());
    assert_eq!(w.net.results.lock().unwrap().len(), 1);
    assert_eq!(w.ask(&job()), Say::Exited { code: 0 });
}

#[test]
fn a_message_over_the_limit_or_out_of_form_is_refused() {
    let mut b = Vec::new();
    let id = RootRunId::from_parts(1, [1; 10]).unwrap();
    send(&mut b, &Say::Waiting { id }, MAX_SAY_BYTES).unwrap();
    assert_eq!(
        receive::<Say>(&mut b.as_slice(), MAX_SAY_BYTES).unwrap(),
        Say::Waiting { id }
    );
    assert!(receive::<Say>(&mut b.as_slice(), 10).is_err());
    assert!(receive::<Say>(&mut &b[..b.len() - 1], MAX_SAY_BYTES).is_err());
    let extra = br#"{"reason":"r","what":{"kind":"task","name":"x","inputs":{}},"account":"root"}"#;
    let mut m = u32::try_from(extra.len()).unwrap().to_be_bytes().to_vec();
    m.extend(extra);
    assert!(receive::<Ask>(&mut m.as_slice(), MAX_ASK_BYTES).is_err());
}
