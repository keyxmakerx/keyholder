//! A request from an agent's account to the end of its run, with a Keyholder that can lie.
//!
//! Needs root and cgroup v2, like `root.rs`. The agent is the account `nobody`, in a process of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use common::{Cgroups, Key, ORIGIN, cgroup_mount, copy, host, root, safe_dir, script};
use kh_core::activity::Batch;
use kh_core::id::{DeliveryId, FolderLoanId, HostId, IdentityId, KeyId, RootRunId};
use kh_core::root::delivery::renewal_list;
use kh_core::root::folder::FolderDoc;
use kh_core::root::talk::{
    Ask, LentFolder, MAX_ASK_BYTES, MAX_SAY_BYTES, Say, What, receive, send,
};
use kh_core::root::{DeliveryDoc, DeliveryRule, RunDoc, Section, SshRule};
use kh_hostd::beside::Beside;
use kh_hostd::console::Console;
use kh_hostd::daemon::Place;
use kh_hostd::deliver::Systemd;
use kh_hostd::deliver::keeper::{self, Deliveries};
use kh_hostd::folders::Folders;
use kh_hostd::folders::keeper::{Keeper, Watch};
use kh_hostd::folders::walk::{Pin, open_real};
use kh_hostd::recording::files::Files;
use kh_hostd::recording::{Ready, Stop};
use kh_hostd::records::{Records, Report};
use kh_hostd::run::Runner;
use kh_hostd::service::{Net, Service};
use kh_hostd::trust::{Trust, TrustFile};
use kh_hostd::wire::{Call, FolderReport, NewPolicy, Order, Reply};
use kh_proof::enrol::Answer;
use kh_seal::{Purpose, seal};
use serde_json::json;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tempfile::TempDir;

/// How the stand-in Keyholder behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mood {
    Honest,
    /// Says "approved" with a signature over another run.
    Forges,
    Stretches,
    /// Says "approved" with no signature.
    JustSaysSo,
    Declines,
    Expires,
    RefusesStart,
    Halted,
    /// Changes the program between the approval and the start.
    Swaps,
    /// Doesn't know the machine any more.
    Forgets,
    LosesResults,
    TakesNoSummaries,
    /// Doesn't answer about folders.
    Away,
    /// Says that its broker is somewhere else now.
    Moves,
    /// Has no broker.
    Alone,
    /// Its broker seals the value for another delivery.
    Mixes,
}

thread_local! {
    /// How far this test's clock is ahead.
    static AHEAD: Cell<u64> = const { Cell::new(0) };
}

fn clock() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec;
    u64::try_from(now).unwrap() + AHEAD.get()
}

struct Fake {
    mood: Mutex<Mood>,
    key: Mutex<Key>,
    section: Section,
    program: PathBuf,
    run: Mutex<Option<String>>,
    calls: Arc<Mutex<Vec<String>>>,
    results: Mutex<Vec<Report>>,
    folder: Mutex<Option<String>>,
    delivery: Mutex<Option<String>>,
    /// The delivery that it takes the place of.
    renews: Mutex<Option<DeliveryId>>,
    /// What to do about the folder.
    order: Mutex<&'static str>,
    told: Mutex<Vec<FolderReport>>,
    /// What the owner signed about the recording. It stays there, as if Keyholder never took an answer.
    orders: Mutex<Vec<Order>>,
}

fn folder_state(state: &str, order: &str) -> Reply {
    Reply::Folder {
        state: state.to_owned(),
        order: order.to_owned(),
        minutes: None,
        proof: None,
    }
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
            Call::Policy if mood == Mood::Forgets => Reply::No {
                code: "unauthorized".to_owned(),
            },
            Call::Policy => Reply::Policy {
                policy: Some(NewPolicy {
                    section: Some(self.section.text()),
                    proof: key.policy(&[&self.section]),
                }),
                passkeys: vec!["pk_1".to_owned()],
                trusts: vec![],
                broker: match mood {
                    Mood::Alone => None,
                    Mood::Moves => Some("https://other.example".to_owned()),
                    _ => Some(BROKER.to_owned()),
                },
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
            Call::FolderAsk { folder, .. } => {
                *self.folder.lock().unwrap() = Some(folder);
                folder_state("pending", "wait")
            }
            Call::FolderWait { .. } | Call::FolderReport { .. } if mood == Mood::Away => {
                Reply::Unreachable
            }
            Call::FolderWait { wait: true, .. } if mood == Mood::Declines => {
                folder_state("declined", "end")
            }
            Call::FolderWait { wait: true, .. } => {
                let doc = self.folder.lock().unwrap().clone().unwrap();
                let (minutes, signed) = match mood {
                    Mood::Forges => (30, "9"),
                    // More than was asked, with the owner's real signature.
                    Mood::Stretches => (61, "61"),
                    _ => (30, "30"),
                };
                let t = key.terms("grant.approve").with("folder", doc);
                Reply::Folder {
                    state: "approved".to_owned(),
                    order: "lend".to_owned(),
                    minutes: Some(minutes),
                    proof: Some(key.sign(&t.with("minutes", signed).text())),
                }
            }
            Call::FolderWait { .. } => folder_state("approved", *self.order.lock().unwrap()),
            Call::FolderStart { .. } if mood == Mood::RefusesStart => Reply::No {
                code: "recording_stopped".to_owned(),
            },
            Call::FolderRefused { rule, .. } => {
                note = format!("folder refused {rule}");
                Reply::Done
            }
            Call::FolderReport { report, .. } => {
                self.told.lock().unwrap().push(report);
                Reply::Done
            }
            Call::DeliveryAsk {
                delivery, renews, ..
            } => {
                *self.renews.lock().unwrap() = renews;
                *self.delivery.lock().unwrap() = Some(delivery);
                Reply::Delivery {
                    state: "pending".to_owned(),
                    order: "wait".to_owned(),
                    broker: Some(BROKER.to_owned()),
                    proof: None,
                }
            }
            Call::DeliveryWait { .. } => {
                let doc = self.delivery.lock().unwrap().clone().unwrap();
                let signed = if mood == Mood::Forges {
                    doc.replace("site.service", "evil.service")
                } else {
                    doc.clone()
                };
                let t = if self.renews.lock().unwrap().is_some() {
                    let rule = DeliveryDoc::parse(&doc).unwrap().rule;
                    key.terms("delivery.renew")
                        .with("key", rule.key.to_string())
                        .with("deliveries", renewal_list([signed.as_str(), "another's"]))
                } else {
                    key.terms("delivery.approve").with("delivery", signed)
                };
                let (state, order) = match mood {
                    Mood::Declines => ("declined", "remove"),
                    _ => ("approved", "fetch"),
                };
                Reply::Delivery {
                    state: state.to_owned(),
                    order: order.to_owned(),
                    // Only what the owner accepted counts.
                    broker: Some("https://other.example".to_owned()),
                    proof: (mood != Mood::JustSaysSo).then(|| key.sign(&t.text())),
                }
            }
            Call::DeliveryFetch { .. } if mood == Mood::RefusesStart => Reply::No {
                code: "delivery_not_allowed".to_owned(),
            },
            Call::DeliveryFetch { id, broker } => {
                assert_eq!(broker, BROKER);
                let text = self.delivery.lock().unwrap().clone().unwrap();
                let doc = DeliveryDoc::parse(&text).unwrap();
                assert_eq!(doc.id, id);
                let mut public = [0; 32];
                for (i, b) in public.iter_mut().enumerate() {
                    *b = u8::from_str_radix(&doc.seal_to[i * 2..i * 2 + 2], 16).unwrap();
                }
                let purpose = Purpose {
                    host: doc.host,
                    delivery: id,
                    document: if mood == Mood::Mixes { "{}" } else { &text },
                };
                let sealed = seal(&public, purpose, b"the value").unwrap();
                Reply::Sealed {
                    sealed: STANDARD.encode(sealed),
                }
            }
            Call::DeliveryRefused { rule, .. } => {
                note = format!("delivery refused {rule}");
                Reply::Done
            }
            Call::DeliveryReport { report, .. } => {
                note = format!("delivery {}", serde_json::to_string(&report).unwrap());
                Reply::Done
            }
            Call::Orders => Reply::Orders {
                orders: self.orders.lock().unwrap().clone(),
            },
            Call::Answered { answer, .. } => {
                note = format!("answered {}", serde_json::to_string(&answer).unwrap());
                Reply::Done
            }
            _ => Reply::Done,
        };
        self.calls.lock().unwrap().push(note);
        reply
    }
}

const BROKER: &str = "https://broker.example";

/// Stands in for the recording, which has its own test.
#[derive(Debug, Default)]
struct Gate {
    stopped: AtomicBool,
    /// Whether it had already stopped when the request came.
    before: AtomicBool,
    /// Keyholder is on this machine.
    beside: AtomicBool,
    /// Summaries that Keyholder doesn't have.
    unsent: Mutex<Vec<Batch>>,
}

impl Ready for Gate {
    fn ready(&self, account: &str) -> Result<(), Stop> {
        assert_eq!(account, "nobody");
        if self.stopped.load(Ordering::SeqCst) {
            return Err(Stop::NoDaemon);
        }
        self.apart()
    }

    fn last(&self) -> Result<(), Stop> {
        if self.before.load(Ordering::SeqCst) {
            return Err(Stop::NoDaemon);
        }
        self.apart()
    }

    fn apart(&self) -> Result<(), Stop> {
        if self.beside.load(Ordering::SeqCst) {
            return Err(Stop::Beside("Keyholder is here".to_owned()));
        }
        Ok(())
    }

    fn address_here(&self, _: bool) {}

    fn unsent(&self, to: HostId) -> io::Result<Option<Batch>> {
        assert_eq!(to, host(1));
        Ok(self.unsent.lock().unwrap().first().cloned())
    }

    fn delivered(&self, _: HostId, number: u64) -> io::Result<()> {
        assert_eq!(self.unsent.lock().unwrap().remove(0).number, number);
        Ok(())
    }

    fn lost(&self) -> io::Result<Option<u64>> {
        Ok(Some(7))
    }

    fn seen(&self, at: u64) -> io::Result<bool> {
        Ok(at == 7)
    }

    fn changes(&self, _: FolderLoanId) -> io::Result<kh_core::activity::Answer> {
        Ok(kh_core::activity::Answer::Changes {
            files: Vec::new(),
            more: 0,
        })
    }
}

/// Stands in for the record of what is done with files. It notes when it is called, and whether anyone had access
/// then.
#[derive(Debug)]
struct Eye {
    calls: Arc<Mutex<Vec<String>>>,
    folder: PathBuf,
    broken: AtomicBool,
    /// The last look at a folder doesn't end while this is set.
    slow: AtomicBool,
    /// What it was told that the loan leaves out.
    out: Mutex<std::collections::HashSet<u64>>,
}

impl Eye {
    fn note(&self, what: &str) -> io::Result<()> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let open = is_open(&self.folder);
        self.calls.lock().unwrap().push(format!("{what} {open}"));
        Ok(())
    }
}

impl Watch for Eye {
    fn watch(&self, _: &FolderDoc, _: &OwnedFd) -> io::Result<()> {
        self.note("watch")
    }
    fn leaves_out(&self, _: FolderLoanId, _: &Path, inodes: std::collections::HashSet<u64>) {
        *self.out.lock().unwrap() = inodes;
    }
    fn settle(&self, _: FolderLoanId) -> io::Result<()> {
        self.note("settle")?;
        while self.slow.load(Ordering::SeqCst) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(())
    }
    fn unwatch(&self, _: FolderLoanId) -> io::Result<()> {
        self.note("unwatch")
    }
}

/// Whether the folder's rights name any account by itself.
fn is_open(folder: &Path) -> bool {
    rustix::fs::getxattr(folder, "system.posix_acl_access", &mut [0u8; 1024][..]).is_ok()
}

/// A folder of an ordinary account's, where the owner could keep one.
fn sams_folder() -> TempDir {
    let d = tempfile::Builder::new()
        .prefix("kh-helper-test-")
        .tempdir_in("/srv")
        .unwrap();
    for (name, text) in [("site/index.html", "hello"), ("site/.env", "KEY=1")] {
        let p = d.path().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).unwrap();
        chown(&p, Some(SAM), Some(SAM)).unwrap();
    }
    for p in [d.path().to_owned(), d.path().join("site")] {
        fs::set_permissions(&p, fs::Permissions::from_mode(0o750)).unwrap();
        chown(&p, Some(SAM), Some(SAM)).unwrap();
    }
    d
}

struct World {
    dir: TempDir,
    sams: TempDir,
    eye: Arc<Eye>,
    net: Arc<Fake>,
    service: Arc<Service<Arc<Fake>>>,
    gate: Arc<Gate>,
    _cgroups: Cgroups,
    /// Where the agent runs, as in a login. The helper never freezes the cgroup that it is in itself.
    login: Cgroups,
    /// All of these tests use the same account, and the end of a loan can end every program of it.
    _alone: MutexGuard<'static, ()>,
}

/// The owner of the folder. No such account has to be there.
const SAM: u32 = 54_050;

/// Where the helper keeps its own things. Only root can enter.
fn state(dir: &TempDir) -> PathBuf {
    let d = dir.path().join("state");
    if !d.exists() {
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

/// Values delivered to `site.service`, by a stand-in for systemd, as `bin`, which nothing else runs as. `deliver.rs` has more of it.
fn deliveries(dir: &TempDir) -> Deliveries {
    let at = |n: &str| dir.path().join(n);
    if !at("units").exists() {
        fs::create_dir(at("units")).unwrap();
        fs::write(at("units/site.service"), "[Service]\n").unwrap();
        let text = format!(
            "#!/bin/sh\ncase \"$1\" in --version) echo systemd 255;; show) cat <<E\nId=site.service\nLoadState=loaded\n\
             NeedDaemonReload=no\nDynamicUser=no\nUser=bin\nFragmentPath={}\nExecStart={{ path=/bin/sh ; \
             argv[]=/bin/sh ; ignore_errors=no ; pid=0 }}\nE\nesac\n",
            at("units/site.service").display()
        );
        script(dir.path(), "systemctl", &text);
        let none = r#"#!/bin/sh
echo '{"type":"a(ss)","data":[]}'
"#;
        script(dir.path(), "busctl", none);
    }
    let systemd = Systemd {
        systemctl: at("systemctl"),
        busctl: at("busctl"),
        creds: None,
        dropins: at("units"),
        units: vec![at("units")],
        cgroups: at("none"),
        credstore: at("store"),
    };
    let files = Files::new(at("files"), at("places"));
    Deliveries::start(state(dir).join("deliveries"), Some(systemd), files, clock).unwrap()
}

fn folders(dir: &TempDir) -> Folders {
    Folders {
        records: state(dir).join("folders"),
        places: dir.path().join("places"),
        cgroups: cgroup_mount(),
    }
}

impl World {
    fn new(text: &str) -> Self {
        Self::with(text, false)
    }

    /// `delivers` puts a delivery in the rules.
    fn with(text: &str, delivers: bool) -> Self {
        static ONE: Mutex<()> = Mutex::new(());
        let alone = ONE.lock().unwrap_or_else(PoisonError::into_inner);
        let dir = safe_dir();
        let sams = sams_folder();
        let program = PathBuf::from(script(dir.path(), "job", text));
        let mut key = Key::new("pk_1");
        let mut section: Section = serde_json::from_value(json!({
            "host": host(1), "serial": 1,
            "accounts": { "nobody": {
                "identity": IdentityId::from_parts(1, [1; 10]).unwrap(), "tasks": ["job", "show"], "one_off": true,
                "folders": { sams.path().to_str().unwrap(): { "write": true, "max_minutes": 60 } } } },
            "tasks": {
                "job": { "title": "Job", "program": program, "args": ["{who}"],
                    "inputs": { "who": { "type": "name" } }, "timeout_secs": 10 },
                "show": { "title": "Show", "program": program, "args": ["{conf}"],
                    "inputs": { "conf": { "type": "file" } }, "timeout_secs": 10 },
            },
            "alarms": [],
        }))
        .unwrap();
        if delivers {
            let to = json!({ "key": KeyId::from_parts(1, [3; 10]).unwrap(), "key_name": "db-password",
                "service": "site.service", "to": { "as": "credential", "name": "db_password" }, "restart": false });
            let rule = serde_json::from_value(to).unwrap();
            section.deliveries.insert("site-db".to_owned(), rule);
            let nobody = section.accounts.get_mut("nobody").unwrap();
            nobody.deliveries.insert("site-db".to_owned());
        }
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
        let pin = Pin::of(open_real(sams.path().to_str().unwrap()).unwrap()).unwrap();
        t.pin_folders([(sams.path().to_str().unwrap().to_owned(), pin)].into());
        let trust = TrustFile::new(state(&dir).join("trust.json"));
        trust.create(&t).unwrap();
        let net = Arc::new(Fake {
            mood: Mutex::new(Mood::Honest),
            key: Mutex::new(key),
            section,
            program,
            run: Mutex::default(),
            calls: Arc::default(),
            results: Mutex::default(),
            folder: Mutex::default(),
            delivery: Mutex::default(),
            renews: Mutex::default(),
            order: Mutex::new("lend"),
            told: Mutex::default(),
            orders: Mutex::default(),
        });
        let eye = Arc::new(Eye {
            calls: net.calls.clone(),
            folder: sams.path().join("site"),
            broken: AtomicBool::default(),
            slow: AtomicBool::new(false),
            out: Mutex::default(),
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
            keeper: Keeper::start(folders(&dir), eye.clone(), clock)
                .unwrap()
                .into(),
            running: Mutex::default(),
            busy: Mutex::default(),
            deliveries: deliveries(&dir).into(),
        });
        Self {
            dir,
            sams,
            eye,
            net,
            service,
            gate,
            _cgroups: cgroups,
            login: Cgroups::new(),
            _alone: alone,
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
        fs::write(self.login.0.join("cgroup.procs"), child.id().to_string()).unwrap();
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

    drop(w);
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
fn a_no_from_keyholder_is_not_taken_for_silence() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\necho ran\n");
    w.mood(Mood::Forgets);
    let e = w.service.refresh().unwrap_err();
    assert_ne!(e.kind(), std::io::ErrorKind::NotConnected);
    assert!(e.to_string().contains("doesn't know this machine"), "{e}");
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
        files: Vec::new(),
        more_files: 0,
        floods: Vec::new(),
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
fn nothing_starts_beside_keyholder_and_what_is_open_closes() {
    if !root() {
        return;
    }
    let w = World::with("#!/bin/sh\n", true);
    w.service
        .trust
        .with(|t| t.pin_broker(BROKER.to_owned()))
        .unwrap();
    let f = w.lend();
    let see = format!("cat {}/index.html", f.place);
    assert_eq!(w.later(1), ["opened"]);
    assert!(as_ai(&see).is_some());

    // Keyholder came later. What was open is closed, and the owner isn't asked for anything new.
    w.gate.beside.store(true, Ordering::SeqCst);
    assert_eq!(w.later(1), ["closed beside_keyholder"]);
    assert!(as_ai(&see).is_none() && w.list()[0].closed);
    w.mood(Mood::Honest);
    let value = about(What::Delivery {
        name: "site-db".to_owned(),
    });
    let other = w.sams.path().join("site");
    for said in [w.ask(&job()), w.folder(&other, false, &[]), w.ask(&value)] {
        let Say::Refused { rule, message } = said else {
            panic!("{said:?}");
        };
        assert_eq!(rule, "beside_keyholder");
        assert!(message.contains("Keyholder is here"), "{message}");
    }
    for c in ["ask", "folder_ask", "delivery_ask", "start"] {
        assert!(!w.called(c), "{c}");
    }
    w.gate.beside.store(false, Ordering::SeqCst);
    assert_eq!(w.later(40), ["opened"]);
    assert_eq!(w.ask(&job()), Say::Exited { code: 0 });
}

#[test]
fn only_the_owner_at_the_console_can_say_that_a_vault_is_another_one() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let m = tempfile::tempdir().unwrap();
    fs::create_dir(m.path().join("proc")).unwrap();
    let place = Place {
        beside: Beside::at(m.path()),
        ..w.place()
    };
    let console = |typed: &'static str, doctor: bool| {
        let mut out = Vec::new();
        let mut from = typed.as_bytes();
        let mut c = Console {
            from: &mut from,
            to: &mut out,
        };
        let r = if doctor {
            c.doctor(&place).map(|_| ())
        } else {
            c.trust_other_vault(&place)
        };
        (String::from_utf8(out).unwrap(), r.is_ok())
    };
    let accepted = || w.service.trust.with(|t| t.other_vault()).unwrap();
    let doctor = || console("", true).0;
    assert!(doctor().contains("ok       no sign of Keyholder"));
    // There is nothing to say yes to.
    assert!(console("yes\n", false).0.contains("No vault was found") && !accepted());

    let volumes = m.path().join("var/lib/docker/volumes");
    fs::create_dir_all(volumes.join("team/_data/raft")).unwrap();
    fs::write(volumes.join("team/_data/vault.db"), "").unwrap();
    let text = doctor();
    assert!(
        text.contains("PROBLEM  the Docker volume team holds a vault's data")
            && text.contains("trust other-vault"),
        "{text}"
    );
    assert!(!console("no\n", false).1 && !accepted());
    assert!(console("yes\n", false).1 && accepted());
    let text = doctor();
    assert!(
        text.contains("note     the Docker volume team") && text.contains("note     you said"),
        "{text}"
    );

    // That says nothing about Keyholder.
    fs::create_dir_all(volumes.join("k_kh-data/_data")).unwrap();
    fs::write(volumes.join("k_kh-data/_data/keyholder.sqlite3"), "").unwrap();
    let text = doctor();
    assert!(
        text.contains("PROBLEM  the Docker volume k_kh-data holds Keyholder's database")
            && text.contains("docker volume rm"),
        "{text}"
    );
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

fn about(what: What) -> Ask {
    Ask {
        reason: "a reason".to_owned(),
        what,
        files: BTreeMap::new(),
    }
}

impl World {
    fn site(&self) -> PathBuf {
        self.sams.path().join("site")
    }

    fn folder(&self, path: &Path, write: bool, include: &[&str]) -> Say {
        self.ask(&about(What::Folder {
            path: path.to_str().unwrap().to_owned(),
            write,
            minutes: 60,
            include: include.iter().map(ToString::to_string).collect(),
        }))
    }

    fn lend(&self) -> LentFolder {
        match self.folder(&self.site(), true, &[]) {
            Say::Lent { folder } => folder,
            other => panic!("not lent: {other:?}"),
        }
    }

    fn list(&self) -> Vec<LentFolder> {
        match self.ask(&about(What::FolderList)) {
            Say::Folders { folders } => folders,
            other => panic!("{other:?}"),
        }
    }

    /// Goes on by some seconds, and returns what Keyholder has heard since the last time.
    fn later(&self, secs: u64) -> Vec<String> {
        AHEAD.set(AHEAD.get() + secs);
        while self.service.keep_folders() {
            self.service.keeper.wait();
        }
        let told = std::mem::take(&mut *self.net.told.lock().unwrap());
        told.into_iter()
            .map(|r| match r {
                FolderReport::Opened => "opened".to_owned(),
                FolderReport::Closed { why } => format!("closed {why}"),
                FolderReport::Stuck => "stuck".to_owned(),
                FolderReport::Ended {
                    why, handed_over, ..
                } => format!("ended {why} {handed_over}"),
            })
            .collect()
    }

    fn order(&self, o: &'static str) {
        *self.net.order.lock().unwrap() = o;
    }

    /// The helper ends without a word, and a new one starts.
    fn again(self) -> Self {
        let Self {
            dir,
            sams,
            eye,
            net,
            service,
            gate,
            _cgroups,
            login,
            _alone,
        } = self;
        let Service {
            net: way,
            trust,
            records,
            recording,
            runner,
            keeper,
            ..
        } = Arc::into_inner(service).unwrap();
        // Two at once would undo each other's work.
        Keeper::start(folders(&dir), eye.clone(), clock).unwrap_err();
        drop(keeper);
        let service = Arc::new(Service {
            net: way,
            trust,
            records,
            recording,
            runner,
            keeper: Keeper::start(folders(&dir), eye.clone(), clock)
                .unwrap()
                .into(),
            running: Mutex::default(),
            busy: Mutex::default(),
            deliveries: deliveries(&dir).into(),
        });
        Self {
            dir,
            sams,
            eye,
            net,
            service,
            gate,
            _cgroups,
            login,
            _alone,
        }
    }

    /// The owner's side of this very machine.
    fn place(&self) -> Place {
        let d = self.dir.path();
        Place {
            state: state(&self.dir),
            run: d.join("run"),
            socket: d.join("sock"),
            places: d.join("places"),
            program: d.join("none"),
            net_program: d.join("none"),
            net_ids: None,
            systemd: None,
            beside: Beside::allowed(),
        }
    }
}

/// What a command of the AI's prints, or nothing if it fails.
fn as_ai(script: &str) -> Option<String> {
    let o = Command::new("/bin/sh")
        .args(["-c", script])
        .uid(65534)
        .gid(65534)
        .output()
        .unwrap();
    o.status
        .success()
        .then(|| String::from_utf8(o.stdout).unwrap())
}

#[test]
fn a_delivery_ends_as_the_owner_and_the_broker_have_it() {
    if !root() {
        return;
    }
    let w = World::with("#!/bin/sh\n", true);
    let kept = w.dir.path().join("store/site-db");
    let ask = |name: &str| {
        let mut a = about(What::Delivery {
            name: name.to_owned(),
        });
        a.reason = "a reason".to_owned();
        w.ask_as(65534, &[], &a)
    };
    let end = || ask("site-db").pop().unwrap();
    let why = |s: &str| {
        w.service.deliveries.tell(&w.net);
        w.called(&format!(
            "delivery {{\"state\":\"removed\",\"why\":\"{s}\"}}"
        ))
    };
    w.mood(Mood::Honest);
    assert_eq!(rule(&end()), "broker_not_accepted");
    assert!(!w.called("delivery_ask"));
    w.service
        .trust
        .with(|t| t.pin_broker(BROKER.to_owned()))
        .unwrap();
    w.mood(Mood::Forges);
    assert_eq!(rule(&end()), "approval_not_valid");
    assert!(!w.called("delivery_fetch") && why("approval_not_valid"));
    w.mood(Mood::JustSaysSo);
    assert!(matches!(end(), Say::Failed { started: false, .. }));
    w.mood(Mood::Declines);
    assert_eq!(end(), Say::Declined);
    w.mood(Mood::Alone);
    assert!(matches!(end(), Say::Failed { started: false, .. }));
    assert!(!w.called("delivery_ask"));
    // Nor is anyone asked while the owner hasn't accepted where the broker is.
    w.mood(Mood::Moves);
    assert_eq!(rule(&end()), "broker_changed");
    assert!(w.called("delivery refused broker_changed") && !w.called("delivery_ask"));
    for m in [Mood::RefusesStart, Mood::Mixes] {
        w.mood(m);
        assert_eq!(rule(&end()), "fetch_failed");
        assert!(why("fetch_failed"));
    }
    w.mood(Mood::Honest);
    assert_eq!(rule(&ask("other").pop().unwrap()), "delivery_not_allowed");
    assert!(w.called("delivery refused delivery_not_allowed"));
    assert!(!kept.exists());

    let said = ask("site-db");
    let [
        Say::Received,
        Say::DeliveryWaiting { id },
        Say::Starting,
        Say::Delivered { delivery },
    ] = said.as_slice()
    else {
        panic!("{said:?}")
    };
    assert_eq!(delivery.id, Some(*id));
    assert_eq!(delivery.place, "$CREDENTIALS_DIRECTORY/db_password");
    assert_eq!(fs::read(&kept).unwrap(), b"the value");
    assert!(!serde_json::to_string(&said).unwrap().contains("the value"));
    let list = w.ask(&about(What::DeliveryList));
    assert!(matches!(&list, Say::Deliveries { deliveries } if deliveries[0] == **delivery));

    // The owner wants it again, after the key changed. Whatever goes wrong, the old value stays.
    let stands = || keeper::all(&state(&w.dir).join("deliveries")).unwrap();
    for (mood, fetches) in [
        (Mood::Forges, false),
        (Mood::JustSaysSo, false),
        (Mood::Declines, false),
        (Mood::Alone, false),
        (Mood::Moves, false),
        (Mood::RefusesStart, true),
        (Mood::Mixes, true),
    ] {
        w.mood(mood);
        fs::write(&kept, b"the old value").unwrap();
        w.service.deliver_again(*id);
        assert_eq!(w.called("delivery_fetch"), fetches, "{mood:?}");
        assert_eq!(fs::read(&kept).unwrap(), b"the old value");
        assert!(matches!(&stands()[..], [(one, _)] if one == id));
    }
    w.mood(Mood::Honest);
    let held = w.service.deliveries.renewing(*id).unwrap();
    w.service.deliver_again(*id);
    assert!(!w.called("delivery_ask"), "it is on its way already");
    drop(held);
    w.service.deliver_again(*id);
    assert_eq!(*w.net.renews.lock().unwrap(), Some(*id));
    assert_eq!(fs::read(&kept).unwrap(), b"the value");
    let now = stands();
    assert!(matches!(&now[..], [(one, _)] if one != id));
    assert!(why("replaced"));
    // The one that it replaced can't be made again.
    w.mood(Mood::Honest);
    w.service.deliver_again(*id);
    assert!(!w.called("delivery_ask"));

    // With no service running, the console removes it itself.
    let mut place = w.place();
    place.systemd = Some(Systemd {
        systemctl: w.dir.path().join("systemctl"),
        busctl: w.dir.path().join("busctl"),
        creds: None,
        dropins: w.dir.path().join("units"),
        units: vec![w.dir.path().join("units")],
        cgroups: w.dir.path().join("none"),
        credstore: w.dir.path().join("store"),
    });
    let mut out = Vec::new();
    let mut c = Console {
        from: &mut io::empty(),
        to: &mut out,
    };
    c.delivery_end(&place, "d_1").unwrap_err();
    drop(w.service);
    c.delivery_end(&place, "all").unwrap();
    assert!(!kept.exists());
}

#[test]
fn a_folder_opens_for_the_approved_time_and_its_owner_gets_the_files() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let f = w.lend();
    assert!(f.write && !f.closed && f.minutes_left == 30, "{f:?}");
    assert_eq!(w.list(), std::slice::from_ref(&f));
    let p = &f.place;
    assert_eq!(
        as_ai(&format!("cat {p}/index.html; echo new > {p}/new")).unwrap(),
        "hello"
    );
    assert_eq!(as_ai(&format!("cat {p}/.env")), None);
    let env = fs::metadata(w.eye.folder.join(".env")).unwrap();
    let env = std::os::unix::fs::MetadataExt::ino(&env);
    assert_eq!(*w.eye.out.lock().unwrap(), [env].into());
    assert_eq!(w.later(1), ["opened"]);
    assert_eq!(w.later(29 * 60), [""; 0]);
    assert_eq!(w.later(60), ["ended time_up 1"]);
    assert_eq!(as_ai(&format!("ls {p}")), None);
    assert_eq!(fs::metadata(w.site().join("new")).unwrap().uid(), SAM);
    assert_eq!(w.list(), []);
    assert_eq!(folders(&w.dir).all().unwrap(), []);
    // Nothing is open before it is watched and Keyholder has recorded the start, and the last look comes when nobody
    // can write any more.
    let calls = w.net.calls.lock().unwrap();
    let main: Vec<&str> = calls
        .iter()
        .map(String::as_str)
        .filter(|c| c.contains("watch") || c.contains("settle") || *c == "folder_start")
        .collect();
    let all = [
        "watch false",
        "folder_start",
        "settle false",
        "unwatch false",
    ];
    assert_eq!(main, all);
}

#[test]
fn a_folder_closes_when_something_stops_and_opens_again() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let f = w.lend();
    let see = format!("cat {}/index.html", f.place);
    assert_eq!(w.later(1), ["opened"]);

    w.gate.before.store(true, Ordering::SeqCst);
    assert_eq!(w.later(1), ["closed recording_stopped"]);
    assert!(as_ai(&see).is_none() && w.list()[0].closed);
    w.gate.before.store(false, Ordering::SeqCst);
    // Recording has to pass its whole test, not only the last look.
    w.eye.broken.store(true, Ordering::SeqCst);
    assert_eq!(w.later(40), [""; 0]);
    w.eye.broken.store(false, Ordering::SeqCst);
    assert_eq!(w.later(40), ["opened"]);
    assert!(as_ai(&see).is_some());

    w.order("close");
    assert_eq!(w.later(10), ["closed halted"]);
    w.order("lend");
    assert_eq!(w.later(40), ["opened"]);

    w.mood(Mood::Away);
    assert_eq!(w.later(4 * 60), [""; 0]);
    assert!(as_ai(&see).is_some());
    assert_eq!(w.later(2 * 60), [""; 0]);
    assert!(as_ai(&see).is_none());
    w.mood(Mood::Honest);
    assert_eq!(
        w.later(40),
        ["closed keyholder_unreachable", "opened"],
        "it hears of both once it is back"
    );

    w.order("end");
    assert_eq!(w.later(10), ["ended taken_back 0"]);
}

#[test]
fn the_ai_gives_a_folder_back_and_another_cannot() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let f = w.lend();
    let other = FolderLoanId::from_parts(1, [7; 10]).unwrap();
    assert_eq!(
        rule(&w.ask(&about(What::FolderDone { id: other }))),
        "not_lent"
    );
    assert!(!w.service.keeper.give_back("someone", f.id));
    let (service, over) = (w.service.clone(), Arc::new(AtomicBool::new(false)));
    let (stop, begun) = (over.clone(), std::time::Instant::now());
    let keeper = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) && begun.elapsed().as_secs() < 60 {
            service.keep_folders();
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    });
    let say = w.ask(&about(What::FolderDone { id: f.id }));
    over.store(true, Ordering::SeqCst);
    keeper.join().unwrap();
    assert_eq!(say, Say::GivenBack);
    assert!(!is_open(&w.site()));
}

#[test]
fn one_folder_never_keeps_another_open() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let docs = w.sams.path().join("docs");
    fs::create_dir(&docs).unwrap();
    chown(&docs, Some(SAM), Some(SAM)).unwrap();
    let first = w.lend();
    assert!(matches!(w.folder(&docs, true, &[]), Say::Lent { .. }));
    assert_eq!(w.later(1), ["opened", "opened"]);
    let soon = |what: &str, done: &dyn Fn() -> bool| {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("not in 10 seconds: {what}");
    };

    // The AI can make the last look at a folder take as long as it likes.
    w.eye.slow.store(true, Ordering::SeqCst);
    assert!(w.service.keeper.give_back("nobody", first.id));
    w.service.keep_folders();
    soon("as good as over for the AI", &|| {
        w.service.keeper.stuck(first.id).is_none()
    });
    assert!(!is_open(&w.site()) && is_open(&docs));
    assert_eq!(w.list().len(), 1);

    AHEAD.set(AHEAD.get() + 31 * 60);
    w.service.keep_folders();
    soon("the time is up", &|| !is_open(&docs));
    // A helper that starts now would know that the first is over, though it has time left.
    let stop = state(&w.dir).join(format!("folders/{}.stop", first.id));
    assert_eq!(fs::read_to_string(stop).unwrap(), "\"given_back\"");

    w.eye.slow.store(false, Ordering::SeqCst);
    w.service.keeper.wait();
    let mut told = w.later(1);
    told.sort_unstable();
    assert_eq!(told, ["ended given_back 0", "ended time_up 0"]);
    assert_eq!(folders(&w.dir).all().unwrap(), []);
}

#[test]
fn a_new_helper_closes_first_and_goes_on_from_there() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let f = w.lend();
    let see = format!("cat {}/index.html", f.place);
    let w = w.again();
    assert!(as_ai(&see).is_none() && !is_open(&w.site()));
    assert_eq!(w.later(1), ["closed helper_restarted", "opened"]);
    assert!(as_ai(&see).is_some());
    // The time went on.
    assert!(w.list()[0].minutes_left <= 30);

    // After a restart of the machine, it ends.
    let until = state(&w.dir).join(format!("folders/{}.until", f.id));
    fs::write(&until, r#"{"boot":"another","secs":99999999999}"#).unwrap();
    let w = w.again();
    w.mood(Mood::Away);
    assert_eq!(w.later(1), [""; 0]);
    assert_eq!(folders(&w.dir).all().unwrap(), []);
    // Its end isn't forgotten with the next one.
    let w = w.again();
    w.mood(Mood::Honest);
    assert_eq!(w.later(1), ["ended machine_restarted 0"]);
    assert_eq!(w.later(1), [""; 0]);
}

#[test]
fn a_folder_stays_closed_unless_everything_is_right() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let site = w.site();
    w.mood(Mood::Forges);
    assert_eq!(rule(&w.folder(&site, true, &[])), "approval_not_valid");
    w.mood(Mood::Stretches);
    assert_eq!(rule(&w.folder(&site, true, &[])), "approval_not_valid");
    assert!(!w.called("folder_start") && !w.called("watch false"));
    w.mood(Mood::Declines);
    assert_eq!(w.folder(&site, true, &[]), Say::Declined);
    w.mood(Mood::RefusesStart);
    assert!(matches!(w.folder(&site, true, &[]), Say::Failed { .. }));
    assert!(w.called("unwatch false") && !is_open(&site));
    w.mood(Mood::Honest);
    w.eye.broken.store(true, Ordering::SeqCst);
    assert!(matches!(w.folder(&site, true, &[]), Say::Failed { .. }));
    assert!(!w.called("folder_start"));
    w.eye.broken.store(false, Ordering::SeqCst);
    w.gate.before.store(true, Ordering::SeqCst);
    assert!(matches!(w.folder(&site, true, &[]), Say::Failed { .. }));
    w.gate.before.store(false, Ordering::SeqCst);

    // The owner sees what was tried.
    assert_eq!(
        rule(&w.folder(Path::new("/srv"), true, &[])),
        "folder_not_listed"
    );
    assert!(w.called("folder refused folder_not_listed"));
    assert_eq!(
        rule(&w.folder(&site.join("none"), true, &[])),
        "no_such_folder"
    );
    assert_eq!(w.later(1), [""; 0]);

    // The one around it holds it, and is as good as lent.
    let f = w.lend();
    for p in [&site, w.sams.path()] {
        assert_eq!(rule(&w.folder(p, false, &[])), "already_lent");
    }
    assert!(w.service.keeper.give_back("nobody", f.id));
    assert_eq!(w.later(1), ["opened", "ended given_back 0"]);

    // Another folder at the same path is not the one that the owner accepted.
    let top = w.sams.path().to_owned();
    let aside = top.with_extension("aside");
    fs::rename(&top, &aside).unwrap();
    fs::create_dir(&top).unwrap();
    assert_eq!(rule(&w.folder(&top, false, &[])), "folder_not_accepted");
    let console = |typed: &str| {
        let mut out = Vec::new();
        let r = Console {
            from: &mut typed.as_bytes(),
            to: &mut out,
        }
        .policy_accept(&w.place());
        let text = String::from_utf8(out).unwrap();
        (format!("{text}{r:?}"), r.is_ok())
    };
    let (text, _) = console("no\n");
    assert!(text.contains("ANOTHER folder"), "{text}");
    assert_eq!(rule(&w.folder(&top, false, &[])), "folder_not_accepted");
    assert!(console("yes\n").1);
    assert!(console("").0.contains("Nothing waits."));
    chown(&top, Some(SAM), Some(SAM)).unwrap();
    let Say::Lent { folder } = w.folder(&top, false, &[]) else {
        panic!("not lent");
    };
    w.service.keeper.give_back("nobody", folder.id);
    w.later(1);
    fs::remove_dir(&top).unwrap();
    fs::rename(&aside, &top).unwrap();
}

#[test]
fn a_new_delivery_is_told_in_full_at_the_console() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let rule = |to: serde_json::Value, restart: bool| -> DeliveryRule {
        serde_json::from_value(serde_json::json!({
            "key": KeyId::from_parts(1, [3; 10]).unwrap(), "key_name": "db-password",
            "service": "site.service", "to": to, "restart": restart }))
        .unwrap()
    };
    let accept = |serial: u64, rule: &DeliveryRule| {
        let mut s = w.net.section.clone();
        s.serial = serial;
        s.deliveries.insert("site-db".to_owned(), rule.clone());
        let nobody = s.accounts.get_mut("nobody").unwrap();
        nobody.deliveries.insert("site-db".to_owned());
        let signed = w.net.key.lock().unwrap().policy(&[&s]);
        let took = (w.service.trust).with(|t| t.take_policy(&signed, Some(&s.text())));
        assert!(took.unwrap().unwrap());
        let before = w.service.trust.with(|t| t.section()).unwrap();
        assert_ne!(before.deliveries.get("site-db"), Some(rule), "it waits");
        let mut out = Vec::new();
        Console {
            from: &mut &b"yes\n"[..],
            to: &mut out,
        }
        .policy_accept(&w.place())
        .unwrap();
        let now = w.service.trust.with(|t| t.section()).unwrap();
        assert_eq!(now.deliveries["site-db"], *rule);
        String::from_utf8(out).unwrap()
    };
    let credential = serde_json::json!({ "as": "credential", "name": "db_password" });
    let text = accept(2, &rule(credential, true));
    for part in [
        "the value of the key \"db-password\" may go to site.service, as the systemd credential db_password.",
        "The service restarts.",
        "can make it reveal the value",
        "+ accounts.nobody.deliveries = [\"site-db\"]",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    let file = serde_json::json!({ "as": "file", "path": "/etc/site/db", "reader": { "group": "www-data" } });
    let text = accept(3, &rule(file, false));
    assert!(
        text.contains("in the file /etc/site/db, for the group www-data."),
        "{text}"
    );
    assert!(!text.contains("restarts"), "{text}");
    // This machine has no such service, and says so before anyone asks for it.
    assert!(text.contains("delivery site-db would be refused"), "{text}");

    // A file that the AI's account could read isn't accepted, whatever is answered.
    let groups = Command::new("id").args(["-gn", "nobody"]).output().unwrap();
    let group = String::from_utf8(groups.stdout).unwrap();
    let file = serde_json::json!({ "as": "file", "path": "/etc/site/db", "reader": { "group": group.trim() } });
    let mut s = w.service.trust.with(|t| t.section()).unwrap();
    s.serial = 4;
    s.deliveries.insert("site-db".to_owned(), rule(file, false));
    let signed = w.net.key.lock().unwrap().policy(&[&s]);
    let took = (w.service.trust).with(|t| t.take_policy(&signed, Some(&s.text())));
    if group.trim() == "nobody" {
        // As on Alpine. A rule can't name an AI's own account as the reader at all.
        let no = took.unwrap().unwrap_err().to_string();
        assert!(no.contains("an AI's own account may not read"), "{no}");
        return;
    }
    assert!(took.unwrap().unwrap());
    let r = Console {
        from: &mut &b"yes\n"[..],
        to: &mut Vec::new(),
    }
    .policy_accept(&w.place());
    assert!(r.unwrap_err().to_string().contains("nobody is in it too"));
    let now = w.service.trust.with(|t| t.section()).unwrap();
    assert_ne!(now.deliveries["site-db"], s.deliveries["site-db"]);
}

#[test]
fn the_owner_compares_the_ais_key_at_the_console() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let ai = Cell::new(w.net.section.accounts["nobody"].identity);
    let wants = |serial: u64, minutes: u32, from: &[&str]| {
        let mut s = w.net.section.clone();
        s.serial = serial;
        s.accounts.get_mut("nobody").unwrap().identity = ai.get();
        s.accounts.get_mut("nobody").unwrap().ssh = Some(SshRule {
            key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjfC5B3eTTgI015cQlZU2FXKHk9/jJxMFy/WSwk06Tq"
                .to_owned(),
            max_minutes: minutes,
            from: from.iter().map(ToString::to_string).collect(),
        });
        let signed = w.net.key.lock().unwrap().policy(&[&s]);
        let took = (w.service.trust).with(|t| t.take_policy(&signed, Some(&s.text())));
        assert!(took.unwrap().unwrap());
        s.accounts["nobody"].ssh.clone().unwrap()
    };
    let console = |typed: &str| {
        let mut out = Vec::new();
        let r = Console {
            from: &mut typed.as_bytes(),
            to: &mut out,
        }
        .policy_accept(&w.place());
        (String::from_utf8(out).unwrap(), r.is_ok())
    };
    let in_force = || {
        let s = w.service.trust.with(|t| t.section()).unwrap();
        s.accounts.get("nobody").and_then(|g| g.ssh.clone())
    };

    let rule = wants(2, 60, &["192.0.2.10"]);
    let print = rule.key().unwrap().fingerprint();
    // It isn't the same key.
    let (text, ok) = console("no\nyes\n");
    assert!(!ok && text.contains(&print), "{text}");
    assert_eq!(in_force(), None);
    let (text, ok) = console("yes\nyes\n");
    assert!(ok && text.contains("from 192.0.2.10, for 60"), "{text}");
    assert_eq!(in_force(), Some(rule));

    // The same key from anywhere needs one yes, and says so.
    let rule = wants(3, 60, &[]);
    let (text, ok) = console("yes\n");
    assert!(ok && text.contains("from ANY address"), "{text}");
    assert_eq!(in_force(), Some(rule));

    // The same key for another AI is compared again.
    ai.set(IdentityId::from_parts(2, [2; 10]).unwrap());
    let rule = wants(4, 60, &[]);
    let (text, ok) = console("yes\n");
    assert!(!ok && text.contains("Does it show the same key?"), "{text}");
    assert_eq!(in_force(), None);
    let (text, ok) = console("yes\nyes\n");
    assert!(ok && text.contains(&print), "{text}");
    assert_eq!(in_force(), Some(rule));

    // A key that can't be read has no fingerprint to compare. The helper takes no such rules, so one is written into
    // its file here.
    wants(5, 90, &[]);
    let file = state(&w.dir).join("trust.json");
    let good = fs::read_to_string(&file).unwrap();
    let bad = good.replace("ssh-ed25519 AAAA", "ssh-ed25519 AAAB");
    assert_ne!(good, bad);
    fs::write(&file, bad).unwrap();
    let mut out = Vec::new();
    let e = Console {
        from: &mut &b"yes\nyes\n"[..],
        to: &mut out,
    }
    .policy_accept(&w.place())
    .unwrap_err()
    .to_string();
    assert!(e.contains("can't be read: nothing was accepted"), "{e}");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("Its key:"), "{text}");
    assert!(w.service.trust.with(|t| t.pending().is_some()).unwrap());
}

#[test]
fn the_owner_takes_folders_back_at_the_console() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let f = w.lend();
    let see = format!("cat {}/index.html", f.place);
    let mut out = Vec::new();
    let mut console = Console {
        from: &mut &b""[..],
        to: &mut out,
    };
    // While the helper runs, the console leaves the folders to it.
    console.folder_close(&w.place()).unwrap_err();
    console.folder_end(&w.place(), "g_none").unwrap_err();
    folders(&w.dir).ask_to_end(f.id).unwrap();
    assert_eq!(w.later(1), ["opened", "ended console 0"]);

    // And without one, it does the work itself.
    w.lend();
    let place = w.place();
    let World {
        dir, sams, service, ..
    } = w;
    drop(service);
    assert!(as_ai(&see).is_some());
    console.folder_close(&place).unwrap();
    assert!(as_ai(&see).is_none());
    console.folder_list(&place).unwrap();
    console.folder_end(&place, "all").unwrap();
    let text = String::from_utf8(out).unwrap();
    let site = sams.path().join("site");
    assert!(text.contains(site.to_str().unwrap()), "{text}");
    assert_eq!(folders(&dir).all().unwrap().len(), 1);
}

#[test]
fn what_the_owner_signed_to_see_is_told_once_also_after_a_restart() {
    if !root() {
        return;
    }
    let w = World::new("#!/bin/sh\n");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let proof = {
        let mut key = w.net.key.lock().unwrap();
        let t = key
            .terms("activity.show")
            .with("machine", host(1).to_string())
            .with(
                "loan",
                FolderLoanId::from_parts(1, [1; 10]).unwrap().to_string(),
            )
            .with("asked_at", now.as_secs().to_string());
        key.sign(&t.text())
    };
    w.net.orders.lock().unwrap().push(Order {
        id: "su_1".to_owned(),
        action: "activity.show".to_owned(),
        proof,
    });
    let answers = |w: &World| {
        assert!(w.service.follow_orders());
        let calls = std::mem::take(&mut *w.net.calls.lock().unwrap());
        calls.iter().filter(|c| c.starts_with("answered")).count()
    };
    assert_eq!((answers(&w), answers(&w)), (1, 0));
    let w = w.again();
    assert_eq!(answers(&w), 0);
    // Under another name it is still the same signature.
    w.net.orders.lock().unwrap()[0].id = "su_2".to_owned();
    assert_eq!(answers(&w), 0);
}
