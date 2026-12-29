//! Sets a real SSH server up for visits, as root, while its owner logs in again and again, and opens visits there with
//! a Keyholder that can lie.
//!
//! These need root and OpenSSH. Without root they do nothing, unless `KH_TEST_ROOT=1` says that they must run. The
//! server is one of the test's own, on a port of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Cgroups, Key, ORIGIN, copy, host, root, safe_dir};
use kh_core::activity::Batch;
use kh_core::id::{FolderLoanId, HostId, IdentityId, SshVisitId};
use kh_core::root::Section;
use kh_core::root::ssh::{SshKey, VisitDoc};
use kh_hostd::beside::Beside;
use kh_hostd::console::{Console, Stopped};
use kh_hostd::daemon::Place;
use kh_hostd::folders::sweep::{sweep, turn};
use kh_hostd::recording::{Ready, Stop};
use kh_hostd::records::Records;
use kh_hostd::service::Net;
use kh_hostd::ssh::server::{Manager, Server};
use kh_hostd::ssh::visits::{self, Visits, With};
use kh_hostd::ssh::{check_account, running};
use kh_hostd::trust::{Trust, TrustFile};
use kh_hostd::wire::{Call, Reply, SshReport, SshWork};
use kh_proof::enrol::Answer;
use rustix::process::{Pid, Signal, kill_process};
use serde_json::json;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn run(program: &str, args: &[&str]) {
    let o = Command::new(program).args(args).output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{program} {args:?}: {said}");
}

/// An account that is there only for a test, with a key of its own that gets in.
struct Account {
    name: String,
    uid: u32,
    key: PathBuf,
}

impl Account {
    fn new(kind: &str, keys: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("kh{kind}{}-{n}", std::process::id());
        // A system account gets no uids for containers.
        run("useradd", &["-r", "-m", "-s", "/bin/sh", &name]);
        let o = Command::new("id").args(["-u", &name]).output().unwrap();
        let uid = String::from_utf8(o.stdout).unwrap().trim().parse().unwrap();
        let key = keys.join(&name);
        let file = key.to_str().unwrap();
        run("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", file]);
        let dir = Path::new("/home").join(&name).join(".ssh");
        fs::create_dir(&dir).unwrap();
        let list = dir.join("authorized_keys");
        fs::copy(key.with_extension("pub"), &list).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&list, Permissions::from_mode(0o600)).unwrap();
        for p in [&dir, &list] {
            chown(p, Some(uid), None).unwrap();
        }
        Self { name, uid, key }
    }

    fn public(&self) -> String {
        let text = fs::read_to_string(self.key.with_extension("pub")).unwrap();
        text.trim().to_owned()
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        // What is left of a session would keep the account.
        for _ in 0..50 {
            if running(self.uid).is_ok_and(|r| r.is_empty()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        // The next test's account may get the same uid.
        let _ = sweep(self.uid);
        let _ = Command::new("userdel")
            .args(["-f", "-r", &self.name])
            .output();
    }
}

struct World {
    dir: TempDir,
    server: Server,
    port: u16,
    pid: PathBuf,
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

impl World {
    fn new(more: &str) -> Self {
        let w = Self::stopped(more);
        run(
            w.server.program.to_str().unwrap(),
            &["-f", w.server.settings.to_str().unwrap()],
        );
        w.wait();
        w
    }

    fn stopped(more: &str) -> Self {
        fs::create_dir_all("/run/sshd").unwrap();
        let dir = safe_dir();
        let at = |n: &str| dir.path().join(n);
        fs::create_dir(at("conf.d")).unwrap();
        let host = at("host_key");
        let file = host.to_str().unwrap();
        run("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", file]);
        let port = free_port();
        let text = format!(
            "{more}\nPort {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nUsePAM yes\n",
            host.display(),
            at("pid").display()
        );
        fs::write(
            at("sshd_config"),
            text.replace("DIR", dir.path().to_str().unwrap()),
        )
        .unwrap();
        let server = Server {
            program: Server::installed(at("run/ssh")).unwrap().program,
            settings: at("sshd_config"),
            file: at("conf.d/00-keyholder.conf"),
            keys: at("run/ssh"),
            manager: Manager::Process(at("pid")),
        };
        let pid = at("pid");
        Self {
            dir,
            server,
            port,
            pid,
        }
    }

    fn place(&self) -> Place {
        let at = |n: &str| self.dir.path().join(n);
        Place {
            state: at("state"),
            run: at("run"),
            socket: at("sock"),
            places: at("places"),
            program: at("none"),
            net_program: at("none"),
            net_ids: None,
            systemd: None,
            beside: Beside::allowed(),
        }
    }

    /// The machine's own server, under systemd.
    fn installed() -> Self {
        let dir = safe_dir();
        let server = Server::installed("/run/kh-hostd/ssh".into()).unwrap();
        let port = server.port().unwrap();
        let pid = dir.path().join("none");
        let w = Self {
            dir,
            server,
            port,
            pid,
        };
        w.wait();
        w
    }

    fn wait(&self) {
        let until = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("127.0.0.1", self.port)).is_err() {
            assert!(Instant::now() < until, "the server doesn't answer");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn conf(&self, name: &str, text: &str) {
        fs::write(self.dir.path().join("conf.d").join(name), text).unwrap();
    }

    fn ours(&self) -> Option<String> {
        fs::read_to_string(&self.server.file).ok()
    }

    fn setup(&self, accounts: &[&Account]) -> Result<(), String> {
        let names: BTreeSet<String> = accounts.iter().map(|a| a.name.clone()).collect();
        self.server.setup(&names).map_err(|e| e.to_string())
    }

    /// Lets one account go, or all of them.
    fn let_go(&self, one: Option<&Account>) -> Result<(), String> {
        let names = match one {
            Some(a) => [a.name.clone()].into(),
            None => self.server.accounts().unwrap(),
        };
        self.server.release(&names).map_err(|e| e.to_string())
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let pid = fs::read_to_string(&self.pid).ok();
        if let Some(pid) = pid.and_then(|p| Pid::from_raw(p.trim().parse().ok()?)) {
            let _ = kill_process(pid, Signal::TERM);
        }
    }
}

const INCLUDE: &str = "Include DIR/conf.d/*.conf";

fn ssh(port: u16, account: &str, key: &Path) -> Command {
    let mut c = Command::new("ssh");
    c.args(["-F", "none", "-T", "-l", account])
        .arg("-i")
        .arg(key);
    for o in [
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "LogLevel=ERROR",
        "StrictHostKeyChecking=no",
        "UserKnownHostsFile=/dev/null",
    ] {
        c.args(["-o", o]);
    }
    c.args(["-p", &port.to_string(), "127.0.0.1"]);
    c
}

fn gets_in(w: &World, a: &Account) -> bool {
    let o = ssh(w.port, &a.name, &a.key).arg("true").output().unwrap();
    o.status.success()
}

/// The owner, with one session open all the time, who logs in again and again.
struct Owner {
    session: Child,
    stop: Arc<AtomicBool>,
    logins: JoinHandle<Result<u32, String>>,
}

impl Owner {
    fn new(w: &World, a: &Account) -> Self {
        let session = ssh(w.port, &a.name, &a.key)
            .arg("cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (stopped, port, name, key) = (stop.clone(), w.port, a.name.clone(), a.key.clone());
        let logins = std::thread::spawn(move || {
            let (mut n, mut closed) = (0, 0);
            while !stopped.load(Ordering::SeqCst) {
                let o = ssh(port, &name, &key).arg("true").output().unwrap();
                let said = String::from_utf8_lossy(&o.stderr).into_owned();
                // A server that reads its settings again closes its port for a few milliseconds, as with any reload.
                // Only then may the owner have to try again.
                if !o.status.success() && !said.contains("Connection refused") {
                    return Err(format!("login {n}: {:?} {said}", o.status));
                }
                n += u32::from(o.status.success());
                closed += u32::from(!o.status.success());
            }
            println!("the owner logged in {n} times, and found the port closed {closed} times");
            Ok(n)
        });
        Self {
            session,
            stop,
            logins,
        }
    }

    fn end(mut self, least: u32) {
        self.stop.store(true, Ordering::SeqCst);
        let n = self.logins.join().unwrap().unwrap();
        assert!(n >= least, "only {n} logins");
        // The session from the beginning still answers.
        let mut to = self.session.stdin.take().unwrap();
        to.write_all(b"still here\n").unwrap();
        drop(to);
        let mut line = String::new();
        BufReader::new(self.session.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "still here\n");
        assert!(self.session.wait().unwrap().success());
    }
}

#[test]
fn the_owner_can_log_in_throughout() {
    if !root() {
        return;
    }
    let w = World::new(INCLUDE);
    let keys = safe_dir();
    let (sam, visitor, second) = (
        Account::new("o", keys.path()),
        Account::new("v", keys.path()),
        Account::new("v", keys.path()),
    );
    assert!(gets_in(&w, &visitor));
    let owner = Owner::new(&w, &sam);

    // Set up, twice, the second time with one more. Its own keys count for nothing.
    w.setup(&[&visitor]).unwrap();
    assert!(!gets_in(&w, &visitor));
    assert!(gets_in(&w, &second));
    w.setup(&[&visitor, &second]).unwrap();
    assert!(!gets_in(&w, &visitor) && !gets_in(&w, &second));
    assert_eq!(w.server.accounts().unwrap().len(), 2);
    w.server
        .check(&visitor.name, &["192.0.2.10".parse().unwrap()])
        .unwrap();
    let before = w.ours();

    // The only way in is the line that the helper writes, and while there is one nothing is changed.
    let line = w.server.keys.join(&visitor.name);
    fs::write(&line, format!("restrict {}\n", visitor.public())).unwrap();
    assert!(gets_in(&w, &visitor));
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(e.contains("has a visit now"), "{e}");
    w.let_go(None).unwrap_err();
    fs::remove_file(&line).unwrap();
    assert!(!gets_in(&w, &visitor));

    // Broken settings of the owner's: nothing is touched, and the server isn't told to read them.
    w.conf("50-mine.conf", "NoSuchSetting yes\n");
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(e.contains("doesn't take its settings"), "{e}");
    w.let_go(None).unwrap_err();
    assert_eq!(w.ours(), before);

    // One that comes before ours wins, so a visit would not be what was promised.
    w.conf("50-mine.conf", "");
    let other = "Match User * Address 127.0.0.1\n  AuthorizedKeysFile .ssh/authorized_keys\n";
    w.conf("00-first.conf", other);
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(
        e.contains("another setting comes first") && e.contains("Nothing was changed"),
        "{e}"
    );
    assert_eq!(w.ours(), before);
    w.server.check(&visitor.name, &[]).unwrap_err();

    // The server's own list keeps the visitor out. This shows only once the running server was told, and goes back.
    w.conf("00-first.conf", &format!("AllowUsers {}\n", sam.name));
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(
        e.contains("allowusers") && e.contains("The old settings are back"),
        "{e}"
    );
    assert_eq!(w.ours(), before);
    let doors = w.server.doors(&visitor.name, &[]).unwrap();
    assert_eq!(doors, [format!("allowusers {}", sam.name)]);
    w.conf("00-first.conf", "");

    // And away again, one at a time. The key that the account had before counts again.
    w.let_go(Some(&visitor)).unwrap();
    assert!(gets_in(&w, &visitor) && !gets_in(&w, &second));
    w.let_go(None).unwrap();
    assert_eq!(w.ours(), None);
    assert!(gets_in(&w, &second));
    // Nothing of the lock's trial is left.
    let left: Vec<_> = fs::read_dir(w.dir.path().join("run")).unwrap().collect();
    assert_eq!(left.len(), 1);
    assert_eq!(fs::read_dir(&w.server.keys).unwrap().count(), 0);
    owner.end(20);
}

/// An AI can leave a key of its own in the account that it visits.
#[test]
fn a_key_left_behind_opens_nothing_until_the_owner_lets_the_account_go() {
    if !root() {
        return;
    }
    let w = World::new(INCLUDE);
    let keys = safe_dir();
    let (visitor, second) = (
        Account::new("v", keys.path()),
        Account::new("v", keys.path()),
    );
    let known: BTreeSet<String> = [visitor.name.clone(), second.name.clone()].into();
    w.setup(&[&visitor, &second]).unwrap();
    // The rules don't name it any more.
    w.setup(&[&second]).unwrap();
    assert_eq!(w.server.accounts().unwrap(), known);
    assert!(!gets_in(&w, &visitor));

    let release = |which: Option<&Account>, says: &str| {
        let mut to = Vec::new();
        let mut c = Console {
            from: &mut says.as_bytes(),
            to: &mut to,
        };
        let which = which.map(|a| a.name.as_str());
        let r = c.ssh_release(&w.server, which).map_err(|e| e.to_string());
        (r, String::from_utf8(to).unwrap())
    };
    // Whoever says no sees the key, and nothing changes.
    let (r, seen) = release(Some(&visitor), "no\n");
    r.unwrap_err();
    let key = visitor.public();
    assert!(seen.contains(key.trim()), "{seen}");
    assert_eq!(w.server.accounts().unwrap(), known);
    assert!(!gets_in(&w, &visitor));

    // The owner's own settings may look for this account's keys elsewhere, or let nobody in with one.
    let other = Path::new("/home").join(&visitor.name).join(".ssh/other");
    let own = other.with_file_name("authorized_keys");
    fs::rename(&own, &other).unwrap();
    let block = format!("Match User {}\n  AuthorizedKeysFile", visitor.name);
    w.conf("50-mine.conf", &format!("{block} .ssh/other\n"));
    let (r, seen) = release(Some(&visitor), "no\n");
    r.unwrap_err();
    assert!(seen.contains(key.trim()), "{seen}");
    w.conf("50-mine.conf", &format!("{block} none\n"));
    let (r, seen) = release(Some(&visitor), "no\n");
    r.unwrap_err();
    assert!(seen.contains("no keys now"), "{seen}");
    // The question didn't take the file away for anyone.
    assert_eq!(w.server.accounts().unwrap(), known);
    assert!(!gets_in(&w, &visitor));
    w.conf("50-mine.conf", "");
    fs::rename(&other, &own).unwrap();

    // Something in the list's place that only root can read isn't shown, and nothing waits for it.
    let list = Path::new("/home")
        .join(&second.name)
        .join(".ssh/authorized_keys");
    fs::remove_file(&list).unwrap();
    std::os::unix::fs::symlink("/etc/shadow", &list).unwrap();
    let (r, seen) = release(None, "yes\nno\n");
    let left = r.unwrap_err();
    let (first, other) = if visitor.name < second.name {
        (&visitor, &second)
    } else {
        (&second, &visitor)
    };
    assert!(left.contains(&other.name) && !left.contains(&first.name));
    assert!(
        seen.contains("Look at it yourself") && !seen.contains("root:"),
        "{seen}"
    );
    assert_eq!(w.server.accounts().unwrap(), [other.name.clone()].into());
    assert_eq!(gets_in(&w, &visitor), first.name == visitor.name);

    release(None, "yes\n").0.unwrap();
    assert_eq!(w.ours(), None);
    let (r, seen) = release(None, "");
    r.unwrap();
    assert!(seen.contains("no settings"), "{seen}");
}

#[test]
fn a_server_that_ends_when_told_is_started_again() {
    if !root() {
        return;
    }
    // It was started with a path that it doesn't find again.
    let w = World::stopped(INCLUDE);
    let started = Command::new(&w.server.program)
        .args(["-f", "sshd_config"])
        .current_dir(w.dir.path())
        .status()
        .unwrap();
    assert!(started.success());
    w.wait();
    let keys = safe_dir();
    let visitor = Account::new("v", keys.path());
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(e.contains("the SSH server answers"), "{e}");
    assert_eq!(w.ours(), None);
    assert!(gets_in(&w, &visitor));
}

#[test]
fn servers_that_wont_do_are_left_alone() {
    if !root() {
        return;
    }
    // Our file isn't read.
    let w = World::new("");
    let keys = safe_dir();
    let visitor = Account::new("v", keys.path());
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(
        e.contains("Include ") && e.contains("Nothing was changed"),
        "{e}"
    );
    assert_eq!(w.ours(), None);
    assert!(gets_in(&w, &visitor));

    // What runs is what counts, not the program on the disk.
    let old = World::stopped(INCLUDE);
    let l = TcpListener::bind(("127.0.0.1", old.port)).unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let _ = s
                .unwrap()
                .write_all(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n");
        }
    });
    let e = old.setup(&[&visitor]).unwrap_err();
    assert!(
        e.contains("OpenSSH_8.9p1") && e.contains("9.1 or newer"),
        "{e}"
    );
    assert_eq!(old.ours(), None);
}

#[test]
fn an_account_that_is_more_than_a_visitor_is_refused() {
    if !root() {
        return;
    }
    let keys = safe_dir();
    let a = Account::new("v", keys.path());
    let look = || check_account(&a.name, &[]).map_err(|e| e.to_string());
    assert_eq!(look().unwrap().uid, a.uid);
    // Another program's name that is no text is no reason to give up.
    let odd = keys.path().join(OsStr::from_bytes(b"odd\xff"));
    copy(Path::new("/usr/bin/sleep"), &odd);
    let mut other = Command::new(&odd).arg("60").spawn().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(running(0).unwrap().iter().any(|p| p.contains("(odd")));
    assert!(running(a.uid).unwrap().is_empty());
    other.kill().unwrap();
    other.wait().unwrap();

    run("usermod", &["-p", "$y$j9T$abc$def", &a.name]);
    assert!(look().unwrap_err().contains("passwd -l"));
    run("usermod", &["-L", &a.name]);
    look().unwrap();
    let twin = format!("{}t", a.name);
    run("useradd", &["-o", "-M", "-u", &a.uid.to_string(), &twin]);
    let e = look().unwrap_err();
    run("userdel", &["-f", &twin]);
    // Which of the checks says it depends on which name the uid has first.
    assert!(!e.is_empty());
    look().unwrap();
    let linger = Path::new("/var/lib/systemd/linger");
    fs::create_dir_all(linger).unwrap();
    fs::write(linger.join(&a.name), "").unwrap();
    let e = look().unwrap_err();
    fs::remove_file(linger.join(&a.name)).unwrap();
    assert!(e.contains("disable-linger"), "{e}");

    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &a.uid.to_string(),
            "--clear-groups",
            "sleep",
            "60",
        ])
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !running(a.uid)
        .unwrap()
        .iter()
        .any(|r| r.ends_with("(sleep)"))
    {
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

thread_local! {
    /// How far this test's clock is ahead.
    static AHEAD: Cell<u64> = const { Cell::new(0) };
}

fn clock() -> u64 {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Boottime).tv_sec;
    u64::try_from(now).unwrap() + AHEAD.get()
}

/// How the stand-in Keyholder behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mood {
    Honest,
    /// Says "open" with a signature over another visit.
    Forges,
    /// More than was asked, with the owner's real signature.
    Stretches,
    RefusesStart,
    /// Doesn't answer when the visit is about to start.
    LosesStart,
    Away,
}

struct Fake {
    mood: Mutex<Mood>,
    key: Mutex<Key>,
    work: Mutex<Vec<SshWork>>,
    calls: Mutex<Vec<Call>>,
}

impl Net for Fake {
    fn call(&self, call: Call) -> Reply {
        let mood = *self.mood.lock().unwrap();
        if mood == Mood::Away {
            return Reply::Unreachable;
        }
        let reply = match &call {
            Call::SshWork => {
                return Reply::SshWork {
                    work: self.work.lock().unwrap().clone(),
                };
            }
            Call::SshVisit { id, visit } => {
                let mut doc = VisitDoc::parse(visit).unwrap();
                if mood == Mood::Forges {
                    doc.nonce = "00".repeat(32);
                }
                let minutes = doc.minutes + u32::from(mood == Mood::Stretches);
                let mut key = self.key.lock().unwrap();
                let t = key.terms("ssh.approve").with("visit", doc.text());
                let proof = key.sign(&t.with("minutes", minutes.to_string()).text());
                let id = *id;
                *self.work.lock().unwrap() = vec![SshWork::Open { id, minutes, proof }];
                Reply::Done
            }
            Call::SshStart { .. } if mood == Mood::RefusesStart => Reply::No {
                code: "identity_paused".to_owned(),
            },
            Call::SshStart { .. } if mood == Mood::LosesStart => Reply::Unreachable,
            Call::SshReport { id, report } => {
                let mut work = self.work.lock().unwrap();
                match report {
                    SshReport::Opened { .. } => *work = vec![SshWork::Keep { id: *id }],
                    SshReport::Ended { .. } => work.clear(),
                    SshReport::Stuck => {}
                }
                Reply::Done
            }
            _ => Reply::Done,
        };
        self.calls.lock().unwrap().push(call);
        reply
    }
}

/// Stands in for the recording, which has its own test.
#[derive(Debug, Default)]
struct Gate {
    stopped: AtomicBool,
    /// Keyholder is on this machine.
    beside: AtomicBool,
    /// Stops at the test right before a visit opens.
    late: AtomicBool,
}

impl Ready for Gate {
    fn ready(&self, _: &str) -> Result<(), Stop> {
        if self.late.load(Ordering::SeqCst) {
            return Err(Stop::NoDaemon);
        }
        self.last()
    }
    fn last(&self) -> Result<(), Stop> {
        if self.stopped.load(Ordering::SeqCst) {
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
    fn unsent(&self, _: HostId) -> io::Result<Option<Batch>> {
        Ok(None)
    }
    fn delivered(&self, _: HostId, _: u64) -> io::Result<()> {
        Ok(())
    }
    fn lost(&self) -> io::Result<Option<u64>> {
        Ok(None)
    }
    fn seen(&self, _: u64) -> io::Result<bool> {
        Ok(false)
    }
    fn changes(&self, _: FolderLoanId) -> io::Result<kh_core::activity::Answer> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// A machine that is set up for one visitor.
struct Machine {
    visits: Visits,
    net: Fake,
    gate: Gate,
    trust: TrustFile,
    records: Records,
    cgroups: Cgroups,
    section: Section,
    owner: Account,
    visitor: Account,
    next: Cell<u8>,
    _keys: TempDir,
    w: World,
}

impl Machine {
    fn new() -> Self {
        Self::on(World::new(INCLUDE))
    }

    fn on(w: World) -> Self {
        let keys = safe_dir();
        let owner = Account::new("o", keys.path());
        let visitor = Account::new("v", keys.path());
        w.setup(&[&visitor]).unwrap();
        let mut key = Key::new("pk_1");
        let section: Section = serde_json::from_value(json!({
            "host": host(1), "serial": 1, "tasks": {}, "alarms": [],
            "accounts": { &visitor.name: {
                "identity": IdentityId::from_parts(1, [1; 10]).unwrap(),
                "ssh": { "key": SshKey::parse(&visitor.public()).unwrap().to_string(), "max_minutes": 60,
                    "from": ["127.0.0.1"] } } },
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
        t.add_account(&visitor.name, visitor.uid);
        t.take_policy(&key.policy(&[&section]), Some(&section.text()))
            .unwrap();
        t.accept_policy(&t.pending_mark()).unwrap();
        let state = w.dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
        let trust = TrustFile::new(state.join("trust.json"));
        trust.create(&t).unwrap();
        let cgroups = Cgroups::new();
        Self {
            visits: Self::start(&w, &cgroups),
            net: Fake {
                mood: Mutex::new(Mood::Honest),
                key: Mutex::new(key),
                work: Mutex::default(),
                calls: Mutex::default(),
            },
            gate: Gate::default(),
            trust,
            records: Records::open(&w.dir.path().join("records")).unwrap(),
            cgroups,
            section,
            owner,
            visitor,
            next: Cell::new(1),
            _keys: keys,
            w,
        }
    }

    fn start(w: &World, cgroups: &Cgroups) -> Visits {
        let at = w.dir.path().join("state/visits");
        let server = Some(w.server.clone());
        Visits::start(at, &w.server.keys, server, cgroups.0.clone(), clock).unwrap()
    }

    fn with(&self) -> With<'_> {
        With {
            net: &self.net,
            trust: &self.trust,
            recording: &self.gate,
            records: &self.records,
        }
    }

    fn mood(&self, m: Mood) {
        *self.net.mood.lock().unwrap() = m;
    }

    /// One round of what the service does all the time.
    fn round(&self) {
        self.visits.follow(self.with());
        self.visits.tick(self.with());
        self.visits.chores(self.with());
    }

    /// The AI asks. The helper writes the document, and the owner signs it.
    fn ask(&self) -> SshVisitId {
        let id = SshVisitId::from_parts(1, [self.next.get(); 10]).unwrap();
        self.next.set(self.next.get() + 1);
        *self.net.work.lock().unwrap() = vec![SshWork::Look {
            id,
            account: self.visitor.name.clone(),
            minutes: 30,
        }];
        self.visits.follow(self.with());
        id
    }

    fn open(&self) -> SshVisitId {
        let id = self.ask();
        self.round();
        match self.reports(id).as_slice() {
            [SshReport::Opened { .. }] => {}
            r => panic!("{r:?}"),
        }
        assert!(gets_in(&self.w, &self.visitor));
        id
    }

    fn reports(&self, of: SshVisitId) -> Vec<SshReport> {
        let calls = self.net.calls.lock().unwrap();
        let all = calls.iter().filter_map(|c| match c {
            Call::SshReport { id, report } if *id == of => Some(report.clone()),
            _ => None,
        });
        all.collect()
    }

    fn strays(&self) -> usize {
        let calls = self.net.calls.lock().unwrap();
        calls
            .iter()
            .filter(|c| matches!(c, Call::SshStray { .. }))
            .count()
    }

    /// Why it ended, and how many programs ended with it. Nothing of it may be left.
    fn ended(&self, id: SshVisitId) -> (String, u32) {
        // First of all, because the SSH server uses the account's rights for a moment at each try.
        // One that ended is still listed until its parent looks.
        let mut left = running(self.visitor.uid).unwrap();
        left.retain(|r| {
            let pid = r.split(' ').next().unwrap();
            fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|s| !s.contains("(zombie)"))
        });
        assert_eq!(left, Vec::<String>::new());
        assert!(!gets_in(&self.w, &self.visitor));
        assert_eq!(fs::read_dir(&self.w.server.keys).unwrap().count(), 0);
        let state = self.w.dir.path().join("state/visits");
        assert_eq!(fs::read_dir(state).unwrap().count(), 0);
        match self.reports(id).pop() {
            Some(SshReport::Ended {
                why,
                programs_ended,
            }) => (why, programs_ended),
            r => panic!("{r:?}"),
        }
    }

    /// A program under an account that has nothing to do with SSH.
    fn program(a: &Account) -> Child {
        let uid = a.uid.to_string();
        let child = Command::new("setpriv")
            .args(["--reuid", &uid, "--clear-groups", "sleep", "300"])
            .spawn()
            .unwrap();
        // Until this very process has changed its user and become `sleep`. Another one may run already.
        let status = format!("/proc/{}/status", child.id());
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let status = fs::read_to_string(&status).unwrap();
            let uids = status.lines().find_map(|l| l.strip_prefix("Uid:"));
            if status.starts_with("Name:\tsleep\n")
                && uids.is_some_and(|l| l.split_whitespace().all(|u| u == uid))
            {
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }
}

/// What the owner sees at the console.
fn console(f: impl FnOnce(&mut Console<'_>) -> Result<(), Stopped>) -> String {
    let mut to = Vec::new();
    let mut c = Console {
        from: &mut io::empty(),
        to: &mut to,
    };
    f(&mut c).unwrap();
    String::from_utf8(to).unwrap()
}

fn later(secs: u64) {
    AHEAD.set(AHEAD.get() + secs);
}

#[test]
fn a_visit_opens_after_the_tap_and_ends_with_all_that_ran_in_it() {
    if !root() {
        return;
    }
    let m = Machine::new();
    let owner = Owner::new(&m.w, &m.owner);
    // As after a restart of the machine, which empties /run.
    fs::remove_dir_all(&m.w.server.keys).unwrap();
    let id = m.ask();
    assert!(!gets_in(&m.w, &m.visitor));
    m.round();
    let reports = m.reports(id);
    let [SshReport::Opened { host_keys, port }] = reports.as_slice() else {
        panic!("{reports:?}");
    };
    assert_eq!(*port, m.w.port);
    let host_key = fs::read_to_string(m.w.dir.path().join("host_key.pub")).unwrap();
    assert!(host_keys.len() == 1 && host_key.starts_with(&host_keys[0]));

    // Only this account, with this key, and nothing but a shell.
    assert!(gets_in(&m.w, &m.visitor));
    let o = ssh(m.w.port, &m.visitor.name, &m.owner.key)
        .arg("true")
        .output();
    assert!(!o.unwrap().status.success());
    let line = fs::read_to_string(m.w.server.keys.join(&m.visitor.name)).unwrap();
    assert!(
        line.starts_with("restrict,pty,from=\"127.0.0.1\",expiry-time=\"20"),
        "{line}"
    );
    let seen = visits::all(&m.w.dir.path().join("state/visits")).unwrap();
    assert!(seen.len() == 1 && seen[0].0 == id);

    // A session that stays, and a program that left its session.
    let mut session = ssh(m.w.port, &m.visitor.name, &m.visitor.key)
        .arg("setsid sleep 300 </dev/null >/dev/null 2>&1 & echo on; exec cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    BufReader::new(session.stdout.as_mut().unwrap())
        .read_line(&mut said)
        .unwrap();
    assert_eq!(said, "on\n");
    // It asks for another at the same time.
    let mut bystander = Machine::program(&m.owner);
    let kept = m.net.work.lock().unwrap().clone();
    let more = SshVisitId::from_parts(1, [99; 10]).unwrap();
    m.net.work.lock().unwrap().push(SshWork::Look {
        id: more,
        account: m.visitor.name.clone(),
        minutes: 5,
    });
    m.round();
    *m.net.work.lock().unwrap() = kept;
    assert!(m.net.calls.lock().unwrap().iter().any(
        |c| matches!(c, Call::SshRefused { id, rule } if *id == more && rule == "already_open")
    ));

    // It goes on while Keyholder answers, and not a second longer than was approved.
    for _ in 0..7 {
        later(4 * 60);
        m.round();
    }
    assert!(gets_in(&m.w, &m.visitor) && session.try_wait().unwrap().is_none());
    later(2 * 60 + 1);
    m.round();
    let (why, programs) = m.ended(id);
    assert_eq!(why, "time_up");
    assert!(programs >= 3, "{programs}");
    assert!(!session.wait().unwrap().success());
    assert!(bystander.try_wait().unwrap().is_none());
    bystander.kill().unwrap();
    bystander.wait().unwrap();

    // The same approval opens nothing again.
    let again = m.net.calls.lock().unwrap().len();
    m.round();
    assert_eq!(m.net.calls.lock().unwrap().len(), again);
    owner.end(3);
}

#[test]
fn whatever_goes_wrong_ends_a_visit_for_good() {
    if !root() {
        return;
    }
    let mut m = Machine::new();
    let end = |m: &Machine, id, why: &str| {
        m.round();
        m.round();
        assert_eq!(m.ended(id).0, why);
    };

    let id = m.open();
    m.net.work.lock().unwrap().clear();
    end(&m, id, "taken_back");

    let id = m.open();
    *m.net.work.lock().unwrap() = vec![SshWork::End { id }];
    end(&m, id, "taken_back");

    let id = m.open();
    visits::ask_to_end(&m.w.dir.path().join("state/visits"), id).unwrap();
    end(&m, id, "console");

    let id = m.open();
    m.gate.stopped.store(true, Ordering::SeqCst);
    end(&m, id, "recording_stopped");
    m.gate.stopped.store(false, Ordering::SeqCst);

    let id = m.open();
    m.gate.beside.store(true, Ordering::SeqCst);
    end(&m, id, "beside_keyholder");
    m.gate.beside.store(false, Ordering::SeqCst);

    // Keyholder is away for a while, and then for too long. It hears of the end when it is back.
    let id = m.open();
    m.mood(Mood::Away);
    later(4 * 60);
    m.round();
    assert!(gets_in(&m.w, &m.visitor));
    later(60);
    m.round();
    assert!(!gets_in(&m.w, &m.visitor));
    assert_eq!(m.reports(id).len(), 1);
    m.mood(Mood::Honest);
    end(&m, id, "keyholder_unreachable");

    // The account can do more than it could.
    let id = m.open();
    run("usermod", &["-p", "$y$j9T$abc$def", &m.visitor.name]);
    later(30);
    end(&m, id, "account_not_ready");
    run("usermod", &["-L", &m.visitor.name]);

    // The owner's settings of the SSH server let it in with more.
    let id = m.open();
    let other = "Match User * Address 127.0.0.1\n  AuthorizedKeysFile .ssh/authorized_keys\n";
    m.w.conf("00-first.conf", other);
    later(30);
    end(&m, id, "server_not_ready");
    m.w.conf("00-first.conf", "");

    // The helper ends without a word, and another starts.
    let id = m.open();
    m.visits = Machine::start(&m.w, &m.cgroups);
    end(&m, id, "helper_restarted");

    // The same after the machine did.
    let id = m.open();
    let file = m.w.dir.path().join(format!("state/visits/{id}.visit"));
    let mut kept: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    kept["boot"] = "another".into();
    fs::write(&file, kept.to_string()).unwrap();
    m.visits = Machine::start(&m.w, &m.cgroups);
    end(&m, id, "machine_restarted");

    // It stopped, and systemd or the owner closes up after it. While it runs, only the owner can end one.
    let place = m.w.place();
    let id = m.open();
    let said = console(|c| {
        c.ssh_list(&place)?;
        c.ssh_close(&place)
    });
    assert!(
        said.contains(&format!("{id}  to {}", m.visitor.name)) && said.contains("No visit is open"),
        "{said}"
    );
    m.visits = Machine::start(&m.w, &m.cgroups);
    end(&m, id, "helper_stopped");
    let id = m.open();
    let lock = place.folders().lock().unwrap().unwrap();
    console(|c| {
        c.ssh_close(&place).unwrap_err();
        c.ssh_end(&place, "s_other").unwrap_err();
        Ok(())
    });
    let (net, w) = (&m.net, m.with());
    std::thread::scope(|s| {
        let ending = s.spawn(|| console(|c| c.ssh_end(&place, &id.to_string())));
        while !ending.is_finished() {
            m.visits.tick(w);
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(ending.join().unwrap().contains("Ended."));
    });
    assert_eq!(net.work.lock().unwrap().len(), 1);
    drop(lock);
    end(&m, id, "console");

    // Keyholder takes one for open that isn't.
    let id = SshVisitId::from_parts(1, [98; 10]).unwrap();
    *m.net.work.lock().unwrap() = vec![SshWork::Keep { id }];
    end(&m, id, "not_open");

    // The rules no longer have the entry. This needs no console.
    let id = m.open();
    let mut s = m.section.clone();
    s.serial = 2;
    s.accounts.get_mut(&m.visitor.name).unwrap().ssh = None;
    let signed = m.net.key.lock().unwrap().policy(&[&s]);
    m.trust
        .with(|t| t.take_policy(&signed, Some(&s.text())).map(|_| ()))
        .unwrap()
        .unwrap();
    later(30);
    end(&m, id, "rules_changed");
}

#[test]
fn nothing_opens_without_all_that_it_takes() {
    if !root() {
        return;
    }
    let m = Machine::new();
    // The line may not be there for a moment either, so the times of the folder with it tell.
    let made = || fs::metadata(&m.w.server.keys).unwrap().modified().unwrap();
    let before = made();
    let never = |id, why: &str| {
        m.round();
        assert_eq!(m.ended(id), (why.to_owned(), 0));
        assert_eq!(made(), before, "{why}");
        m.mood(Mood::Honest);
    };
    for (mood, why) in [
        (Mood::Forges, "approval_not_valid"),
        (Mood::Stretches, "approval_not_valid"),
        (Mood::RefusesStart, "keyholder"),
        (Mood::LosesStart, "keyholder"),
    ] {
        m.mood(mood);
        never(m.ask(), why);
    }
    let id = m.ask();
    later(15 * 60);
    never(id, "expired");
    let id = m.ask();
    m.gate.late.store(true, Ordering::SeqCst);
    never(id, "recording_stopped");
    m.gate.late.store(false, Ordering::SeqCst);

    // A signature that this helper wrote no document for.
    let id = m.ask();
    let old = m.net.work.lock().unwrap().clone();
    let visits = Machine::start(&m.w, &m.cgroups);
    visits.follow(m.with());
    visits.chores(m.with());
    assert_eq!(m.ended(id), ("not_asked".to_owned(), 0));

    // The real approval of one visit doesn't open another.
    let second = m.ask();
    let [SshWork::Open { minutes, proof, .. }] = old.as_slice() else {
        panic!("{old:?}");
    };
    *m.net.work.lock().unwrap() = vec![SshWork::Open {
        id: second,
        minutes: *minutes,
        proof: proof.clone(),
    }];
    never(second, "approval_not_valid");

    // What can't be is refused before the owner sees it.
    let refused = |rule: &str| {
        m.net.calls.lock().unwrap().clear();
        m.ask();
        let calls = m.net.calls.lock().unwrap();
        assert!(
            matches!(calls.as_slice(), [Call::SshRefused { rule: r, .. }] if r == rule),
            "{calls:?}"
        );
    };
    m.gate.stopped.store(true, Ordering::SeqCst);
    refused("recording_stopped");
    m.gate.stopped.store(false, Ordering::SeqCst);
    m.gate.beside.store(true, Ordering::SeqCst);
    refused("beside_keyholder");
    m.gate.beside.store(false, Ordering::SeqCst);
    run("usermod", &["-p", "$y$j9T$abc$def", &m.visitor.name]);
    refused("account_not_ready");
    run("usermod", &["-L", &m.visitor.name]);
    m.w.let_go(None).unwrap();
    refused("server_not_ready");
}

#[test]
fn nothing_runs_under_the_account_outside_a_visit() {
    if !root() {
        return;
    }
    let m = Machine::new();
    let mut stray = Machine::program(&m.visitor);
    let mut bystander = Machine::program(&m.owner);
    // A line that nobody opened a visit for goes as well.
    fs::write(m.w.server.keys.join(&m.visitor.name), "restrict\n").unwrap();
    m.round();
    assert!(!stray.wait().unwrap().success());
    assert!(bystander.try_wait().unwrap().is_none());
    assert_eq!(fs::read_dir(&m.w.server.keys).unwrap().count(), 0);
    assert_eq!(m.strays(), 1);

    // The next is ended too, but the owner isn't told all the time.
    let mut stray = Machine::program(&m.visitor);
    later(3);
    m.round();
    assert!(!stray.wait().unwrap().success());
    assert_eq!(m.strays(), 1);

    // The helper's own test under the account is no stray, and is over before anything ends.
    let group = m.cgroups.0.join("test-1");
    fs::create_dir(&group).unwrap();
    let (say, said) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(|| {
            let test = || {
                let mut own = Machine::program(&m.visitor);
                fs::write(group.join("cgroup.procs"), own.id().to_string()).unwrap();
                say.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                assert!(own.try_wait().unwrap().is_none());
                own.kill().unwrap();
                own.wait().unwrap();
                Ok::<_, ()>(())
            };
            turn(m.visitor.uid).test(test).unwrap();
        });
        said.recv().unwrap();
        later(700);
        m.round();
    });
    fs::remove_dir(group).unwrap();
    assert_eq!(m.strays(), 1);

    // It isn't there when a visit opens either.
    let id = m.ask();
    let mut stray = Machine::program(&m.visitor);
    m.visits.follow(m.with());
    assert!(!stray.wait().unwrap().success());
    m.visits.chores(m.with());
    assert!(matches!(
        m.reports(id).as_slice(),
        [SshReport::Opened { .. }]
    ));
    m.net.work.lock().unwrap().clear();
    m.round();

    // An account that the SSH server isn't set up for is in use, for all the helper knows.
    m.w.let_go(None).unwrap();
    let mut program = Machine::program(&m.visitor);
    later(60);
    m.round();
    assert!(program.try_wait().unwrap().is_none());
    for p in [&mut program, &mut bystander] {
        p.kill().unwrap();
        p.wait().unwrap();
    }
}

/// The machine's own SSH server, as systemd runs it. This changes `/etc/ssh/sshd_config.d` and takes it back, so it only
/// runs where `KH_TEST_SYSTEMD=1` allows it.
#[test]
fn a_visit_on_the_machines_own_server() {
    if std::env::var_os("KH_TEST_SYSTEMD").is_none() {
        println!("not run: this test changes the machine's own SSH server");
        return;
    }
    assert!(root());
    let main = || {
        let o = Command::new("systemctl")
            .args([
                "show",
                "-p",
                "MainPID",
                "-p",
                "ExecMainStartTimestampMonotonic",
                "ssh",
            ])
            .output();
        String::from_utf8(o.unwrap().stdout).unwrap()
    };
    let w = World::installed();
    let server = main();
    assert!(!server.contains("MainPID=0\n"), "{server}");
    let keys = safe_dir();
    let sam = Account::new("o", keys.path());
    let owner = Owner::new(&w, &sam);

    // This sets it up, and has the server read its settings again.
    let m = Machine::on(w);
    assert!(m.w.server.file.exists() && !gets_in(&m.w, &m.visitor));
    let id = m.open();
    let mut session = ssh(m.w.port, &m.visitor.name, &m.visitor.key)
        .arg("setsid sleep 300 </dev/null >/dev/null 2>&1 & echo on; exec cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut said = String::new();
    BufReader::new(session.stdout.as_mut().unwrap())
        .read_line(&mut said)
        .unwrap();
    assert_eq!(said, "on\n");
    m.net.work.lock().unwrap().clear();
    m.round();
    let (why, programs) = m.ended(id);
    assert_eq!(why, "taken_back");
    assert!(programs >= 3, "{programs}");
    assert!(!session.wait().unwrap().success());

    // Systemd starts nothing for the account again.
    later(3);
    std::thread::sleep(Duration::from_secs(3));
    m.round();
    assert_eq!(m.strays(), 0);

    m.w.let_go(None).unwrap();
    assert!(!m.w.server.file.exists());
    assert!(gets_in(&m.w, &m.visitor));
    // It is the same process as at the beginning.
    assert_eq!(main(), server);
    owner.end(20);
}
