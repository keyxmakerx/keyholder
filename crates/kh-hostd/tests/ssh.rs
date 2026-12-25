//! Sets a real SSH server up for visits, as root, while its owner logs in again and again.
//!
//! These need root and OpenSSH. Without root they do nothing, unless `KH_TEST_ROOT=1` says that they must run. The
//! server is one of the test's own, on a port of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{root, safe_dir};
use kh_hostd::ssh::server::{Manager, Server};
use kh_hostd::ssh::{check_account, running};
use rustix::process::{Pid, Signal, kill_process};
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::os::unix::fs::{PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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

    fn end(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let n = self.logins.join().unwrap().unwrap();
        assert!(n > 20, "only {n} logins");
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
    w.server.remove().unwrap_err();
    fs::remove_file(&line).unwrap();
    assert!(!gets_in(&w, &visitor));

    // Broken settings of the owner's: nothing is touched, and the server isn't told to read them.
    w.conf("50-mine.conf", "NoSuchSetting yes\n");
    let e = w.setup(&[&visitor]).unwrap_err();
    assert!(e.contains("doesn't take its settings"), "{e}");
    w.server.remove().unwrap_err();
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

    // And away again. The key that the account had before counts again.
    w.setup(&[&second]).unwrap();
    assert!(gets_in(&w, &visitor) && !gets_in(&w, &second));
    w.server.remove().unwrap();
    assert_eq!(w.ours(), None);
    assert!(gets_in(&w, &second));
    // Nothing of the lock's trial is left.
    let left: Vec<_> = fs::read_dir(w.dir.path().join("run")).unwrap().collect();
    assert_eq!(left.len(), 1);
    assert_eq!(fs::read_dir(&w.server.keys).unwrap().count(), 0);
    owner.end();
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
    assert!(running(a.uid).unwrap().is_empty());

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
