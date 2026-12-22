//! Recording, with the kernel's own audit system.
//!
//! Needs root, a running audit daemon and `io_uring` turned off. It changes the machine's audit rules while it runs, so
//! everything is in one test. `scripts/test-root.sh` prepares the machine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Key, ORIGIN, copy, host, root, safe_dir};
use kh_hostd::recording::kernel::{Control, Heard, Listener};
use kh_hostd::recording::{Places, Ready, Recorder, Stop, last_found, resume, x32};
use kh_hostd::trust::{Trust, TrustFile};
use kh_proof::enrol::Answer;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Accounts that every Linux has.
const AGENT: (&str, u32) = ("nobody", 65534);

fn auditctl(args: &[&str]) {
    let o = Command::new("auditctl").args(args).output().unwrap();
    assert!(o.status.success(), "auditctl {args:?}: {o:?}");
}

/// Undoes a rule even if the test fails halfway.
struct Rule(&'static [&'static str]);

impl Rule {
    fn add(flag: &'static str, rule: &'static [&'static str]) -> Self {
        auditctl(&[&[flag], rule].concat());
        Self(rule)
    }
}

impl Drop for Rule {
    fn drop(&mut self) {
        let _ = Command::new("auditctl").arg("-d").args(self.0).status();
    }
}

fn as_agent(script: &str) {
    let s = Command::new("/bin/sh")
        .args(["-c", script])
        .uid(AGENT.1)
        .gid(AGENT.1)
        .current_dir("/")
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(s.success());
}

/// Makes far more records than a socket holds.
fn flood() {
    for _ in 0..60_000 {
        let _ = rustix::process::getppid();
    }
}

fn lines(dir: &Path) -> Vec<serde_json::Value> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "log"))
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|f| {
            fs::read_to_string(f)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Waits for a line whose arguments end like this.
fn recorded(dir: &Path, last: &str) -> serde_json::Value {
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let hit = lines(dir).into_iter().find(|l| {
            l["args"]
                .as_array()
                .is_some_and(|a| a.last().is_some_and(|x| x == last))
        });
        if let Some(l) = hit {
            return l;
        }
        assert!(Instant::now() < until, "{last} was never recorded");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn what_the_account_does_is_recorded_or_nothing_may_start() {
    if !root() {
        return;
    }
    let dir = safe_dir();
    let key = Key::new("pk_1");
    let mut t = Trust::new(Answer {
        host: host(1),
        name: "web-1".to_owned(),
        origin: ORIGIN.to_owned(),
        rp_id: "keyholder.example".to_owned(),
        passkeys: vec![key.known],
        server_random: String::new(),
    })
    .unwrap();
    t.add_account(AGENT.0, AGENT.1);
    let trust = TrustFile::new(dir.path().join("trust.json"));
    trust.create(&t).unwrap();
    let probe = dir.path().join("kh-hostd");
    copy(Path::new(env!("CARGO_BIN_EXE_kh-hostd")), &probe);
    let places = Places {
        log: dir.path().join("activity"),
        boot: dir.path().join("recording.json"),
        probe,
    };
    // The kernels that this runs on have x32 off or left out. One where it is on can't be used for this test.
    assert!(!x32::is_on(&places.probe).unwrap());
    let r = Recorder::start(places.clone(), trust.clone()).unwrap();
    assert_eq!(r.state(), Err(Stop::Starting));
    assert!(last_found(&places).unwrap().is_some());

    // Asked before it ever checked, as when a request comes right after the service's start.
    assert_eq!(r.last(), Ok(()));
    r.ready("nobody").unwrap();
    assert_eq!(last_found(&places).unwrap(), None);
    assert!(matches!(r.ready("daemon"), Err(Stop::NoAccount(_))));
    assert_eq!(r.state(), Ok(()));

    // A program with odd arguments, and one that root runs for the account.
    as_agent("cd /usr; /bin/echo 'two words' '\"q\"' \"$(printf 'a\\nb')\"");
    let l = recorded(&places.log, "a\nb");
    assert_eq!(l["args"][1], "two words");
    assert_eq!(l["args"][2], "\"q\"");
    assert_eq!((&l["uid"], &l["cwd"]), (&AGENT.1.into(), &"/usr".into()));
    let s = Command::new("/bin/sh")
        .args([
            "-c",
            "echo 65534 > /proc/self/loginuid; /bin/echo for-the-account",
        ])
        .status()
        .unwrap();
    assert!(s.success());
    let l = recorded(&places.log, "for-the-account");
    assert_eq!((&l["uid"], &l["auid"]), (&0.into(), &AGENT.1.into()));
    // The helper's own test isn't in the record.
    assert!(!lines(&places.log).iter().any(|l| l["args"][1] == "__probe"));

    // What goes to Keyholder about it.
    r.settle().unwrap();
    let batch = r.unsent(host(1)).unwrap().unwrap();
    batch.check().unwrap();
    let row = |what: &str| batch.ran.iter().find(|r| r.line.contains(what)).unwrap();
    let odd = row("two words");
    assert_eq!((odd.account.as_str(), odd.root), ("nobody", false));
    let root = row("for-the-account");
    assert_eq!((root.account.as_str(), root.root), ("nobody", true));
    r.delivered(host(1), batch.number).unwrap();
    assert_eq!(r.unsent(host(1)).unwrap(), None);

    // Rules that hide things, in front of the helper's or for all new processes. The first is put right.
    {
        let _hide = Rule::add("-A", &["never,exit", "-F", "uid=65534"]);
        r.ready("nobody").unwrap();
        as_agent("/bin/echo behind-a-never-rule");
        recorded(&places.log, "behind-a-never-rule");
    }
    {
        let _hide = Rule::add("-a", &["never,task"]);
        assert_eq!(r.ready("nobody"), Err(Stop::TasksBlind));
    }
    {
        let _hide = Rule::add("-a", &["always,exclude", "-F", "msgtype=EXECVE"]);
        assert_eq!(r.ready("nobody"), Err(Stop::Excluded));
    }
    r.ready("nobody").unwrap();

    // As a restart of auditd does.
    auditctl(&["-D"]);
    r.ready("nobody").unwrap();
    as_agent("/bin/echo after-the-rules-were-gone");
    recorded(&places.log, "after-the-rules-were-gone");
    assert!(
        lines(&places.log)
            .iter()
            .any(|l| l["what"] == "rules_put_back")
    );

    auditctl(&["-e", "0"]);
    let off = r.ready("nobody");
    auditctl(&["-e", "1"]);
    assert_eq!(off, Err(Stop::Off));
    r.ready("nobody").unwrap();

    // A process from before that good look.
    auditctl(&["-e", "0"]);
    let mut old = Command::new("sleep")
        .arg("60")
        .uid(AGENT.1)
        .gid(AGENT.1)
        .spawn()
        .unwrap();
    r.ready("nobody").unwrap_err();
    auditctl(&["-e", "1"]);
    std::thread::sleep(Duration::from_millis(50));
    let found = r.ready("nobody");
    old.kill().unwrap();
    old.wait().unwrap();
    assert!(
        matches!(&found, Err(Stop::OldProcess { pid, .. }) if *pid == old.id()),
        "{found:?}"
    );
    r.ready("nobody").unwrap();

    let ring = "/proc/sys/kernel/io_uring_disabled";
    let was = fs::read_to_string(ring).unwrap();
    fs::write(ring, "0").unwrap();
    let on = r.ready("nobody");
    fs::write(ring, was.trim()).unwrap();
    assert_eq!(on, Err(Stop::Ring("nobody".to_owned())));
    r.ready("nobody").unwrap();

    // After a loss it stays stopped until the owner has looked.
    fs::write(places.log.join("lost.json"), "{}").unwrap();
    assert_eq!(r.ready("nobody"), Err(Stop::Lost));
    assert!(last_found(&places).unwrap().unwrap().contains("resume"));
    as_agent("/bin/echo while-it-waits");
    recorded(&places.log, "while-it-waits");
    resume(&places).unwrap();
    r.ready("nobody").unwrap();

    // One that reads too slowly is told that records are gone, while the kernel's own count stays as it was.
    let lost = || Control::open().unwrap().status().unwrap().lost;
    let before = lost();
    let mut slow = Listener::open().unwrap();
    {
        let _many = Rule::add("-a", &["always,exit", "-S", "getppid", "-k", "kh-test"]);
        flood();
    }
    let mut heard = false;
    while let h @ (Heard::Record(..) | Heard::Lost) = slow.next(Duration::ZERO).unwrap() {
        heard |= h == Heard::Lost;
    }
    assert!(heard);
    assert_eq!(lost(), before);
    // The helper's own reader kept up.
    r.ready("nobody").unwrap();

    // Once the account is gone, so are its rules.
    trust.with(|t| t.remove_account("nobody")).unwrap();
    assert!(matches!(r.ready("nobody"), Err(Stop::NoAccount(_))));
    let watcher = r.clone();
    std::thread::spawn(move || watcher.watch());
    let until = Instant::now() + Duration::from_secs(10);
    while Control::open()
        .unwrap()
        .rules()
        .unwrap()
        .iter()
        .any(kh_hostd::recording::rules::Rule::is_ours)
    {
        assert!(Instant::now() < until, "rules were left behind");
        std::thread::sleep(Duration::from_millis(50));
    }
}
