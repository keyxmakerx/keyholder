//! Recording, with the kernel's own audit system.
//!
//! Needs root, a running audit daemon and `io_uring` turned off. It changes the machine's audit rules while it runs, so
//! everything is in one test. `scripts/test-root.sh` prepares the machine.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Cgroups, Key, ORIGIN, copy, host, root, safe_dir};
use kh_core::activity::{self, FileAction, Recording, Refused, Touched};
use kh_core::id::{DeliveryId, FolderLoanId, IdentityId};
use kh_core::root::folder::{FOLDER_VERSION, FolderDoc, Listed};
use kh_hostd::beside::Beside;
use kh_hostd::folders::keeper::Watch;
use kh_hostd::folders::walk::open_real;
use kh_hostd::recording::files::Files;
use kh_hostd::recording::kernel::{Control, Heard, Listener};
use kh_hostd::recording::reads::Watched;
use kh_hostd::recording::{Places, Ready, Recorder, Stop, last_found, x32};
use kh_hostd::run::Runner;
use kh_hostd::trust::{Trust, TrustFile};
use kh_proof::enrol::Answer;
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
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

fn lent(path: &Path, id: u8) -> FolderDoc {
    let m = fs::metadata(path).unwrap();
    FolderDoc {
        v: FOLDER_VERSION,
        id: FolderLoanId::from_parts(1, [id; 10]).unwrap(),
        host: host(1),
        nonce: String::new(),
        account: AGENT.0.to_owned(),
        uid: AGENT.1,
        identity: IdentityId::from_parts(1, [1; 10]).unwrap(),
        serial: 1,
        path: path.to_str().unwrap().to_owned(),
        dev: m.dev(),
        inode: m.ino(),
        owner: "root".to_owned(),
        write: true,
        minutes: 60,
        files: 9,
        folders: 2,
        bytes: 0,
        largest: Vec::new(),
        left_out: Listed::default(),
        included: BTreeSet::new(),
        git: false,
        starts_programs: Listed::default(),
        already_open: false,
    }
}

/// What the lines say was done, with who did it.
fn rows(r: &Recorder) -> Vec<Touched> {
    r.settle().unwrap();
    let mut all = Vec::new();
    while let Some(b) = r.unsent(host(1)).unwrap() {
        b.check().unwrap();
        r.delivered(host(1), b.number).unwrap();
        all.extend(b.files);
    }
    all
}

/// Tries that the kernel refuses, with rights as a loan sets them.
fn refused_tries(r: &Recorder, files: &Files) {
    use FileAction::{Created, Read, Written};
    let site = tempfile::Builder::new()
        .prefix("kh-lent-")
        .tempdir_in("/srv")
        .unwrap();
    let at = |p: &str| site.path().join(p);
    let mode = |p: &str, m| fs::set_permissions(at(p), Permissions::from_mode(m)).unwrap();
    fs::create_dir_all(at("sub/.ssh/deep")).unwrap();
    fs::create_dir(at("fixed")).unwrap();
    for (p, m) in [("", 0o755), ("sub", 0o755), ("fixed", 0o755)] {
        mode(p, m);
    }
    for p in [".env", "plain", "sub/.ssh/id", "sub/.ssh/deep/key"] {
        fs::write(at(p), "x").unwrap();
    }
    for (p, m) in [(".env", 0o600), ("plain", 0o600), ("sub/.ssh", 0o700)] {
        mode(p, m);
    }
    let doc = lent(site.path(), 4);
    let top = open_real(&doc.path).unwrap();
    files.watch(&doc, &top).unwrap();
    let inode = |p: &str| fs::metadata(at(p)).unwrap().ino();
    let closed = [".env", "sub/.ssh", "sub/.ssh/id", "sub/.ssh/deep"].map(inode);
    files.leaves_out(doc.id, Path::new("/nowhere"), closed.into());
    Command::new("/bin/sh")
        .args([
            "-c",
            &format!(
                "cd {}/sub; exec 2> /dev/null; cat ../.env ../.env; echo x >> ../.env; cat .ssh/id; \
                 cat ../fixed/../sub/.ssh/deep/key; ls .ssh; cat ../plain; echo x > ../fixed/new; cat ../none; \
                 cat /etc/shadow; cat /root/.ssh/id; true",
                doc.path
            ),
        ])
        .uid(AGENT.1)
        .gid(AGENT.1)
        .status()
        .unwrap();
    files.settle(doc.id).unwrap();
    let all = rows(r);
    let mut got: Vec<_> = all
        .iter()
        .filter(|t| t.refused.is_some())
        .map(|t| (t.path.as_str(), t.action, t.refused.unwrap(), t.times))
        .collect();
    got.sort_by_key(|g| (g.0, g.1.as_str()));
    let out = Refused::LeftOut;
    assert_eq!(
        got,
        [
            (".env", Read, out, 2),
            (".env", Written, out, 1),
            ("fixed/", Created, Refused::NoAccess, 1),
            ("plain", Read, Refused::NoAccess, 1),
            ("sub/.ssh", Read, out, 1),
            ("sub/.ssh/deep/key", Read, out, 1),
            ("sub/.ssh/id", Read, out, 1),
        ],
        "{all:#?}"
    );
    assert!(all.iter().all(|t| t.account.as_deref() == Some("nobody")));
    files.unwatch(doc.id).unwrap();
}

/// Very many refused tries, none of them in the lent folder.
fn a_flood(r: &Recorder, files: &Files) {
    let site = tempfile::Builder::new()
        .prefix("kh-lent-")
        .tempdir_in("/srv")
        .unwrap();
    let doc = lent(site.path(), 5);
    let top = open_real(&doc.path).unwrap();
    files.watch(&doc, &top).unwrap();
    // The shell opens the file itself, so this starts no programs.
    Command::new("/bin/sh")
        .args([
            "-c",
            "i=0; while [ $i -lt 12000 ]; do { read -r x < /etc/shadow; } 2> /dev/null; i=$((i + 1)); done",
        ])
        .uid(AGENT.1)
        .gid(AGENT.1)
        .status()
        .unwrap();
    files.settle(doc.id).unwrap();
    r.settle().unwrap();
    let mut floods = Vec::new();
    while let Some(b) = r.unsent(host(1)).unwrap() {
        b.check().unwrap();
        r.delivered(host(1), b.number).unwrap();
        floods.extend(b.floods);
    }
    assert_eq!(floods.len(), 1, "{floods:?}");
    assert_eq!(floods[0].loan, doc.id);
    assert!(floods[0].tries >= 10_000, "{floods:?}");
    files.unwatch(doc.id).unwrap();
}

fn in_a_lent_folder(r: &Recorder, files: &Files, log: &Path) {
    use FileAction::{Created, Deleted, Read, Renamed, Rights, Written};
    let site = tempfile::Builder::new()
        .prefix("kh-lent-")
        .tempdir_in("/srv")
        .unwrap();
    let at = |p: &str| site.path().join(p);
    let put = |p: &str, text: &str| {
        fs::write(at(p), text).unwrap();
        fs::set_permissions(at(p), Permissions::from_mode(0o666)).unwrap();
    };
    fs::create_dir(at("sub")).unwrap();
    for d in ["", "sub"] {
        fs::set_permissions(at(d), Permissions::from_mode(0o777)).unwrap();
    }
    for p in ["read", "edited", "saved", "moved", "gone", "theirs", "mode"] {
        put(p, &format!("{p} before\n"));
    }
    put(".env", "TOKEN=hunter2-before\n");
    put("sub/inner", "inner\n");
    let doc = lent(site.path(), 1);
    let top = open_real(&doc.path).unwrap();
    files.watch(&doc, &top).unwrap();
    // The first look must not count as what the AI did, nor anything that others only read.
    fs::read(at("read")).unwrap();
    assert_eq!(rows(r), []);

    let here = format!("cd {}; ", doc.path);
    as_agent(&format!(
        "{here} cat read read > /dev/null; echo more >> edited; echo new > new; echo b > sub/.tmp; \
         echo saved again > .s; mv .s saved; mv moved sub/moved; mv sub deep; echo x >> deep/inner; rm gone; \
         chmod 600 new; echo T=hunter2-after > .env; ls -l > /dev/null; echo t > short; rm short; \
         ln -s /etc/passwd link; mkdir made; cat /etc/passwd > /dev/null",
    ));
    fs::write(at("theirs"), "theirs after\n").unwrap();
    // Looks at everything right away.
    files.watch(&doc, &top).unwrap();
    files.settle(doc.id).unwrap();
    let all = rows(r);
    let has = |a: FileAction, p: &str| {
        let hits: Vec<_> = all
            .iter()
            .filter(|t| t.action == a && t.path == p)
            .collect();
        assert_eq!(hits.len(), 1, "{a:?} {p}: {all:#?}");
        hits[0]
    };
    for (a, p) in [
        (Read, "read"),
        (Written, "edited"),
        (Created, "new"),
        (Created, "sub/.tmp"),
        (Created, ".s"),
        (Written, "deep/inner"),
        (Deleted, "gone"),
        (Rights, "new"),
        (Written, ".env"),
        (Created, "short"),
        (Deleted, "short"),
        (Created, "link"),
        (Created, "made"),
    ] {
        let t = has(a, p);
        assert_eq!(t.account.as_deref(), Some("nobody"), "{t:?}");
        assert!(t.program.starts_with("/usr/"), "{t:?}");
    }
    assert_eq!(has(Written, "edited").size, Some(19));
    assert_eq!(has(Renamed, ".s").to.as_deref(), Some("saved"));
    assert_eq!(has(Renamed, "moved").to.as_deref(), Some("sub/moved"));
    assert_eq!(has(Renamed, "sub").to.as_deref(), Some("deep"));
    // Nobody recorded this one, so it isn't put down to the AI.
    let t = has(Written, "theirs");
    assert_eq!((&t.account, t.program.as_str()), (&None, ""));
    assert_eq!(all.iter().filter(|t| t.account.is_none()).count(), 1);

    // On this machine: what changed, with the text before and after, but not of a file that looks like a secret.
    let own = log.parent().unwrap().join("files").join(doc.id.to_string());
    let changes = fs::read_to_string(own.join("changes")).unwrap();
    let change = |p: &str| -> serde_json::Value {
        changes
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|c| c["path"] == p)
            .unwrap_or_else(|| panic!("{p}: {changes}"))
    };
    let text = |c: &serde_json::Value| {
        fs::read_to_string(own.join("copies").join(c["sha256"].as_str().unwrap())).unwrap()
    };
    for (p, was, now) in [
        ("edited", "edited before\n", "edited before\nmore\n"),
        ("saved", "saved before\n", "saved again\n"),
        ("theirs", "theirs before\n", "theirs after\n"),
    ] {
        let c = change(p);
        assert_eq!(
            (text(&c["was"]).as_str(), text(&c["now"]).as_str()),
            (was, now)
        );
    }
    assert_eq!(text(&change("gone")["was"]), "gone before\n");
    let activity::Answer::Changes { files: told, more } = r.changes(doc.id).unwrap() else {
        panic!("no changes");
    };
    let of = |p: &str| told.iter().find(|c| c.path == p).unwrap();
    assert_eq!(more, 0);
    assert_eq!(
        of("edited").lines.as_deref(),
        Some("@@ -1 +1,2 @@\n edited before\n+more\n")
    );
    assert_eq!(
        (of("theirs").unexplained, of("edited").unexplained),
        (true, false)
    );
    assert_eq!(of(".env").lines, None);
    let env = change(".env");
    assert_eq!(
        (&env["was"]["copy"], &env["now"]["copy"]),
        (&false.into(), &false.into())
    );
    files.unwatch(doc.id).unwrap();
    let copies: Vec<String> = fs::read_dir(own.join("copies"))
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(!copies.iter().any(|c| c.contains("hunter2")));
    // Nothing is kept of what didn't change.
    assert!(!copies.iter().any(|c| c == "read before\n"));
    assert!(!own.join("index").exists());

    // A program that writes long after it opened the file: no record says when. The next look finds it.
    let doc = lent(site.path(), 2);
    files.watch(&doc, &top).unwrap();
    let mut late = Command::new("/bin/sh")
        .args([
            "-c",
            &format!("{here} exec 3>>edited; read x; echo late >&3"),
        ])
        .uid(AGENT.1)
        .gid(AGENT.1)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let opened = Instant::now();
    while !rows(r)
        .iter()
        .any(|t| t.action == Written && t.path == "edited" && t.account.is_some())
    {
        assert!(opened.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(50));
    }
    files.settle(doc.id).unwrap();
    assert_eq!(rows(r), []);
    drop(late.stdin.take());
    assert!(late.wait().unwrap().success());
    files.settle(doc.id).unwrap();
    let all = rows(r);
    assert_eq!((all.len(), all[0].path.as_str()), (1, "edited"), "{all:?}");
    assert_eq!((all[0].action, &all[0].account), (Written, &None));

    // As after a crash: another recorder finds what was changed meanwhile.
    let again = Files::new(log.parent().unwrap().join("files"), "/run/keyholder".into());
    fs::write(at("read"), "read after\n").unwrap();
    assert!(again.settle(doc.id).is_err(), "nobody records yet");
    drop(again);
    files.settle(doc.id).unwrap();
    let all = rows(r);
    assert_eq!((all.len(), all[0].path.as_str()), (1, "read"), "{all:?}");
    files.unwatch(doc.id).unwrap();
    files.unwatch(doc.id).unwrap();

    // Work as heavy as an install must not lose anything.
    let doc = lent(site.path(), 3);
    files.watch(&doc, &top).unwrap();
    as_agent(&format!(
        "{here} mkdir many; cd many; i=0; while [ $i -lt 3000 ]; do echo $i > $i; mv $i a$i; i=$((i+1)); done; \
         cat a* > /dev/null; cat a* > /dev/null; rm -r ../many",
    ));
    r.ready("nobody").unwrap();
    files.settle(doc.id).unwrap();
    files.unwatch(doc.id).unwrap();
    let mut many = 0;
    while let Some(b) = r.unsent(host(1)).unwrap() {
        b.check().unwrap();
        assert!(b.files.iter().all(|f| f.account.is_some()), "{:?}", b.files);
        many += b.more_files + b.files.iter().map(|f| u64::from(f.times)).sum::<u64>();
        r.delivered(host(1), b.number).unwrap();
    }
    // Made, renamed, read twice and removed, and the folder itself made and removed.
    assert_eq!(many, 3000 * 5 + 2);
}

/// The account can stop its own processes, and the helper's test program is one of them.
fn a_test_program_that_hangs(r: &Arc<Recorder>, trust: &TrustFile, runner: &Runner) {
    let mut ai = Command::new("/bin/sh")
        .args(["-c", "while :; do kill -s STOP -- -1; done 2> /dev/null"])
        .uid(AGENT.1)
        .gid(AGENT.1)
        .spawn()
        .unwrap();
    for _ in 0..200 {
        let begun = Instant::now();
        let found = r.ready("nobody");
        assert!(begun.elapsed() < Duration::from_secs(9), "{found:?}");
        if found != Ok(()) {
            assert_eq!(found, Err(Stop::Probe("nobody".to_owned())));
            break;
        }
    }
    ai.kill().unwrap();
    ai.wait().unwrap();
    r.ready("nobody").unwrap();

    // One of which no record comes and that never ends. It says no to x32.
    let dir = safe_dir();
    let probe = dir.path().join("probe");
    fs::write(
        &probe,
        "#!/bin/sh\n[ \"$1\" = __x32 ] && exit 11\nexec sleep 600\n",
    )
    .unwrap();
    fs::set_permissions(&probe, Permissions::from_mode(0o755)).unwrap();
    let places = Places {
        log: dir.path().join("activity"),
        boot: dir.path().join("recording.json"),
        probe,
    };
    let files = Files::new(dir.path().join("files"), "/run/keyholder".into());
    let slow = Recorder::start(
        places,
        trust.clone(),
        files,
        runner.clone(),
        Beside::allowed(),
    )
    .unwrap();
    let begun = Instant::now();
    let all: Vec<_> = (0..5)
        .map(|_| {
            let slow = slow.clone();
            std::thread::spawn(move || (slow.ready("nobody"), begun.elapsed()))
        })
        .collect();
    let all: Vec<_> = all.into_iter().map(|t| t.join().unwrap()).collect();
    // Nobody waits for the others without an end.
    assert!(all.iter().all(|(_, t)| *t < Duration::from_secs(24)));
    let is = |code| {
        all.iter()
            .filter(move |(f, _)| f.as_ref().unwrap_err().code() == Some(code))
    };
    assert!(is(Recording::Probe).count() >= 2, "{all:?}");
    assert!(is(Recording::Unclear).count() >= 1, "{all:?}");
    assert!(slow.last().is_err());
    let left = fs::read_dir(&runner.cgroups).unwrap().flatten();
    assert_eq!(left.filter(|e| e.path().is_dir()).count(), 0);
}

/// Someone who isn't the service reads a delivered value.
fn a_delivered_value(r: &Recorder, files: &Files) {
    let dir = safe_dir();
    let path = dir.path().join("db").display().to_string();
    let id = DeliveryId::from_parts(1, [7; 10]).unwrap();
    let watched = Watched {
        path: path.clone(),
        readers: [0, 1].into(),
    };
    // The rule is there before the file.
    files.watch_reads([(id, watched)].into());
    fs::write(&path, "x").unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    let read_as = |uid: u32| {
        let mut c = Command::new("/bin/cat");
        c.arg(&path).uid(uid).gid(uid).stdout(Stdio::null());
        assert!(c.status().unwrap().success());
    };
    read_as(0);
    read_as(1);
    r.settle().unwrap();
    assert_eq!(files.strangers(), []);
    // By another name too, and in place of the old one as a new value comes.
    fs::write(dir.path().join("new"), "y").unwrap();
    fs::rename(dir.path().join("new"), &path).unwrap();
    fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
    read_as(AGENT.1);
    read_as(AGENT.1);
    let until = Instant::now() + Duration::from_secs(10);
    let seen = loop {
        let s = files.strangers();
        if !s.is_empty() {
            break s;
        }
        assert!(Instant::now() < until, "the read was never seen");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(seen, [(id, AGENT.1)]);
    r.ready("nobody").unwrap();
    files.watch_reads([].into());
    r.settle().unwrap();
    let _ = files.strangers();
    read_as(AGENT.1);
    r.settle().unwrap();
    assert_eq!(files.strangers(), []);
    r.ready("nobody").unwrap();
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
    let cgroups = Cgroups::new();
    let runner = Runner {
        cgroups: cgroups.0.clone(),
        starter: env!("CARGO_BIN_EXE_kh-hostd").into(),
    };
    let machine = tempfile::tempdir().unwrap();
    fs::create_dir(machine.path().join("proc")).unwrap();
    // The kernels that this runs on have x32 off or left out. One where it is on can't be used for this test.
    assert!(!x32::is_on(&runner, &places.probe).unwrap());
    let files = Files::new(dir.path().join("files"), "/run/keyholder".into());
    let r = Recorder::start(
        places.clone(),
        trust.clone(),
        files.clone(),
        runner.clone(),
        Beside::at(machine.path()),
    )
    .unwrap();
    assert_eq!(r.state(), Err(Stop::Starting));
    assert!(last_found(&places).unwrap().is_some());

    // Asked before it ever checked, as when a request comes right after the service's start.
    assert_eq!(r.last(), Ok(()));
    r.ready("nobody").unwrap();
    assert_eq!(last_found(&places).unwrap(), None);
    assert!(matches!(r.ready("daemon"), Err(Stop::NoAccount(_))));
    assert_eq!(r.state(), Ok(()));

    // A Keyholder that comes later, and is stopped. Only the look before something starts goes to the disk.
    let volume = machine.path().join("var/lib/docker/volumes/k/_data");
    fs::create_dir_all(&volume).unwrap();
    fs::write(volume.join("keyholder.sqlite3"), "").unwrap();
    assert_eq!(r.last(), Ok(()));
    let beside = |r: Result<(), Stop>| {
        let e = r.unwrap_err();
        assert!(
            matches!(&e, Stop::Beside(w) if w.contains("volume k ")),
            "{e}"
        );
        assert_eq!(e.code(), Some(Recording::BesideKeyholder));
    };
    beside(r.apart());
    beside(r.ready("nobody"));
    // It isn't forgotten at a look that is only about what runs. The recording itself goes on.
    beside(r.last());
    assert_eq!(last_found(&places).unwrap(), None);
    fs::remove_dir_all(machine.path().join("var")).unwrap();
    r.ready("nobody").unwrap();
    assert_eq!(r.last(), Ok(()));
    // Nor may anything start where Keyholder's address is this machine's own.
    r.address_here(true);
    assert!(matches!(r.ready("nobody"), Err(Stop::Beside(_))));
    r.address_here(false);
    r.ready("nobody").unwrap();

    // A program with odd arguments, and one that root runs for the account.
    as_agent("cd /usr; /bin/true 'two words' '\"q\"' \"$(printf 'a\\nb')\"");
    let l = recorded(&places.log, "a\nb");
    assert_eq!(l["args"][1], "two words");
    assert_eq!(l["args"][2], "\"q\"");
    assert_eq!((&l["uid"], &l["cwd"]), (&AGENT.1.into(), &"/usr".into()));
    let s = Command::new("/bin/sh")
        .args([
            "-c",
            "echo 65534 > /proc/self/loginuid; /bin/true for-the-account",
        ])
        .status()
        .unwrap();
    assert!(s.success());
    let l = recorded(&places.log, "for-the-account");
    assert_eq!((&l["uid"], &l["auid"]), (&0.into(), &AGENT.1.into()));
    // A password from a program of its own to one that reads it.
    as_agent("/usr/bin/printf pw-in-a-pipe | sudo -S true; true");
    recorded(&places.log, "pw-in-a-pipe");
    // The helper's own test isn't in the record.
    assert!(!lines(&places.log).iter().any(|l| l["args"][1] == "__probe"));

    // What goes to Keyholder about it.
    r.settle().unwrap();
    let batch = r.unsent(host(1)).unwrap().unwrap();
    batch.check().unwrap();
    let row = |what: &str| batch.ran.iter().find(|r| r.line.contains(what)).unwrap();
    let mut writers = batch.ran.iter().filter(|r| r.program.ends_with("/printf"));
    assert!(writers.any(|r| r.line == "/usr/bin/printf [redacted]"));
    assert!(!batch.ran.iter().any(|r| r.line.contains("pw-in-a-pipe")));
    let odd = row("two words");
    assert_eq!((odd.account.as_str(), odd.root), ("nobody", false));
    let root = row("for-the-account");
    assert_eq!((root.account.as_str(), root.root), ("nobody", true));
    r.delivered(host(1), batch.number).unwrap();
    assert_eq!(r.unsent(host(1)).unwrap(), None);

    // Before the others, which start thousands of programs. Those look for libraries where `cargo test` tells them to,
    // and that can be a folder closed to the account.
    a_flood(&r, &files);
    in_a_lent_folder(&r, &files, &places.log);
    refused_tries(&r, &files);
    a_delivered_value(&r, &files);

    a_test_program_that_hangs(&r, &trust, &runner);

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
    fs::write(
        places.log.join("lost.json"),
        "{\"at\":5,\"how\":\"kernel\"}",
    )
    .unwrap();
    let own = Permissions::from_mode(0o600);
    fs::set_permissions(places.log.join("lost.json"), own).unwrap();
    assert_eq!(r.lost().unwrap(), Some(5));
    // What the owner saw was an earlier one.
    assert!(!r.seen(4).unwrap());
    assert_eq!(r.ready("nobody"), Err(Stop::Lost));
    assert!(last_found(&places).unwrap().unwrap().contains("resume"));
    as_agent("/bin/echo while-it-waits");
    recorded(&places.log, "while-it-waits");
    assert!(r.seen(5).unwrap());
    assert_eq!(r.lost().unwrap(), None);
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
