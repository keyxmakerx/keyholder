//! Lends folders as root on this machine, and tries the ways out that decision 0004 lists.
//!
//! These need root. Without it they do nothing, unless `KH_TEST_ROOT=1` says that they must run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Cgroups, cgroup_mount, root, safe_dir};
use kh_core::id::{FolderLoanId, HostId, IdentityId};
use kh_core::root::Section;
use kh_core::root::folder::{FOLDER_VERSION, FolderDoc, Listed};
use kh_hostd::beside::Beside;
use kh_hostd::console::Console;
use kh_hostd::daemon::Place;
use kh_hostd::folders::acl::Rights;
use kh_hostd::folders::holders::{Uids, end_account, end_holders, only};
use kh_hostd::folders::keeper::{Keeper, Watch};
use kh_hostd::folders::reach::{Files, Look};
use kh_hostd::folders::survey::{Found, Refusal, check_not_run, reachable, survey};
use kh_hostd::folders::walk::{Names, Order, Seen, open_inside, open_real, walk};
use kh_hostd::folders::{Folders, Loan, OpenError, Undo};
use kh_hostd::paths::Who;
use kh_hostd::records::Approval;
use rustix::fs::{CWD, FileType, Mode, OFlags};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, lchown, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const SAM: u32 = 54_000;
const TEAM: u32 = 54_001;

/// A folder of Sam's in a closed home, and an account for the AI that no other test uses.
struct World {
    dir: TempDir,
    folder: PathBuf,
    folders: Folders,
    ai: u32,
    /// Where the account's programs run, as in a login. The helper never freezes the cgroup that it is in itself.
    login: Cgroups,
}

fn write(p: &Path, text: &str, mode: u32) {
    fs::write(p, text).unwrap();
    fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    chown(p, Some(SAM), Some(TEAM)).unwrap();
}

fn mkdir(p: &Path, mode: u32) {
    fs::create_dir(p).unwrap();
    fs::set_permissions(p, Permissions::from_mode(mode)).unwrap();
    chown(p, Some(SAM), Some(TEAM)).unwrap();
}

/// Everything about a folder that a loan could leave behind.
type State = BTreeMap<PathBuf, (u32, u32, u32, Rights)>;

fn state(folder: &Path) -> State {
    let top = open_real(folder.to_str().unwrap()).unwrap();
    let mut all = State::new();
    walk::<kh_hostd::folders::Stuck>(&top, &Names::default(), Order::Before, None, &mut |e| {
        if e.seen.kind() != FileType::Symlink {
            let r = Rights::read(e.fd, e.seen.mode, e.seen.is_folder()).unwrap();
            all.insert(e.path.to_owned(), (e.seen.mode, e.seen.uid, e.seen.gid, r));
        }
        Ok(())
    })
    .unwrap();
    all
}

impl World {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(54_100);
        let dir = safe_dir();
        let home = dir.path().join("sam");
        mkdir(&home, 0o750);
        let folder = home.join("site");
        mkdir(&folder, 0o755);
        write(&folder.join("index.html"), "hello", 0o644);
        write(&folder.join("private.txt"), "for sam", 0o600);
        write(&folder.join("run.sh"), "#!/bin/sh\necho ran\n", 0o700);
        write(&folder.join(".env"), "TOKEN=abc", 0o666);
        write(
            &folder.join("server.txt"),
            "-----BEGIN PRIVATE KEY-----\nabc\n",
            0o644,
        );
        mkdir(&folder.join("css"), 0o2770);
        write(&folder.join("css/main.css"), "body {}", 0o640);
        mkdir(&folder.join(".aws"), 0o777);
        write(&folder.join(".aws/config"), "key", 0o666);
        symlink("/etc/passwd", folder.join("link")).unwrap();
        lchown(folder.join("link"), Some(SAM), Some(TEAM)).unwrap();
        let folders = Folders {
            records: dir.path().join("loans"),
            places: dir.path().join("places"),
            cgroups: cgroup_mount(),
        };
        Self {
            dir,
            folder,
            folders,
            ai: NEXT.fetch_add(1, Ordering::Relaxed),
            login: Cgroups::new(),
        }
    }

    /// A machine with its records in `state`.
    fn installed(&self, state: &Path) -> Place {
        let run = self.dir.path().join("run");
        Place {
            state: state.to_owned(),
            socket: run.join("agent.sock"),
            run,
            places: self.folders.places.clone(),
            program: PathBuf::new(),
            net_program: PathBuf::new(),
            net_ids: None,
            systemd: None,
            beside: Beside::allowed(),
        }
    }

    fn who(&self) -> Who {
        Who {
            uid: self.ai,
            gids: vec![self.ai],
        }
    }

    fn look(&self, write: bool, names: &Names) -> Result<Found, Refusal> {
        let top = open_real(self.folder.to_str().unwrap()).unwrap();
        survey(&top, &self.who(), write, names, false).map(|s| s.0)
    }

    fn rule(&self, write: bool) -> &'static str {
        self.look(write, &Names::default()).unwrap_err().rule
    }

    fn loan(&self, write: bool, n: u64) -> Loan {
        let seen = Seen::of(open_real(self.folder.to_str().unwrap()).unwrap()).unwrap();
        let place = self
            .folders
            .place(self.ai, "agent", self.folder.to_str().unwrap())
            .unwrap();
        Loan {
            doc: FolderDoc {
                v: FOLDER_VERSION,
                id: FolderLoanId::from_parts(n, [1; 10]).unwrap(),
                host: HostId::from_parts(1, [1; 10]).unwrap(),
                nonce: "0".repeat(64),
                account: "agent".to_owned(),
                uid: self.ai,
                identity: IdentityId::from_parts(1, [1; 10]).unwrap(),
                serial: 1,
                path: self.folder.to_str().unwrap().to_owned(),
                dev: seen.dev,
                inode: seen.inode,
                owner: "sam".to_owned(),
                write,
                minutes: 60,
                files: 0,
                folders: 0,
                bytes: 0,
                largest: vec![],
                left_out: Listed::default(),
                included: [].into(),
                git: false,
                starts_programs: Listed::default(),
                already_open: false,
            },
            minutes: 60,
            approval: Approval {
                passkey: "p".to_owned(),
                nonce: "00".to_owned(),
                assertion: "{}".to_owned(),
            },
            place,
            owner: seen.uid,
            group: seen.gid,
        }
    }

    fn try_open(&self, write: bool, names: &Names) -> Result<Undo, OpenError> {
        let top = open_real(self.folder.to_str().unwrap()).unwrap();
        let (_, before) = survey(&top, &self.who(), write, names, false)?;
        self.folders.open(self.loan(write, 1), top, before, names)
    }

    fn open(&self, write: bool) -> Undo {
        self.try_open(write, &Names::default()).unwrap()
    }

    fn command(&self, script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script])
            .uid(self.ai)
            .gid(self.ai)
            .current_dir("/")
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        c
    }

    /// Runs a shell script as the AI, with `$P` for the place where it finds the folder and `$F` for the real one.
    fn ai(&self, script: &str) -> Option<String> {
        let place = self.folders.places.join("agent/site");
        let o = self
            .command(script)
            .env("P", place)
            .env("F", &self.folder)
            .env("OUT", self.dir.path().join("out"))
            .output()
            .unwrap();
        if !o.status.success() {
            eprintln!("{}: {}", o.status, String::from_utf8_lossy(&o.stderr));
        }
        o.status
            .success()
            .then(|| String::from_utf8(o.stdout).unwrap())
    }

    /// Runs a shell script as Sam in the folder.
    fn sam(&self, script: &str) -> bool {
        Command::new("/bin/sh")
            .args(["-c", script])
            .uid(SAM)
            .gid(TEAM)
            .current_dir(&self.folder)
            .status()
            .unwrap()
            .success()
    }

    fn start(&self, script: &str) -> Child {
        let place = self.folders.places.join("agent/site");
        let c = self
            .command(&format!("{script}; exec sleep 60"))
            .env("P", place)
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        fs::write(self.login.0.join("cgroup.procs"), c.id().to_string()).unwrap();
        c
    }
}

fn end(u: &mut Undo) -> kh_hostd::folders::Ended {
    let done = u.end(&mut || Ok(())).unwrap();
    u.forget().unwrap();
    done
}

#[test]
fn a_loan_leaves_everything_as_it_was() {
    if !root() {
        return;
    }
    for write in [false, true] {
        let w = World::new();
        let before = state(&w.folder);
        assert_eq!(w.ai("cat $F/index.html"), None, "the home is closed");
        let mut u = w.open(write);
        assert_eq!(w.ai("cat $P/index.html").unwrap(), "hello");
        assert_eq!(w.ai("cat $P/private.txt").unwrap(), "for sam");
        assert_eq!(w.ai("$P/run.sh").unwrap(), "ran\n");
        assert_eq!(w.ai("cat $P/css/main.css").unwrap(), "body {}");
        for closed in [".env", "server.txt", ".aws/config"] {
            assert_eq!(w.ai(&format!("cat $P/{closed}")), None, "{closed}");
        }
        assert_eq!(w.ai("ls $P/.aws"), None);
        assert_eq!(w.ai("cat $F/index.html"), None, "the home stays closed");
        assert_eq!(w.ai("echo x >> $P/index.html").is_some(), write);
        assert_eq!(w.ai("echo x > $P/new").is_some(), write);
        // Nobody else got more than before.
        let other = Command::new("cat")
            .arg(w.folders.places.join("agent/site/index.html"))
            .uid(w.ai + 1000)
            .gid(w.ai + 1000)
            .stderr(Stdio::null())
            .status()
            .unwrap();
        assert!(!other.success());

        let done = end(&mut u);
        assert_eq!((done.handed_over, done.gone), (u32::from(write), 0));
        assert_eq!(w.ai("ls $P"), None);
        let mut after = state(&w.folder);
        if write {
            let (mode, uid, gid, r) = after.remove(Path::new("new")).unwrap();
            assert_eq!((mode & 0o7777, uid, gid), (0o644, SAM, TEAM));
            assert_eq!((r.access, r.default), (None, None));
        }
        assert_eq!(after, before);
        assert!(w.folders.all().unwrap().is_empty());
        assert!(!w.folders.places.join("agent/site").exists());
    }
}

#[test]
fn what_is_named_in_the_request_is_lent_too() {
    if !root() {
        return;
    }
    let w = World::new();
    let names = |p: &str| Names {
        included: [p.to_owned()].into(),
        ..Names::default()
    };
    let mut u = w.try_open(false, &names(".env")).unwrap();
    assert_eq!(w.ai("cat $P/.env").unwrap(), "TOKEN=abc");
    assert_eq!(w.ai("cat $P/server.txt"), None);
    end(&mut u);
    let mut u = w.try_open(false, &names("server.txt")).unwrap();
    assert!(w.ai("cat $P/server.txt").is_some());
    end(&mut u);
    // Its folder is left out, or it isn't there.
    for p in [".aws/config", "nothing", "../sam"] {
        assert_eq!(w.look(false, &names(p)).unwrap_err().rule, "not_included");
    }
    // The owner's own names.
    let more = Names {
        more: ["*.css".to_owned()].into(),
        ..Names::default()
    };
    let found = w.look(false, &more).unwrap();
    assert_eq!(found.left_out.count, 4);
    assert!(found.left_out.first.contains(&"css/main.css".to_owned()));
}

#[test]
fn what_the_request_says_about_the_folder_is_true() {
    if !root() {
        return;
    }
    let w = World::new();
    let f = w.look(true, &Names::default()).unwrap();
    assert_eq!((f.files, f.folders), (8, 2));
    assert_eq!(f.left_out.first, [".aws", ".env", "server.txt"]);
    assert_eq!(f.starts_programs.first, ["run.sh"]);
    assert!(!f.git && !f.already_open);
    assert_eq!(f.largest[0].path, "server.txt");
    mkdir(&w.folder.join("sub"), 0o755);
    mkdir(&w.folder.join("sub/.git"), 0o755);
    write(&w.folder.join("sub/a\u{202e}b"), "", 0o644);
    write(&w.folder.join("sub/.env"), "", 0o644);
    write(&w.folder.join("sub/Makefile"), "", 0o644);
    let f = w.look(true, &Names::default()).unwrap();
    assert!(f.git);
    assert!(f.starts_programs.first.contains(&"sub/Makefile".to_owned()));
    let top = open_real(w.folder.to_str().unwrap()).unwrap();
    let s = survey(&top, &w.who(), true, &Names::default(), true).unwrap();
    assert!(s.0.already_open, "everyone can read index.html");
    assert!(!reachable(&w.who(), w.folder.to_str().unwrap()).unwrap());
    fs::set_permissions(w.dir.path().join("sam"), Permissions::from_mode(0o751)).unwrap();
    assert!(reachable(&w.who(), w.folder.to_str().unwrap()).unwrap());
}

#[test]
fn folders_that_would_reach_further_are_refused() {
    if !root() {
        return;
    }
    let w = World::new();
    let f = &w.folder;
    // Root's files, and programs with someone else's rights: only for reading.
    fs::write(f.join("roots"), "").unwrap();
    assert_eq!(w.rule(true), "root_owned");
    w.look(false, &Names::default()).unwrap();
    fs::remove_file(f.join("roots")).unwrap();
    write(&f.join("suid"), "", 0o4755);
    fs::set_permissions(f.join("suid"), Permissions::from_mode(0o4755)).unwrap();
    assert_eq!(w.rule(true), "setuid");
    w.look(false, &Names::default()).unwrap();
    fs::remove_file(f.join("suid")).unwrap();
    // A second name outside, and then both inside.
    fs::hard_link(f.join("index.html"), w.dir.path().join("sam/other")).unwrap();
    assert_eq!(w.rule(false), "linked_outside");
    fs::rename(w.dir.path().join("sam/other"), f.join("css/other")).unwrap();
    w.look(true, &Names::default()).unwrap();
    // One of the names is a secret's.
    fs::hard_link(f.join("index.html"), f.join("id_rsa")).unwrap();
    let mut u = w.open(true);
    assert_eq!(w.ai("cat $P/index.html"), None);
    end(&mut u);
    // A home folder.
    mkdir(&f.join(".config"), 0o755);
    assert_eq!(w.rule(false), "home_folder");
    fs::remove_dir(f.join(".config")).unwrap();
    // A device, and another mount.
    let dev = rustix::fs::makedev(1, 3);
    rustix::fs::mknodat(
        CWD,
        f.join("css/null"),
        FileType::CharacterDevice,
        Mode::RUSR,
        dev,
    )
    .unwrap();
    assert_eq!(w.rule(false), "device");
    fs::remove_file(f.join("css/null")).unwrap();
    let mount = f.join("css");
    rustix::mount::mount_bind(w.dir.path(), &mount).unwrap();
    assert_eq!(w.rule(false), "mount_inside");
    rustix::mount::unmount(&mount, rustix::mount::UnmountFlags::DETACH).unwrap();
    // It is the AI's already.
    chown(f, Some(w.ai), None).unwrap();
    assert_eq!(w.rule(false), "own_folder");
}

#[test]
fn links_and_dots_lead_nowhere() {
    if !root() {
        return;
    }
    let w = World::new();
    let sam = w.dir.path().join("sam");
    symlink(&sam, w.dir.path().join("door")).unwrap();
    assert!(open_real(w.dir.path().join("door/site").to_str().unwrap()).is_err());
    let top = open_real(sam.to_str().unwrap()).unwrap();
    open_inside(&top, "site/css").unwrap();
    symlink("site", sam.join("inner")).unwrap();
    for p in ["../sam/site", "inner", "inner/css", "/etc", "site/../../x"] {
        assert!(open_inside(&top, p).is_err(), "{p}");
    }
    // A link in the folder is left alone, and so is what it leads to.
    let mut u = w.open(true);
    assert_eq!(w.ai("echo x >> $P/link"), None);
    end(&mut u);
    let passwd = Seen::of(open_real("/etc").unwrap()).unwrap();
    assert_eq!(passwd.uid, 0);
}

#[test]
fn nothing_gets_out_through_the_mount() {
    if !root() {
        return;
    }
    let w = World::new();
    let out = w.dir.path().join("out");
    fs::create_dir(&out).unwrap();
    chown(&out, Some(w.ai), None).unwrap();
    let mut u = w.open(true);
    assert_eq!(w.ai("ln $P/index.html $OUT/a"), None);
    assert_eq!(w.ai("echo x > $P/own && ln $P/own $OUT/b"), None);
    // What it makes runs as nobody but itself, also during the loan.
    assert!(w.ai("cp /bin/sh $P/sh && chmod 6755 $P/sh").is_some());
    end(&mut u);
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
    let m = fs::metadata(w.folder.join("sh")).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o7777), (SAM, 0o755));
}

#[test]
fn both_can_work_in_the_folder() {
    if !root() {
        return;
    }
    let w = World::new();
    let before = state(&w.folder);
    let mut u = w.open(true);
    w.ai("umask 077; mkdir $P/made && echo ai > $P/made/a && echo ai > $P/b")
        .unwrap();
    assert!(w.sam("cat made/a && echo sam >> made/a && echo sam > made/c && echo sam > d"));
    assert_eq!(
        w.ai("cat $P/made/a $P/made/c $P/d").unwrap(),
        "ai\nsam\nsam\nsam\n"
    );
    // Sam changes some rights, removes a file, and puts another in its place.
    assert!(
        w.sam("chmod 600 index.html && chmod 750 css && rm private.txt && echo n > private.txt")
    );
    // The AI makes its files as closed or as open as it can.
    w.ai("chmod 000 $P/b; chmod 777 $P/made; echo x > $P/e; chmod 666 $P/e")
        .unwrap();
    let done = end(&mut u);
    assert_eq!(done.handed_over, 4);
    assert_eq!(done.gone, 1);
    let mut after = state(&w.folder);
    let mode = |p: &str| {
        let (mode, uid, _, r) = &after[Path::new(p)];
        assert_eq!((uid, &r.access, &r.default), (&SAM, &None, &None), "{p}");
        mode & 0o7777
    };
    assert_eq!(mode("index.html"), 0o600);
    assert_eq!(mode("css") & 0o777, 0o750);
    assert_eq!((mode("b"), mode("e"), mode("made")), (0o600, 0o644, 0o755));
    for p in ["made/a", "made/c", "d", "private.txt"] {
        assert_eq!(mode(p) & 0o002, 0, "{p}");
    }
    for p in ["b", "e", "d", "made", "made/a", "made/c"] {
        after.remove(Path::new(p)).unwrap();
    }
    for p in ["index.html", "css", "private.txt"] {
        assert!(after.remove(Path::new(p)).is_some());
    }
    assert!(after.iter().all(|(p, s)| before[p] == *s));
}

#[test]
fn a_helper_that_died_can_be_followed_by_one_that_takes_it_back() {
    if !root() {
        return;
    }
    let w = World::new();
    let before = state(&w.folder);
    let u = w.open(true);
    w.ai("echo x > $P/new").unwrap();
    let id = u.loan.doc.id;
    drop(u);
    // Half of it was undone, and a line was cut off.
    let half = open_real(w.folder.join("css").to_str().unwrap()).unwrap();
    before[Path::new("css")].3.write(&half, true).unwrap();
    let file = w.folders.records.join(format!("{id}.loan"));
    let mut text = fs::read(&file).unwrap();
    let whole = text.len();
    text.extend(b"{\"path\":\"");
    fs::write(&file, &text).unwrap();
    assert_eq!(w.folders.all().unwrap(), [id]);
    let mut u = w.folders.load(id).unwrap();
    assert_eq!(fs::metadata(&file).unwrap().len(), whole as u64);
    // Another folder in its place is not touched.
    let aside = w.dir.path().join("sam/aside");
    fs::rename(&w.folder, &aside).unwrap();
    mkdir(&w.folder, 0o755);
    assert_eq!(
        w.folders.load(id).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    // The one that is open already goes with the folder.
    let done = end(&mut u);
    assert_eq!(done.handed_over, 1);
    let mut after = state(&aside);
    after.remove(Path::new("new")).unwrap();
    assert_eq!(after, before);
}

#[test]
fn closing_and_opening_again_forgets_nothing() {
    if !root() {
        return;
    }
    let w = World::new();
    let before = state(&w.folder);
    let mut u = w.open(true);
    w.ai("echo x > $P/new; mkdir $P/dir").unwrap();
    u.close().unwrap();
    assert_eq!(w.ai("cat $P/index.html"), None);
    // Closing twice is closing once.
    u.close().unwrap();
    write(&w.folder.join("sams"), "sam", 0o600);
    u.reopen(&Names::default()).unwrap();
    assert_eq!(w.ai("cat $P/new $P/sams").unwrap(), "x\nsam");
    w.ai("echo y > $P/dir/more").unwrap();
    let mut u = w.folders.load(u.loan.doc.id).unwrap();
    let done = end(&mut u);
    assert_eq!(done.handed_over, 3);
    let mut after = state(&w.folder);
    for p in ["new", "dir", "dir/more"] {
        let (_, uid, _, r) = after.remove(Path::new(p)).unwrap();
        assert_eq!((uid, r.access, r.default), (SAM, None, None), "{p}");
    }
    let (mode, _, _, r) = after.remove(Path::new("sams")).unwrap();
    assert_eq!((mode & 0o7777, r.access), (0o600, None));
    assert_eq!(after, before);
}

#[test]
fn programs_with_an_open_file_end_and_others_go_on() {
    if !root() {
        return;
    }
    let w = World::new();
    let mut u = w.open(true);
    let mut reads = w.start("exec 3< $P/index.html");
    let mut writes = w.start("exec 3> $P/own; rm $P/own; exec 4>> $P/css/main.css");
    let mut there = w.start("cd $P/css");
    let mut else_where = w.start("true");
    let done = end(&mut u);
    assert_eq!(done.programs_ended, 3);
    for c in [&mut reads, &mut writes, &mut there] {
        assert_eq!(c.wait().unwrap().signal(), Some(9));
    }
    assert!(else_where.try_wait().unwrap().is_none());
    let stat = fs::read_to_string(format!("/proc/{}/status", else_where.id())).unwrap();
    assert!(stat.contains("State:\tS"), "it goes on: {stat}");
    else_where.kill().unwrap();
    else_where.wait().unwrap();
}

/// Each of these keeps a way in that needs no entry, because everyone may read the files and only the home is closed.
#[test]
fn nobody_stays_inside_after_the_end() {
    if !root() {
        return;
    }
    // Says that it is ready, waits for the end of the loan, and reads. `$G` is that for a shell inside another.
    let go = "echo ready; read x";
    let read = "cat index.html .env css/main.css";
    let own = "mount -t tmpfs none /mnt; mkdir /mnt/m /mnt/n";
    let ns = |script: String| (true, format!("exec unshare -Urm sh -c '{script}'"));
    for (how, (needs_ns, script)) in [
        ("stands in it", (false, format!("cd $P; {go}; {read}"))),
        (
            "stands deeper",
            (false, format!("cd $P/css; {go}; cd ..; {read}")),
        ),
        (
            "holds the folder",
            (
                false,
                format!("exec 5< $P; {go}; cd /proc/self/fd/5; {read}"),
            ),
        ),
        (
            "has a mount of its own",
            ns(format!(
                "{own}; mount --bind $P /mnt/m && {go}; cd /mnt/m; {read}"
            )),
        ),
        (
            "kept a copy of all mounts",
            ns(format!("test -e $P/css && {go}; cd $P; {read}")),
        ),
        (
            "has another file system on top",
            ns(format!(
                "{own}; mount -t overlay -o lowerdir=$P:/mnt/n none /mnt/m && cd /mnt/m && {go}; {read}"
            )),
        ),
        (
            "hides its mounts",
            ns(format!(
                "{own}; mount --bind $P /mnt/m && mount -t tmpfs none /mnt/n && mkdir /mnt/n/usr && \
                 mount --rbind /usr /mnt/n/usr && \
                 ln -s usr/bin usr/lib usr/lib64 /mnt/n && exec chroot /mnt/n sh -c \"{go}\""
            )),
        ),
        (
            "holds mounts that nobody is in",
            (
                true,
                format!(
                    "exec unshare -Ur sh -c 'unshare -m sleep 1 & sleep 0.5; exec 5< /proc/$!/ns/mnt && wait && {go}; \
                     nsenter --mount=/proc/self/fd/5 cat $P/index.html $P/.env'"
                ),
            ),
        ),
    ] {
        let w = World::new();
        let mut u = w.open(false);
        let mut c = w
            .command(&script)
            .env("P", w.folders.places.join("agent/site"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = BufReader::new(c.stdout.take().unwrap());
        let mut line = String::new();
        said.read_line(&mut line).unwrap();
        if needs_ns && line.is_empty() {
            println!("not run: this machine gives the account no namespace of its own ({how})");
            c.wait().unwrap();
            end(&mut u);
            continue;
        }
        assert_eq!(line, "ready\n", "{how}");
        assert!(end(&mut u).programs_ended >= 1, "{how}");
        drop(c.stdin.take());
        line.clear();
        said.read_to_string(&mut line).unwrap();
        assert_eq!(line, "", "{how}");
        assert_eq!(c.wait().unwrap().signal(), Some(9), "{how}");
    }
}

/// How far up a program's folders reach is the AI's to decide, and so is how many it has open.
#[test]
fn very_deep_folders_elsewhere_hold_up_no_end() {
    if !root() {
        return;
    }
    let (w, other) = (World::new(), World::new());
    let deep = w.dir.path().join("deep");
    fs::create_dir(&deep).unwrap();
    let mut at = open_real(deep.to_str().unwrap()).unwrap();
    let mut held = Vec::new();
    for i in 0..10_000 {
        rustix::fs::mkdirat(&at, "d", Mode::from_raw_mode(0o755)).unwrap();
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        at = rustix::fs::openat(&at, "d", flags, Mode::empty()).unwrap();
        if i >= 5000 && i % 250 == 249 {
            held.push(at.try_clone().unwrap());
        }
    }
    let mut decoys: Vec<Child> = held
        .chunks(2)
        .map(|h| {
            let mut c = w.command("exec sleep 60");
            c.stdin(h[0].try_clone().unwrap());
            c.stdout(h[1].try_clone().unwrap());
            c.spawn().unwrap()
        })
        .collect();
    let mut loans = [w.open(false), other.open(false)];
    let mut inside = [w.start("cd $P"), other.start("cd $P")];
    let mut outside = other.start("true");
    let began = Instant::now();
    let took = std::thread::scope(|s| {
        let all = loans.each_mut().map(|u| {
            s.spawn(|| {
                assert!(end(u).programs_ended >= 1);
                began.elapsed()
            })
        });
        all.map(|t| t.join().unwrap())
    });
    assert!(took.iter().all(|t| t.as_secs() < 20), "{took:?}");
    println!("closed after {took:?}");
    for c in &mut inside {
        assert_eq!(c.wait().unwrap().signal(), Some(9));
    }
    assert!(outside.try_wait().unwrap().is_none());
    outside.kill().unwrap();
    outside.wait().unwrap();
    // All of them are deeper than the helper goes up, so it can't be sure of any, and they count as inside.
    for c in &mut decoys {
        assert_eq!(c.wait().unwrap().signal(), Some(9));
    }
    Command::new("rm").arg("-rf").arg(&deep).status().unwrap();
}

/// When the time for the look is up, nobody of the account goes on, and everyone else does.
#[test]
fn a_look_that_takes_too_long_ends_all_of_the_account() {
    if !root() {
        return;
    }
    let (w, other) = (World::new(), World::new());
    let top = open_real(w.folder.to_str().unwrap()).unwrap();
    let mut freezer = w.folders.freezer();
    freezer.look_at_most = Duration::ZERO;
    // One that has stopped itself, and one that keeps starting others.
    let mut theirs = [
        w.start("kill -STOP $$"),
        w.start("while :; do sleep 0.01 & done"),
    ];
    let mut others = other.start("true");
    let uids = Uids::of("agent", w.ai).unwrap();
    let n = end_holders(&uids, &top, &Files::default(), &freezer).unwrap();
    assert!(n >= 2, "{n}");
    for c in &mut theirs {
        assert_eq!(c.wait().unwrap().signal(), Some(9));
    }
    assert!(others.try_wait().unwrap().is_none());
    others.kill().unwrap();
    others.wait().unwrap();
}

/// Known beforehand, so that `kh folder done` and `doctor` can say it.
#[test]
fn a_program_among_others_makes_all_of_them_end() {
    if !root() {
        return;
    }
    let w = World::new();
    let (freezer, uids) = (w.folders.freezer(), Uids::of("agent", w.ai).unwrap());
    let mut alone = w.start("true");
    assert!(!freezer.ends_all(&uids).unwrap());
    let mut among = Command::new("sleep").arg("60").uid(w.ai).spawn().unwrap();
    assert!(freezer.ends_all(&uids).unwrap());
    for c in [&mut alone, &mut among] {
        c.kill().unwrap();
        c.wait().unwrap();
    }
    assert!(!freezer.ends_all(&uids).unwrap());
}

/// Programs that never keep their number, as tests/hop.c starts them, and what they say.
fn hop(dir: &Path, args: &[&str]) -> (Child, Receiver<String>) {
    // Built before where there is no compiler: see scripts/test-root.sh.
    let at = std::env::var_os("KH_TEST_HOP").map_or_else(|| dir.join("hop"), PathBuf::from);
    if !at.exists() {
        let from = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hop.c");
        let made = Command::new("cc").arg("-o").arg(&at).arg(from).status();
        assert!(made.unwrap().success());
    }
    let mut c = Command::new(at)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let (say, said) = channel();
    let out = BufReader::new(c.stdout.take().unwrap());
    std::thread::spawn(move || {
        out.lines()
            .map_while(Result::ok)
            .try_for_each(|l| say.send(l))
    });
    assert_eq!(said.recv_timeout(Duration::from_secs(5)).unwrap(), "up");
    std::thread::sleep(Duration::from_millis(100));
    assert!(said.try_recv().is_err());
    (c, said)
}

fn is_gone(c: &mut Child, said: &Receiver<String>) {
    let words = said.recv_timeout(Duration::from_secs(5));
    assert_eq!(words.as_deref(), Ok("gone"));
    c.wait().unwrap();
}

#[test]
fn a_program_that_never_keeps_its_number_ends_with_the_account() {
    if !root() {
        return;
    }
    let (w, other) = (World::new(), World::new());
    let mut others = other.start("true");
    let uids = Uids::of("agent", w.ai).unwrap();
    for count in ["1", "2", "8", "64", "-8"] {
        for _ in 0..5 {
            let (mut c, said) = hop(w.dir.path(), &[&w.ai.to_string(), count]);
            let n = end_account(&uids, Path::new("/nonexistent")).unwrap();
            assert!(n >= 1, "{count}: {n}");
            is_gone(&mut c, &said);
        }
    }
    assert_eq!(
        end_account(&uids, Path::new("/nonexistent")).unwrap(),
        0,
        "nobody is there any more"
    );
    assert!(others.try_wait().unwrap().is_none());
    others.kill().unwrap();
    others.wait().unwrap();
}

/// A cgroup that can limit how many threads there are, if this machine has any.
fn thread_limit() -> Option<Cgroups> {
    let name = format!("kh-test-threads-{}", std::process::id());
    [cgroup_mount(), "/sys/fs/cgroup/pids".into()]
        .into_iter()
        .find_map(|m| {
            let c = Cgroups(m.join(&name));
            fs::create_dir(&c.0).ok()?;
            c.0.join("pids.max").exists().then_some(c)
        })
}

/// Not a test of its own: the next one starts it, since the limit counts for the whole process.
#[test]
#[ignore = "started by another test"]
fn a_helper_that_gets_no_threads() {
    let Some(ai) = std::env::var_os("KH_TEST_AI") else {
        return;
    };
    let uids = Uids::of("agent", ai.to_str().unwrap().parse().unwrap()).unwrap();
    let limit = thread_limit().unwrap();
    let set = |name: &str, v: &str| fs::write(limit.0.join(name), v).unwrap();
    set("cgroup.procs", &std::process::id().to_string());
    let (go, gone) = channel::<Duration>();
    let max = limit.0.join("pids.max");
    let later = std::thread::spawn(move || {
        for after in gone {
            std::thread::sleep(after);
            fs::write(&max, "max").unwrap();
        }
    });
    let hold = || {
        let now = fs::read_to_string(limit.0.join("pids.current")).unwrap();
        set("pids.max", now.trim());
        assert!(std::thread::Builder::new().spawn(|| ()).is_err());
    };
    // There is room again before it gives up.
    hold();
    go.send(Duration::from_secs(1)).unwrap();
    let began = Instant::now();
    end_account(&uids, Path::new("/nonexistent")).unwrap();
    assert!(began.elapsed() >= Duration::from_millis(900));
    // There is none, and it says so rather than that all is well.
    hold();
    let began = Instant::now();
    let e = end_account(&uids, Path::new("/nonexistent")).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "{e}");
    assert!(began.elapsed() >= Duration::from_secs(5));
    go.send(Duration::ZERO).unwrap();
    drop(go);
    later.join().unwrap();
    // A cgroup goes only when nobody is in it.
    let up = limit.0.parent().unwrap().join("cgroup.procs");
    fs::write(up, std::process::id().to_string()).unwrap();
    println!("\nDONE");
}

#[test]
fn an_account_ends_also_when_there_is_no_thread_for_it_at_first() {
    if !root() {
        return;
    }
    if thread_limit().is_none() {
        assert!(
            !Path::new("/run/systemd/system").exists(),
            "systemd has a limit"
        );
        return;
    }
    let w = World::new();
    let (mut c, said) = hop(w.dir.path(), &[&w.ai.to_string(), "2"]);
    let o = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_helper_that_gets_no_threads"])
        .args(["--ignored", "--nocapture"])
        .env("KH_TEST_AI", w.ai.to_string())
        .output()
        .unwrap();
    // It never stops by itself, so it may not outlive a failure here.
    let left = end_account(&Uids::of("agent", w.ai).unwrap(), Path::new("/nonexistent"));
    let all = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success() && all.contains("DONE"), "{o:?}");
    assert_eq!(left.unwrap(), 0);
    is_gone(&mut c, &said);
}

/// In a cgroup of its own, which the helper freezes, and in the helper's, which it never does.
#[test]
fn a_program_that_never_keeps_its_number_ends_with_the_loan() {
    if !root() {
        return;
    }
    for own in [false, true] {
        for count in ["1", "8"] {
            let w = World::new();
            let mut u = w.open(false);
            let cgroup = Cgroups::new();
            let place = w.folders.places.join("agent/site");
            let procs = cgroup.0.join("cgroup.procs");
            let uid = w.ai.to_string();
            let mut args = vec![&uid[..], count, place.to_str().unwrap()];
            if own {
                args.push(procs.to_str().unwrap());
            }
            let (mut c, said) = hop(w.dir.path(), &args);
            end(&mut u);
            write(&w.folder.join("late.txt"), "made after the end", 0o644);
            is_gone(&mut c, &said);
        }
    }
}

/// The account's uids in a container of its own are no way out either.
#[test]
fn a_program_in_the_accounts_own_container_ends_with_the_account() {
    if !root() || Command::new("python3").arg("-V").output().is_err() {
        return;
    }
    let w = World::new();
    // What newuidmap does for a container without root. Some machines let only listed programs make one, such as Ubuntu
    // 24.04, so it keeps root's powers until it has it. What counts is the account that it is made as.
    let script = r#"
import ctypes, os, sys, time
def powers():
    head, sets = (ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)()
    libc = ctypes.CDLL(None)
    assert libc.capget(head, sets) == 0
    sets[0], sets[3] = sets[1], sets[4]
    assert libc.capset(head, sets) == 0
ai = int(sys.argv[1])
(r, w), (r2, w2) = os.pipe(), os.pipe()
pid = os.fork()
if pid == 0:
    os.setgroups([]); os.setresgid(ai, ai, ai); os.setresuid(ai, ai, 0)
    powers(); os.unshare(os.CLONE_NEWUSER); os.write(w, b'x'); os.read(r2, 1)
    os.setresgid(1, 1, 1); os.setresuid(1, 1, 1)
    print('up', flush=True); time.sleep(60)
os.read(r, 1)
for kind in 'ug':
    open(f'/proc/{pid}/{kind}id_map', 'w').write(f'0 {ai} 1\n1 {ai + 1000000} 1000\n')
os.write(w2, b'x')
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) != -9)
"#;
    let mut c = Command::new("python3")
        .args(["-c", script, &w.ai.to_string()])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut up = String::new();
    let mut out = BufReader::new(c.stdout.take().unwrap());
    out.read_line(&mut up).unwrap();
    assert_eq!(up, "up\n");
    // Not one of the listed uids, so only the owner of the container's user namespace gets at it.
    let uids = Uids::of("agent", w.ai).unwrap();
    end_account(&uids, Path::new("/nonexistent")).unwrap();
    assert!(c.wait().unwrap().success());
}

/// Folders that came in after the files were listed, seen from inside.
#[test]
fn a_folder_that_is_not_on_the_list_is_inside_too() {
    if !root() {
        return;
    }
    let w = World::new();
    let mut u = w.open(false);
    let top = open_real(w.folder.to_str().unwrap()).unwrap();
    let seen = Seen::of(&top).unwrap();
    let files = Files {
        dev: seen.dev,
        inodes: [seen.inode].into(),
    };
    let mut c = w.start("cd $P/css");
    let mut other = w.start("cd /usr");
    let reaches = |c: &Child, files: &Files| {
        let pid = i32::try_from(c.id()).unwrap();
        Look::new(&top, files).unwrap().reaches(pid).unwrap()
    };
    // A copy of the mount could begin at a new folder, and then nothing above it is on the list.
    let none = Files {
        dev: seen.dev,
        ..Files::default()
    };
    assert!(reaches(&c, &files));
    assert!(!reaches(&c, &none));
    Command::new("umount")
        .arg("-l")
        .arg(&u.loan.place)
        .status()
        .unwrap();
    assert!(reaches(&c, &files) && reaches(&c, &none));
    assert!(!reaches(&other, &files));
    end(&mut u);
    assert_eq!(c.wait().unwrap().signal(), Some(9));
    other.kill().unwrap();
    other.wait().unwrap();
}

/// While someone may still be inside, what was left out stays closed.
#[test]
fn what_is_left_out_opens_last() {
    if !root() {
        return;
    }
    let w = World::new();
    let before = state(&w.folder);
    let mut u = w.open(false);
    let closed = state(&w.folder);
    // The list of frozen programs can't be written, so nobody can be looked for.
    let list = w.folders.records.join("frozen");
    let group = Cgroups::new();
    let mut c = w.start("cd $P");
    fs::write(group.0.join("cgroup.procs"), c.id().to_string()).unwrap();
    fs::create_dir(&list).unwrap();
    u.close().unwrap_err();
    let now = state(&w.folder);
    for p in [".env", "server.txt", ".aws", ".aws/config"] {
        assert_eq!(now[Path::new(p)], closed[Path::new(p)], "{p}");
    }
    assert_eq!(
        now[Path::new("index.html")],
        before[Path::new("index.html")]
    );
    fs::remove_dir(&list).unwrap();
    end(&mut u);
    assert_eq!(c.wait().unwrap().signal(), Some(9));
    assert_eq!(state(&w.folder), before);
}

/// The AI can have a folder of its own in a lent one, and write there by its real path.
#[test]
fn a_loan_for_reading_hands_nothing_over() {
    if !root() {
        return;
    }
    let w = World::new();
    let shared = w.dir.path().join("shared");
    fs::create_dir_all(shared.join("drop")).unwrap();
    chown(shared.join("drop"), Some(w.ai), Some(w.ai)).unwrap();
    let w = World {
        folder: shared.clone(),
        ..w
    };
    let mut u = w.open(false);
    w.ai("echo x > $F/drop/tool; chmod 755 $F/drop/tool")
        .unwrap();
    assert_eq!(end(&mut u).handed_over, 0);
    let m = fs::metadata(shared.join("drop/tool")).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o7777), (w.ai, 0o755));
    let after = state(&shared);
    assert!(after.values().all(|(_, _, _, r)| !r.names(w.ai)));
}

#[test]
fn a_very_deep_folder_of_the_ai_is_taken_back_too() {
    if !root() {
        return;
    }
    let w = World::new();
    let mut u = w.open(true);
    // Deeper than a path can be long, and than a process usually has handles.
    w.ai("cd $P; i=0; while [ $i -lt 1500 ]; do mkdir dddddd && cd -P dddddd || exit 1; i=$((i+1)); done")
        .unwrap();
    let done = end(&mut u);
    assert_eq!(done.handed_over, 1500);
    Command::new("rm")
        .arg("-rf")
        .arg(&w.folder)
        .status()
        .unwrap();
}

#[test]
fn a_failure_on_the_way_opens_nothing() {
    if !root() {
        return;
    }
    let w = World::new();
    let before = state(&w.folder);
    let top = open_real(w.folder.to_str().unwrap()).unwrap();
    let names = Names::default();
    let (_, list) = survey(&top, &w.who(), true, &names, false).unwrap();
    // Something comes in after the survey that can't be lent.
    fs::write(w.folder.join("roots"), "").unwrap();
    let e = w
        .folders
        .open(w.loan(true, 1), top, list, &names)
        .unwrap_err();
    assert!(matches!(e, OpenError::Refused(r) if r.rule == "root_owned"));
    fs::remove_file(w.folder.join("roots")).unwrap();
    assert_eq!(state(&w.folder), before);
    assert!(w.folders.all().unwrap().is_empty());
}

#[test]
fn what_the_machine_runs_by_itself_is_not_lent_for_writing() {
    if !root() {
        return;
    }
    let w = World::new();
    let units = w.dir.path().join("units");
    fs::create_dir_all(units.join("x.service.d")).unwrap();
    let folder = w.folder.to_str().unwrap();
    let mut section = Section::empty(HostId::from_parts(1, [1; 10]).unwrap());
    let places = [units.clone()];
    let check = |s: &Section| check_not_run(folder, "agent", s, &places);
    symlink(&w.folder, w.dir.path().join("www")).unwrap();
    let www = w.dir.path().join("www");
    let unit = units.join("x.service.d/a.conf");
    for (text, named) in [
        ("ExecStart=/usr/bin/true".to_owned(), false),
        (format!("# ExecStart={folder}/run.sh"), false),
        (format!("ExecStart=-{folder}/run.sh"), true),
        (format!("WorkingDirectory={folder}"), true),
        (
            format!("ExecStart=/bin/sh -c 'cd {folder}&&./run.sh'"),
            true,
        ),
        (format!("ExecStart={}/run.sh", www.display()), true),
        (format!("ExecStart={folder}s/run.sh"), false),
    ] {
        fs::write(&unit, &text).unwrap();
        assert_eq!(check(&section).is_err(), named, "{text}");
    }
    let task = serde_json::json!({
        "title": "Build", "program": "/usr/bin/make", "args": ["-C", folder], "inputs": {}, "timeout_secs": 60,
    });
    section
        .tasks
        .insert("build".to_owned(), serde_json::from_value(task).unwrap());
    let e = check(&section).unwrap_err();
    assert_eq!(e.rule, "runs_by_itself");
    assert!(e.message.contains("the task build"));
}

#[test]
fn an_open_file_on_its_way_through_a_socket_counts() {
    // Python is on every Ubuntu machine. Without it there is no short way to leave a file in a socket.
    if !root() || Command::new("python3").arg("-V").output().is_err() {
        return;
    }
    let w = World::new();
    let mut u = w.open(true);
    let program = "import os,socket,sys,time\n\
                   a,b=socket.socketpair()\n\
                   f=os.open(sys.argv[1],os.O_RDWR)\n\
                   socket.send_fds(a,[b'x'],[f])\n\
                   os.close(f)\n\
                   print('sent',flush=True)\n\
                   time.sleep(60)\n";
    fs::write(w.dir.path().join("send.py"), program).unwrap();
    let file = w.folders.places.join("agent/site/index.html");
    let mut c = Command::new("python3")
        .args(["-I"])
        .args([&w.dir.path().join("send.py"), &file])
        .uid(w.ai)
        .gid(w.ai)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // However long Python takes to start on a busy machine.
    let mut said = String::new();
    BufReader::new(c.stdout.take().unwrap())
        .read_line(&mut said)
        .unwrap();
    assert_eq!(said, "sent\n");
    assert_eq!(end(&mut u).programs_ended, 1);
    assert_eq!(c.wait().unwrap().signal(), Some(9));
}

#[test]
fn programs_are_frozen_while_it_looks_and_go_on_afterwards() {
    if !root() {
        return;
    }
    let w = World::new();
    let group = Cgroups::new();
    let mut u = w.open(true);
    let held = w.start("exec 3< $P/index.html");
    let free = w.start("true");
    for c in [&held, &free] {
        fs::write(group.0.join("cgroup.procs"), c.id().to_string()).unwrap();
    }
    assert_eq!(end(&mut u).programs_ended, 1);
    let frozen = || {
        fs::read_to_string(group.0.join("cgroup.events"))
            .unwrap()
            .contains("frozen 1")
    };
    assert!(!frozen());
    let list = w.folders.freezer().list;
    assert!(!list.exists());
    // With someone else's program beside it, nothing is frozen. So nobody can say who is inside, and all of them end.
    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    fs::write(group.0.join("cgroup.procs"), other.id().to_string()).unwrap();
    let mut u = w.open(true);
    let mut again = w.start("exec 3< $P/index.html");
    fs::write(group.0.join("cgroup.procs"), again.id().to_string()).unwrap();
    let uids = Uids::of("agent", w.ai).unwrap();
    assert!(!only(&group.0, &uids));
    assert_eq!(end(&mut u).programs_ended, 2);
    again.wait().unwrap();
    assert!(other.try_wait().unwrap().is_none());
    other.kill().unwrap();
    other.wait().unwrap();
    assert!(only(&group.0, &uids));
    for mut c in [held, free] {
        let _ = c.kill();
        c.wait().unwrap();
    }
}

/// A program of the account's in a cgroup of its own, and whether that is frozen.
struct Alone {
    group: Cgroups,
    program: Child,
}

impl Alone {
    fn new(w: &World) -> Self {
        let group = Cgroups::new();
        let program = w.start("true");
        fs::write(group.0.join("cgroup.procs"), program.id().to_string()).unwrap();
        Self { group, program }
    }

    fn is_frozen(&self) -> bool {
        fs::read_to_string(self.group.0.join("cgroup.events"))
            .unwrap()
            .contains("frozen 1")
    }

    fn becomes(&self, frozen: bool) {
        for _ in 0..5000 {
            if self.is_frozen() == frozen {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("frozen is not {frozen}");
    }
}

impl Drop for Alone {
    fn drop(&mut self) {
        let _ = self.program.kill();
        let _ = self.program.wait();
    }
}

/// What systemd runs when the service has stopped.
fn close_at_console(place: &Place) {
    let mut c = Console {
        from: &mut io::empty(),
        to: &mut io::sink(),
    };
    c.folder_close(place).unwrap();
}

/// Watches nothing, so nothing can be lent with it.
#[derive(Debug)]
struct NoWatch;

impl Watch for NoWatch {
    fn watch(&self, _: &FolderDoc, _: &OwnedFd) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn leaves_out(&self, _: FolderLoanId, _: &Path, _: HashSet<u64>) {}
    fn settle(&self, _: FolderLoanId) -> io::Result<()> {
        Ok(())
    }
    fn unwatch(&self, _: FolderLoanId) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_new_machine_has_nothing_yet() {
    if !root() {
        return;
    }
    let w = World::new();
    let start = |place: &Place| Keeper::start(place.folders(), Arc::new(NoWatch), || 0);
    let one = w.installed(&w.dir.path().join("one"));
    start(&one).unwrap();
    let two = w.installed(&w.dir.path().join("two"));
    close_at_console(&two);
    for p in [&one, &two] {
        let m = fs::metadata(&p.state).unwrap();
        assert_eq!((m.uid(), m.mode() & 0o777), (0, 0o700));
        p.records().unwrap();
    }
    // One that others may write in is nobody's to use.
    fs::set_permissions(&two.state, Permissions::from_mode(0o777)).unwrap();
    assert!(start(&two).is_err());
}

/// Not a test of its own: the next one starts it, and kills it while it has things frozen.
#[test]
#[ignore = "started by another test"]
fn a_helper_that_hangs() {
    let Some(dir) = std::env::var_os("KH_TEST_FREEZE") else {
        return;
    };
    let ai = std::env::var("KH_TEST_AI").unwrap().parse().unwrap();
    let folders = Folders {
        records: dir.into(),
        places: "/nonexistent".into(),
        cgroups: cgroup_mount(),
    };
    let freezer = folders.freezer();
    let frozen = freezer.start(Duration::from_secs(600));
    assert!(frozen.all_of(&Uids::of("agent", ai).unwrap()).unwrap().1);
    println!("\nFROZEN");
    std::thread::sleep(Duration::from_secs(600));
}

#[test]
fn what_a_killed_helper_left_frozen_goes_on() {
    if !root() {
        return;
    }
    let mut w = World::new();
    // Where an installed helper has them.
    w.folders.records = w.dir.path().join("folders");
    let a = Alone::new(&w);
    let records = &w.folders.records;
    fs::create_dir_all(records).unwrap();
    fs::set_permissions(records, Permissions::from_mode(0o700)).unwrap();
    // Both ways out: the service's next start, and what systemd runs when the service has stopped.
    for by_console in [false, true] {
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "a_helper_that_hangs", "--ignored", "--nocapture"])
            .env("KH_TEST_FREEZE", records)
            .env("KH_TEST_AI", w.ai.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let said = BufReader::new(helper.stdout.take().unwrap());
        assert!(said.lines().any(|l| l.unwrap() == "FROZEN"));
        assert!(a.is_frozen());
        helper.kill().unwrap();
        helper.wait().unwrap();
        // It stays so by itself, and the list says who.
        assert!(a.is_frozen());
        let list = w.folders.freezer().list;
        assert_eq!(fs::metadata(&list).unwrap().mode() & 0o777, 0o600);
        if by_console {
            let place = w.installed(w.dir.path());
            assert_eq!(place.folders().records, *records);
            close_at_console(&place);
        } else {
            Keeper::start(w.folders.clone(), Arc::new(NoWatch), || 0).unwrap();
        }
        a.becomes(false);
        assert!(!list.exists());
    }
}

/// Two accounts are looked at together, and one list names what is frozen for both.
#[test]
fn what_is_frozen_for_one_account_stays_so_when_another_is_done() {
    if !root() {
        return;
    }
    let (w, w2) = (World::new(), World::new());
    let (a, b) = (Alone::new(&w), Alone::new(&w2));
    fs::create_dir_all(&w.folders.records).unwrap();
    let freezer = w.folders.freezer();
    let list = || fs::read_to_string(&freezer.list).unwrap();
    let all_of = |w: &World| {
        let frozen = freezer.start(Duration::from_secs(60));
        let still = frozen.all_of(&Uids::of("agent", w.ai).unwrap()).unwrap().1;
        (frozen, still)
    };
    let (first, second) = (all_of(&w), all_of(&w2));
    assert!(first.1 && second.1 && a.is_frozen() && b.is_frozen());
    assert_eq!(list().lines().count(), 2);
    // What another look froze may go on at any time, so it doesn't count.
    let third = all_of(&w2);
    assert!(!third.1);
    drop(third);
    assert!(b.is_frozen());
    drop(first);
    a.becomes(false);
    assert!(b.is_frozen());
    assert_eq!(Path::new(&list()), b.group.0);
    drop(second);
    b.becomes(false);
    assert!(!freezer.list.exists());
}

#[test]
fn nothing_stays_frozen_past_its_time() {
    if !root() {
        return;
    }
    let w = World::new();
    let a = Alone::new(&w);
    let records = &w.folders.records;
    fs::create_dir_all(records).unwrap();
    let uids = Uids::of("agent", w.ai).unwrap();
    let freezer = w.folders.freezer();
    let frozen = freezer.start(Duration::from_millis(400));
    assert!(frozen.all_of(&uids).unwrap().1);
    assert!(a.is_frozen() && !frozen.is_over());
    // The look goes on here, as with a disk that hangs.
    a.becomes(false);
    assert!(frozen.is_over());
    // It says that nothing stands still, and doesn't freeze it again.
    assert!(!frozen.all_of(&uids).unwrap().1);
    assert!(!a.is_frozen());
    drop(frozen);
    assert!(!freezer.list.exists());
    let none = freezer.start(Duration::ZERO);
    assert!(!none.all_of(&uids).unwrap().1);
    assert!(!a.is_frozen());
}
