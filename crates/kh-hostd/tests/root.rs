//! Tries the bypasses that decision 0003 lists, as root, on this machine.
//!
//! These need root and cgroup v2. Without root they do nothing, unless `KH_TEST_ROOT=1` says that they must run.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

mod common;

use common::{Cgroups, copy, root, safe_dir, script};
use kh_core::id::{HostId, IdentityId, RootRunId};
use kh_core::root::RunDoc;
use kh_core::root::run::{RUN_VERSION, base_env};
use kh_hostd::account::{AccountError, check};
use kh_hostd::paths::{Who, could_change, could_change_args};
use kh_hostd::program::{Program, ProgramError, find};
use kh_hostd::run::{Ended, MAX_OUTPUT_BYTES, Outcome, RunFailed, Runner};
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::io::{Read, Seek};
use std::os::unix::fs::{PermissionsExt, chown, symlink};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// An account that needn't exist.
const AGENT: u32 = 54_321;

/// A new id for each run, so that tests can run side by side.
fn run_id() -> RootRunId {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id().to_le_bytes();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    RootRunId::from_parts(n, [pid[0], pid[1], pid[2], pid[3], 0, 0, 0, 0, 0, 0]).unwrap()
}

fn agent() -> Who {
    Who {
        uid: AGENT,
        gids: vec![AGENT],
    }
}

fn doc(program: &Program, args: &[&str], timeout_secs: u32) -> RunDoc {
    RunDoc {
        v: RUN_VERSION,
        id: run_id(),
        host: HostId::from_parts(1, [1; 10]).unwrap(),
        nonce: "0".repeat(64),
        account: "agent".to_owned(),
        uid: AGENT,
        identity: IdentityId::from_parts(1, [1; 10]).unwrap(),
        serial: 1,
        task: "test".to_owned(),
        inputs: [].into(),
        program: program.fact.clone(),
        args: args.iter().map(ToString::to_string).collect(),
        dir: "/".to_owned(),
        env: base_env(),
        files: [].into(),
        timeout_secs,
    }
}

fn run(program: &Program, doc: &RunDoc) -> (Result<Outcome, RunFailed>, String) {
    let cgroups = Cgroups::new();
    let runner = Runner {
        cgroups: cgroups.0.clone(),
        starter: env!("CARGO_BIN_EXE_kh-hostd").into(),
    };
    let mut keep = tempfile::tempfile().unwrap();
    let r = runner.run(doc, program, &mut keep);
    assert_eq!(
        fs::read_dir(&cgroups.0)
            .unwrap()
            .flatten()
            .filter(|e| e.file_type().unwrap().is_dir())
            .count(),
        0,
        "the run's cgroup is gone"
    );
    let mut text = Vec::new();
    keep.rewind().unwrap();
    keep.read_to_end(&mut text).unwrap();
    (r, String::from_utf8_lossy(&text).into_owned())
}

fn run_script(text: &str, args: &[&str], timeout: u32) -> (Outcome, String) {
    let d = safe_dir();
    let p = find(&script(d.path(), "x", text)).unwrap();
    let (r, out) = run(&p, &doc(&p, args, timeout));
    (r.unwrap(), out)
}

#[test]
fn the_checked_file_runs_even_if_its_path_changes() {
    if !root() {
        return;
    }
    let d = safe_dir();
    // A script and a compiled program.
    let s = script(d.path(), "x", "#!/bin/sh\necho first\n");
    let p = find(&s).unwrap();
    let plan = doc(&p, &[], 10);
    fs::remove_file(&s).unwrap();
    script(d.path(), "x", "#!/bin/sh\necho second\n");
    let (r, out) = run(&p, &plan);
    assert_eq!(
        (r.unwrap().ended, out.as_str()),
        (Ended::Exit(0), "first\n")
    );

    // Busybox goes by its name, so the copy keeps it.
    let e = d.path().join("env");
    copy(Path::new("/usr/bin/env"), &e);
    let p = find(e.to_str().unwrap()).unwrap();
    let plan = doc(&p, &[], 10);
    fs::remove_file(&e).unwrap();
    script(d.path(), "env", "#!/bin/sh\nexit 1\n");
    let (r, out) = run(&p, &plan);
    assert_eq!(r.unwrap().ended, Ended::Exit(0));
    // And its environment is only what the document says.
    let mut env: Vec<&str> = out.lines().collect();
    env.sort_unstable();
    assert_eq!(
        env,
        [
            "HOME=/root",
            "LANG=C.UTF-8",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        ]
    );

    // The new file isn't the approved one.
    let now = find(e.to_str().unwrap()).unwrap();
    let (r, out) = run(&now, &plan);
    assert!(matches!(r, Err(RunFailed::Changed)));
    assert!(out.is_empty());
}

#[test]
fn a_program_gets_its_arguments_no_input_and_no_terminal() {
    if !root() {
        return;
    }
    let (o, out) = run_script(
        "#!/bin/sh\nprintf '<%s>' \"$@\"; pwd; cat; test -t 0 || echo none; umask\n(: </dev/tty) 2>/dev/null || echo no tty; echo err >&2; exit 7\n",
        &["a b", "", "*", "$HOME"],
        10,
    );
    assert_eq!(out, "<a b><><*><$HOME>/\nnone\n0022\nno tty\nerr\n");
    assert_eq!(o.ended, Ended::Exit(7));
    assert!(o.output_whole && o.cleared);
    assert_eq!(o.output_bytes, out.len() as u64);
    let hash = Sha256::digest(out.as_bytes());
    let hash: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(o.output_sha256, hash);
    // The helper's other files stay with the helper.
    // Number 3 is `ls` reading the folder.
    let (_, out) = run_script("#!/bin/sh\nexec ls /proc/self/fd\n", &[], 10);
    assert_eq!(out, "0\n1\n2\n3\n");
}

#[test]
fn what_an_earlier_helper_left_running_is_ended() {
    if !root() {
        return;
    }
    let r = Runner::here().unwrap();
    // This process could be started again as it is now, whatever happens to its file.
    assert_eq!(
        fs::read_link(&r.starter).unwrap(),
        std::env::current_exe().unwrap()
    );
    let old = r.cgroups.join("run-old");
    fs::create_dir_all(old.join("inner")).unwrap();
    let mut left = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .unwrap();
    fs::write(old.join("inner/cgroup.procs"), left.id().to_string()).unwrap();
    r.clear().unwrap();
    assert!(!old.exists());
    assert_eq!(left.wait().unwrap().signal(), Some(9));
    fs::remove_dir(&r.cgroups).unwrap();
}

#[test]
fn one_of_the_helpers_tests_that_stands_still_is_ended() {
    if !root() {
        return;
    }
    let cgroups = Cgroups::new();
    let runner = Runner {
        cgroups: cgroups.0.clone(),
        starter: env!("CARGO_BIN_EXE_kh-hostd").into(),
    };
    let who = (65534, 65534);
    let mut fails = runner.brief(who, Path::new("/none"), &[]).unwrap();
    let soon = || Instant::now() + Duration::from_secs(5);
    assert_eq!(fails.wait(soon()).unwrap().unwrap().code(), Some(127));
    drop(fails);

    let mut test = runner.brief(who, Path::new("/bin/sleep"), &["60"]).unwrap();
    let until = soon();
    let pid = loop {
        let dir = fs::read_dir(&cgroups.0)
            .unwrap()
            .flatten()
            .find(|e| e.file_type().unwrap().is_dir());
        let list = fs::read_to_string(dir.unwrap().path().join("cgroup.procs")).unwrap();
        let of = |pid: &str| fs::read_to_string(format!("/proc/{pid}/status")).ok();
        let pid = list.trim().to_owned();
        let begun = |s: String| s.contains("Name:\tsleep") && s.contains("Uid:\t65534\t65534");
        if of(&pid).is_some_and(begun) {
            break pid;
        }
        assert!(Instant::now() < until);
    };
    // It holds nothing of the helper's, not even its log.
    let open = fs::read_dir(format!("/proc/{pid}/fd")).unwrap().flatten();
    let open: Vec<_> = open.map(|e| fs::read_link(e.path()).unwrap()).collect();
    assert_eq!(open, vec![Path::new("/dev/null"); 3]);
    // As the account itself may do.
    let stop = std::process::Command::new("/bin/sh")
        .args(["-c", &format!("kill -STOP {pid}")])
        .uid(who.0)
        .status()
        .unwrap();
    assert!(stop.success());
    let short = Instant::now() + Duration::from_millis(200);
    assert_eq!(test.wait(short).unwrap(), None);
    let begun = Instant::now();
    drop(test);
    assert!(begun.elapsed() < Duration::from_secs(3));
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    let left = fs::read_dir(&cgroups.0).unwrap().flatten();
    assert_eq!(left.filter(|e| e.path().is_dir()).count(), 0);
}

#[test]
fn what_a_program_leaves_behind_is_ended() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let mark = d.path().join("mark");
    let begun = Instant::now();
    let (o, _) = run_script(
        "#!/bin/sh\n(trap '' HUP TERM; setsid sh -c 'sleep 2; touch \"$1\"' x \"$1\") &\nexit 0\n",
        &[mark.to_str().unwrap()],
        30,
    );
    assert_eq!(o.ended, Ended::Exit(0));
    assert!(o.cleared);
    assert!(begun.elapsed() < Duration::from_secs(2));
    std::thread::sleep(Duration::from_millis(2500));
    assert!(!mark.exists());
}

#[test]
fn the_timeout_ends_everything() {
    if !root() {
        return;
    }
    let (o, out) = run_script(
        "#!/bin/sh\ntrap '' TERM\necho on\nsleep 60 &\nsleep 60\n",
        &[],
        1,
    );
    assert_eq!((o.ended, out.as_str()), (Ended::Timeout, "on\n"));
    assert!(o.cleared);
    assert!(o.took >= Duration::from_secs(1) && o.took < Duration::from_secs(5));
    let (o, _) = run_script("#!/bin/sh\nkill -9 $$\n", &[], 10);
    assert_eq!(o.ended, Ended::Signal(9));
}

#[test]
fn a_program_that_leaves_its_cgroup_cannot_hold_the_helper() {
    if !root() {
        return;
    }
    let top = fs::read_to_string("/proc/self/mounts").unwrap();
    let top = top
        .lines()
        .find(|l| l.split(' ').nth(2) == Some("cgroup2"))
        .and_then(|l| l.split(' ').nth(1))
        .unwrap();
    let begun = Instant::now();
    let (o, _) = run_script(
        "#!/bin/sh\necho $$ > \"$1/cgroup.procs\"\nsleep 8 &\nexit 3\n",
        &[top],
        20,
    );
    assert_eq!(o.ended, Ended::Exit(3));
    assert!(begun.elapsed() < Duration::from_secs(6));
}

#[test]
fn output_is_hashed_whole_and_kept_up_to_a_limit() {
    if !root() {
        return;
    }
    let (o, out) = run_script("#!/bin/sh\nhead -c 11000000 /dev/zero\n", &[], 30);
    assert_eq!(o.ended, Ended::Exit(0));
    assert_eq!(o.output_bytes, 11_000_000);
    assert_eq!(out.len() as u64, MAX_OUTPUT_BYTES);
    assert!(!o.output_whole);
}

#[test]
fn a_start_that_fails_is_not_a_run() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let p = find(&script(d.path(), "x", "#!/bin/sh\necho ran\n")).unwrap();
    let mut plan = doc(&p, &[], 10);
    plan.dir = "/nowhere".to_owned();
    let (r, out) = run(&p, &plan);
    assert!(matches!(r, Err(RunFailed::Start(w)) if w == "folder"));
    assert!(out.is_empty());
    // An ordinary folder is no cgroup, so nothing starts.
    let r = Runner {
        cgroups: d.path().to_owned(),
        starter: env!("CARGO_BIN_EXE_kh-hostd").into(),
    }
    .run(&doc(&p, &[], 10), &p, &mut tempfile::tempfile().unwrap());
    assert!(matches!(r, Err(RunFailed::NoCgroup)));
}

#[test]
fn only_roots_own_programs_are_found() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let s = script(d.path(), "x", "#!/bin/sh\n");
    assert!(find(&s).is_ok());
    let not_roots = |p: &str| matches!(find(p), Err(ProgramError::NotRoots(_)));

    for mode in [0o775, 0o757] {
        fs::set_permissions(&s, Permissions::from_mode(mode)).unwrap();
        assert!(not_roots(&s), "{mode:o}");
    }
    fs::set_permissions(&s, Permissions::from_mode(0o755)).unwrap();
    chown(&s, Some(AGENT), None).unwrap();
    assert!(not_roots(&s));
    chown(&s, Some(0), None).unwrap();
    fs::set_permissions(d.path(), Permissions::from_mode(0o777)).unwrap();
    assert!(not_roots(&s));
    fs::set_permissions(d.path(), Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&s, Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(find(&s), Err(ProgramError::NotAProgram(_))));

    // A link is followed, and what it leads to is what counts.
    let link = d.path().join("link");
    symlink("/bin/true", &link).unwrap();
    let f = find(link.to_str().unwrap()).unwrap().fact;
    assert_eq!(f.asked, link.to_str().unwrap());
    assert_eq!(
        f.path,
        fs::canonicalize("/bin/true").unwrap().to_str().unwrap()
    );

    for text in [
        "#!/usr/bin/env sh\n",
        "#!/bin/sh -c\n",
        "echo no first line\n",
        "#!/nowhere\n",
    ] {
        assert!(find(&script(d.path(), "y", text)).is_err(), "{text:?}");
    }
    // An interpreter that is a link to `env`, and one that is a script.
    symlink("/usr/bin/env", d.path().join("sh")).unwrap();
    let sh = format!("#!{}/sh\n", d.path().display());
    // With busybox both names lead to one file, and a link called `sh` really is a shell.
    let one_file = fs::canonicalize("/usr/bin/env")
        .unwrap()
        .ends_with("busybox");
    assert_eq!(find(&script(d.path(), "y", &sh)).is_ok(), one_file);
    script(d.path(), "inner", "#!/bin/sh\n");
    let inner = format!("#!{}/inner\n", d.path().display());
    assert!(find(&script(d.path(), "y", &inner)).is_err());
    // Not a file, not there, not a whole path.
    for p in ["/", "/etc", "/dev/null", "/nowhere", "true", ""] {
        assert!(find(p).is_err(), "{p:?}");
    }
}

/// `user::rwx, user:<AGENT>:rwx, group::r-x, mask::<mask>, other::r-x`, as the kernel stores it.
fn acl(mask: u16) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    for (tag, perm, id) in [
        (0x01u16, 7u16, u32::MAX),
        (0x02, 7, AGENT),
        (0x04, 5, u32::MAX),
        (0x10, mask, u32::MAX),
        (0x20, 5, u32::MAX),
    ] {
        v.extend(tag.to_le_bytes());
        v.extend(perm.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v
}

#[test]
fn an_acl_that_lets_someone_write_counts() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let s = script(d.path(), "x", "#!/bin/sh\n");
    let set = |mask| {
        rustix::fs::setxattr(
            s.as_str(),
            "system.posix_acl_access",
            &acl(mask),
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
    };
    set(7);
    assert!(matches!(find(&s), Err(ProgramError::NotRoots(_))));
    assert_eq!(could_change(&agent(), &s).unwrap().unwrap(), Path::new(&s));
    // The mask takes the right to write away again.
    set(5);
    assert!(find(&s).is_ok());
    assert_eq!(could_change(&agent(), &s).unwrap(), None);
}

#[test]
fn paths_an_account_could_change_are_found() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let at = |p: &str| format!("{}/{p}", d.path().display());
    fs::write(at("roots"), "").unwrap();
    fs::create_dir(at("theirs")).unwrap();
    chown(at("theirs"), Some(AGENT), None).unwrap();
    fs::write(at("group"), "").unwrap();
    chown(at("group"), None, Some(AGENT)).unwrap();
    fs::set_permissions(at("group"), Permissions::from_mode(0o664)).unwrap();
    symlink(at("theirs/x"), at("out")).unwrap();
    symlink("roots", at("fine")).unwrap();
    symlink("loop", at("loop")).unwrap();
    symlink("../roots", at("theirs/back")).unwrap();
    let who = agent();
    for bad in [
        "theirs",
        "theirs/new/file",
        "group",
        "out",
        "theirs/back",
        "theirs/../roots",
    ] {
        let p = at(bad);
        assert!(could_change(&who, &p).unwrap().is_some(), "{bad}");
        // However the argument holds the path.
        for arg in [
            p.clone(),
            format!("--file={p}"),
            format!("-C{p}"),
            format!("a:{p}:b"),
            p[1..].to_owned(),
        ] {
            let hit = could_change_args(&who, std::slice::from_ref(&arg)).unwrap();
            assert!(hit.is_some(), "{arg}");
        }
    }
    for fine in ["roots", "fine", "new", "roots/under-a-file"] {
        assert_eq!(could_change(&who, &at(fine)).unwrap(), None, "{fine}");
    }
    assert!(could_change(&who, &at("loop")).is_err());
    assert!(could_change(&who, "/tmp/x").unwrap().is_some());
    assert!(could_change(&who, "/dev/null").unwrap().is_none());
    let plain = ["restart", "nginx.service", "-m", "644", "--now", "50%"];
    let plain: Vec<String> = plain.iter().map(ToString::to_string).collect();
    assert_eq!(could_change_args(&who, &plain).unwrap(), None);
}

#[test]
fn a_mounted_file_system_that_is_not_roots_is_refused() {
    if !root() {
        return;
    }
    let d = safe_dir();
    let m = d.path().join("usb");
    fs::create_dir(&m).unwrap();
    let mount = |args: &[&str]| {
        std::process::Command::new("mount")
            .args(args)
            .status()
            .is_ok_and(|s| s.success())
    };
    let at = m.to_str().unwrap();
    assert!(mount(&["-t", "tmpfs", "-o", "mode=755,nosuid", "none", at]));
    let s = script(&m, "x", "#!/bin/sh\n");
    let r = find(&s);
    std::process::Command::new("umount")
        .arg(at)
        .status()
        .unwrap();
    assert!(matches!(r, Err(ProgramError::FileSystem(_))));
}

#[test]
fn accounts_with_another_way_to_root_are_refused() {
    if !root() {
        return;
    }
    // These two are on every machine.
    assert!(matches!(check("root", &[]), Err(AccountError::Root(_))));
    let who = check("nobody", &[]).unwrap();
    assert!(who.uid > 0 && !who.gids.contains(&0));
    // The owner's own additions count.
    let group = std::process::Command::new("id")
        .args(["-Gn", "nobody"])
        .output()
        .unwrap()
        .stdout;
    let group = String::from_utf8(group).unwrap().trim().to_owned();
    assert!(matches!(
        check("nobody", &[group]),
        Err(AccountError::Group { .. })
    ));
    for no in ["no-such-account", "", "-u", "no body", "../x", "65534"] {
        assert!(
            matches!(check(no, &[]), Err(AccountError::Unknown(_))),
            "{no:?}"
        );
    }
}
