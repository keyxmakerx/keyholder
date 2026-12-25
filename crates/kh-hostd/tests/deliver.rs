//! Whether a value may be delivered to a service on this machine. Most tests ask a stand-in for `systemctl`, and one asks the
//! machine's own systemd, in CI.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use kh_core::id::KeyId;
use kh_core::root::delivery::{DeliveryRule, Reader};
use kh_hostd::deliver::{Ai, Around, Found, ReaderId, Systemd, check_reader};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use tempfile::TempDir;

fn root() -> bool {
    let yes = std::env::var_os("KH_TEST_ROOT").is_some();
    if !yes {
        eprintln!("skipped: needs root and KH_TEST_ROOT=1");
    }
    yes
}

fn run(program: &str, args: &[&str]) {
    let o = Command::new(program).args(args).output().unwrap();
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{program} {args:?}: {said}");
}

/// An account that is gone after the test.
struct Account {
    name: String,
    uid: u32,
}

impl Account {
    fn new(kind: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let name = format!("kd{kind}{}-{n}", std::process::id());
        // A group of its own, and no uids for containers.
        run("useradd", &["-r", "-U", "-M", "-s", "/bin/sh", &name]);
        let o = Command::new("id").args(["-u", &name]).output().unwrap();
        let uid = String::from_utf8(o.stdout).unwrap().trim().parse().unwrap();
        Self { name, uid }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        let _ = Command::new("userdel").args(["-f", &self.name]).output();
    }
}

struct World {
    dir: TempDir,
    ai: Account,
    site: Account,
    s: Systemd,
    /// What the stand-in says of the service.
    has: BTreeMap<&'static str, String>,
}

/// What the bus is asked for.
const CREDENTIALS: [&str; 2] = ["LoadCredential", "LoadCredentialEncrypted"];

impl World {
    fn new() -> Self {
        // `/tmp` belongs to everyone, so nothing in it passes.
        let dir = tempfile::Builder::new()
            .prefix("kh-deliver-")
            .tempdir_in("/var/lib")
            .unwrap();
        fs::set_permissions(dir.path(), Permissions::from_mode(0o755)).unwrap();
        let at = |n: &str| dir.path().join(n);
        for d in ["units", "app", "app/lib", "store", "cgroups", "etc"] {
            fs::create_dir(at(d)).unwrap();
        }
        fs::write(at("units/site.service"), "[Service]\n").unwrap();
        fs::write(at("app/main.py"), "import lib\n").unwrap();
        fs::write(at("app/lib/util.py"), "").unwrap();
        fs::write(at("version"), "systemd 255 (255.4-1ubuntu8)\n+PAM\n").unwrap();
        // What it says of all units.
        fs::write(at("*.show"), "Id=cron.service\nUser=\nGroup=\n").unwrap();
        let ctl = at("systemctl");
        let text = format!(
            "#!/bin/sh\ncase \"$1\" in --version) exec cat {0}/version;; esac\nfor u; do :; done\nexec cat \"{0}/$u.show\"\n",
            dir.path().display()
        );
        fs::write(&ctl, text).unwrap();
        fs::set_permissions(&ctl, Permissions::from_mode(0o755)).unwrap();
        // `systemctl show` can't print credentials, so the bus is asked.
        let bus = at("busctl");
        let text = format!(
            "#!/bin/sh\nfor p; do :; done\nexec cat \"{}/$p.json\"\n",
            dir.path().display()
        );
        fs::write(&bus, text).unwrap();
        fs::set_permissions(&bus, Permissions::from_mode(0o755)).unwrap();
        let (ai, site) = (Account::new("a"), Account::new("s"));
        let app = at("app").display().to_string();
        let has = BTreeMap::from([
            ("Id", "site.service".to_owned()),
            ("LoadState", "loaded".to_owned()),
            ("NeedDaemonReload", "no".to_owned()),
            ("DynamicUser", "no".to_owned()),
            ("User", site.name.clone()),
            (
                "FragmentPath",
                at("units/site.service").display().to_string(),
            ),
            ("WorkingDirectory", app.clone()),
            ("ExecStart", exec("/usr/bin/env python3 main.py --port 80")),
        ]);
        let s = Systemd {
            systemctl: ctl,
            busctl: bus,
            creds: true,
            units: vec![at("units")],
            cgroups: at("cgroups"),
            credstore: at("store"),
        };
        Self {
            dir,
            ai,
            site,
            s,
            has,
        }
    }

    fn at(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }

    fn text(&self, n: &str) -> String {
        self.at(n).display().to_string()
    }

    fn give(&self, n: &str) {
        chown(self.at(n), Some(self.ai.uid), None).unwrap();
    }

    fn take(&self, n: &str) {
        chown(self.at(n), Some(0), None).unwrap();
    }

    fn look_at(&self, to: &Value, lent: &[String], ours: &[String]) -> Result<Found, &'static str> {
        let show = self.has.iter().filter(|(n, _)| !CREDENTIALS.contains(n));
        let show: String = show.map(|(n, v)| format!("{n}={v}\n")).collect();
        fs::write(self.at("site.service.show"), show).unwrap();
        for name in CREDENTIALS {
            let all = self.has.get(name).map_or("", String::as_str);
            let all: Vec<_> = all.lines().filter_map(|l| l.split_once(':')).collect();
            let text = json!({ "type": "a(ss)", "data": all }).to_string();
            fs::write(self.at(&format!("{name}.json")), text).unwrap();
        }
        let ais = [Ai::of(&self.ai.name).unwrap().unwrap()];
        let a = Around {
            ais: &ais,
            lent,
            ours,
        };
        self.s
            .look("site-db", &rule("site.service", to), a)
            .map_err(|e| {
                eprintln!("{}: {}", e.rule, e.message);
                e.rule
            })
    }

    fn look(&self) -> Result<Found, &'static str> {
        self.look_at(&credential(), &[], &[])
    }

    /// What is said while one property is something else.
    fn with(
        &mut self,
        name: &'static str,
        value: impl Into<String>,
    ) -> Result<Found, &'static str> {
        let old = self.has.insert(name, value.into());
        let r = self.look();
        match old {
            Some(v) => self.has.insert(name, v),
            None => self.has.remove(name),
        };
        r
    }
}

fn credential() -> Value {
    json!({ "as": "credential", "name": "db_password" })
}

fn rule(service: &str, to: &Value) -> DeliveryRule {
    serde_json::from_value(json!({
        "key": KeyId::from_parts(1, [3; 10]).unwrap(), "key_name": "db-password",
        "service": service, "to": to, "restart": false,
    }))
    .unwrap()
}

fn exec(argv: &str) -> String {
    let program = argv.split(' ').next().unwrap();
    format!("{{ path={program} ; argv[]={argv} ; ignore_errors=no ; start_time=[n/a] ; pid=0 }}")
}

#[test]
fn a_service_is_described_and_an_older_systemd_refused() {
    if !root() {
        return;
    }
    let mut w = World::new();
    let f = w.look().unwrap();
    assert!(f.encrypted);
    assert_eq!((f.service.uid, &f.service.user), (w.site.uid, &w.site.name));
    assert_eq!(Vec::from_iter(&f.service.groups), [&w.site.name]);
    assert_eq!(f.service.unit[0].path, w.text("units/site.service"));
    assert_eq!(f.service.unit[0].sha256.len(), 64);
    assert_eq!(f.service.programs.len(), 1);
    assert!(f.service.ports.is_empty());

    for (version, answer) in [
        ("249", Ok(false)),
        ("247 (247.3)", Ok(false)),
        ("250~rc1", Ok(true)),
        ("246", Err("systemd_too_old")),
        ("next", Err("cannot_look")),
    ] {
        fs::write(w.at("version"), format!("systemd {version}\n")).unwrap();
        assert_eq!(w.look().map(|f| f.encrypted), answer, "{version}");
    }
    // A file needs no credentials.
    fs::write(w.at("version"), "systemd 246\n").unwrap();
    let to = json!({ "as": "file", "path": w.text("etc/db"), "reader": { "user": w.site.name } });
    assert!(w.look_at(&to, &[], &[]).is_ok());
    fs::write(w.at("version"), "systemd 255\n").unwrap();
    w.s.creds = false;
    assert!(!w.look().unwrap().encrypted);

    // A port that systemd holds for it.
    fs::write(
        w.at("site.socket.show"),
        "Listen=[::]:8443 (Stream)\nListen=/run/x (Stream)\nListen=53 (Datagram)\n",
    )
    .unwrap();
    let f = w.with("TriggeredBy", "site.socket site.timer").unwrap();
    assert_eq!(Vec::from_iter(f.service.ports), [8443]);
}

#[test]
fn a_service_that_an_ai_could_be_or_control_is_refused() {
    if !root() {
        return;
    }
    let mut w = World::new();
    let ai = w.ai.name.clone();
    let shared = Account::new("g");
    let refused = [
        ("LoadState", "not-found".to_owned(), "no_such_service"),
        ("LoadState", "masked".to_owned(), "no_such_service"),
        ("LoadState", "bad-setting".to_owned(), "cannot_look"),
        ("Id", "other.service".to_owned(), "service_has_another_name"),
        ("NeedDaemonReload", "yes".to_owned(), "service_changed"),
        ("User", ai.clone(), "service_is_an_ai"),
        ("User", w.ai.uid.to_string(), "service_is_an_ai"),
        (
            "User",
            "no-such-user".to_owned(),
            "service_has_no_fixed_user",
        ),
        ("DynamicUser", "yes".to_owned(), "service_has_no_fixed_user"),
        ("Group", ai.clone(), "group_of_an_ai"),
        (
            "SupplementaryGroups",
            format!("{} {ai}", shared.name),
            "group_of_an_ai",
        ),
        (
            "SupplementaryGroups",
            "no-such-group".to_owned(),
            "service_has_no_fixed_user",
        ),
        (
            "RootDirectory",
            "/srv/jail".to_owned(),
            "service_in_a_container",
        ),
        (
            "RootImage",
            "/srv/jail.img".to_owned(),
            "service_in_a_container",
        ),
        ("Delegate", "yes".to_owned(), "service_in_a_container"),
        (
            "ControlGroup",
            "/user.slice/user-1000.slice/x".to_owned(),
            "service_in_a_container",
        ),
        (
            "ExecStart",
            exec("/usr/bin/env podman run x"),
            "service_in_a_container",
        ),
        (
            "ExecStart",
            exec("/usr/bin/env su site -c x"),
            "service_changes_its_user",
        ),
        ("ExecStartPre", exec("/no/such/program"), "cannot_look"),
        (
            "ExecStart",
            "{ path=/usr/bin/env }".to_owned(),
            "cannot_look",
        ),
        (
            "LoadCredential",
            "db_password:/etc/site/other".to_owned(),
            "credential_exists",
        ),
        (
            "LoadCredentialEncrypted",
            "x:/etc/x\ndb_password:db_password".to_owned(),
            "credential_exists",
        ),
        // A word for something it has no words for.
        ("BindPaths", "[unprintable]".to_owned(), "cannot_look"),
    ];
    for (name, value, why) in refused {
        assert_eq!(
            w.with(name, value.clone()).err(),
            Some(why),
            "{name}={value}"
        );
    }
    // One of the helper's own, and one of another name.
    let own = format!("other:/etc/x\ndb_password:{}", w.text("store/site-db"));
    assert!(w.with("LoadCredential", own).is_ok());
    assert!(w.with("SupplementaryGroups", shared.name.clone()).is_ok());
    // Root's own service.
    assert_eq!(w.with("User", "").unwrap().service.uid, 0);
    // The group is the AI's as well.
    run("usermod", &["-a", "-G", &shared.name, &ai]);
    assert_eq!(
        w.with("Group", shared.name.clone()).err(),
        Some("group_of_an_ai")
    );
}

/// Whatever else runs as the service's user can read what the service can.
#[test]
fn a_service_that_shares_its_user_is_refused() {
    if !root() {
        return;
    }
    let mut w = World::new();
    let site = w.site.name.clone();
    let team = Account::new("t");
    w.has.insert("SupplementaryGroups", team.name.clone());
    w.has
        .insert("ControlGroup", "/system.slice/site.service".to_owned());
    let units = |more: &str| {
        let own = format!("Id=site.service\nUser={site}\n\nId=cron.service\nUser=\n");
        fs::write(w.at("*.show"), format!("{own}\n{more}\n")).unwrap();
    };
    let file = |reader: Value| json!({ "as": "file", "path": w.text("etc/db"), "reader": reader });
    let (user, group) = (
        file(json!({ "user": site })),
        file(json!({ "group": team.name })),
    );
    let look = |to: &Value| w.look_at(to, &[], &[]).err();
    units("Id=other.service\nUser=root\nGroup=no-such-group\n");
    for to in [&credential(), &user, &group] {
        assert_eq!(look(to), None, "{to}");
    }
    // It needn't run now.
    units(&format!("Id=other.service\nUser={}\n", w.site.uid));
    for to in [&credential(), &user] {
        assert_eq!(look(to), Some("user_is_shared"), "{to}");
    }
    assert_eq!(look(&group), None);
    units(&format!(
        "Id=other.service\nUser=nobody\nSupplementaryGroups=daemon {}\n",
        team.name
    ));
    assert_eq!(look(&credential()), None);
    assert_eq!(look(&group), Some("user_is_shared"));
    run("usermod", &["-a", "-G", &team.name, "nobody"]);
    units("Id=other.service\nUser=nobody\n");
    let in_group = look(&group);
    run("gpasswd", &["-d", "nobody", &team.name]);
    assert_eq!(in_group, Some("user_is_shared"));
    assert_eq!(look(&group), None);
    fs::write(w.at("*.show"), "").unwrap();
    assert_eq!(look(&credential()), Some("cannot_look"));
    units("");

    // A program that systemd doesn't know, such as a cron job. Its name is no text, and it is found all the same.
    let odd = w.dir.path().join(OsStr::from_bytes(b"job\xff"));
    run(
        "install",
        &["-m", "755", "/usr/bin/sleep", w.at("job").to_str().unwrap()],
    );
    fs::rename(w.at("job"), &odd).unwrap();
    let mut job = Command::new("setpriv")
        .args(["--reuid", &w.site.uid.to_string(), "--groups", &team.name])
        .arg(&odd)
        .arg("60")
        .spawn()
        .unwrap();
    let status = format!("/proc/{}/status", job.id());
    while !fs::read(&status).unwrap().starts_with(b"Name:\tjob\xff\n") {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let outside = [&credential(), &user, &group].map(look);
    // The service's own.
    let own = w.at("cgroups/system.slice/site.service/worker");
    fs::create_dir_all(&own).unwrap();
    fs::write(own.parent().unwrap().join("cgroup.procs"), "").unwrap();
    fs::write(own.join("cgroup.procs"), job.id().to_string()).unwrap();
    let inside = [&credential(), &user, &group].map(look);
    // It started after systemd was first asked.
    let file = w.at("site.service.show");
    let started = fs::read_to_string(&file).unwrap();
    let stopped = started.replace("ControlGroup=", "ControlGroup=\nWas=");
    fs::write(w.at("stopped"), stopped).unwrap();
    let late = format!(
        "case \"$*\" in *Id,*site.service) exec cat {}/stopped;; esac\nexec cat",
        w.dir.path().display()
    );
    let ctl = fs::read_to_string(&w.s.systemctl).unwrap();
    fs::write(
        &w.s.systemctl,
        ctl.replace("\nexec cat", &format!("\n{late}")),
    )
    .unwrap();
    let late = [&credential(), &user, &group].map(look);
    job.kill().unwrap();
    job.wait().unwrap();
    assert_eq!(outside, [Some("user_is_shared"); 3]);
    assert_eq!(inside, [None; 3]);
    assert_eq!(late, [None; 3]);
}

#[test]
fn nothing_that_decides_what_the_service_does_may_be_an_ais() {
    if !root() {
        return;
    }
    let mut w = World::new();
    fs::write(w.at("app/run"), "#!/usr/bin/env python3\n").unwrap();
    fs::set_permissions(w.at("app/run"), Permissions::from_mode(0o755)).unwrap();
    fs::write(w.at("etc/env"), "").unwrap();
    // The unit and its folder, what it runs, what lies next to that, and the way to where the value is kept.
    for n in [
        "units/site.service",
        "units",
        "app",
        "app/main.py",
        "app/lib",
        "app/lib/util.py",
        "store",
    ] {
        w.give(n);
        assert_eq!(w.look().err(), Some("ai_could_change"), "{n}");
        w.take(n);
    }
    // A drop-in that isn't there yet, for this service or for all.
    for n in ["units/site.service.d", "units/service.d"] {
        fs::create_dir(w.at(n)).unwrap();
        assert!(w.look().is_ok());
        w.give(n);
        assert_eq!(w.look().err(), Some("ai_could_change"), "{n}");
        fs::remove_dir(w.at(n)).unwrap();
    }
    // By everyone's right, by a group's, and through a link.
    let mode = |m| fs::set_permissions(w.at("app/lib/util.py"), Permissions::from_mode(m)).unwrap();
    mode(0o666);
    assert_eq!(w.look().err(), Some("ai_could_change"));
    mode(0o664);
    assert!(w.look().is_ok(), "root's own group");
    mode(0o644);
    w.give("etc/env");
    symlink(w.at("etc/env"), w.at("app/lib/linked.py")).unwrap();
    assert_eq!(w.look().err(), Some("ai_could_change"));
    fs::remove_file(w.at("app/lib/linked.py")).unwrap();
    assert!(w.look().is_ok());

    // `etc/env` is still the AI's.
    let env = w.text("etc/env");
    for (name, value) in [
        ("DropInPaths", env.clone()),
        ("SourcePath", env.clone()),
        ("EnvironmentFiles", format!("{env} (ignore_errors=yes)")),
        ("Environment", format!("A=1 LD_PRELOAD={env}")),
        ("LoadCredential", format!("x:{env}")),
        ("LoadCredentialEncrypted", format!("x:{env}")),
        ("ReadWritePaths", format!("-{env}")),
        ("BindPaths", format!("{env}:/run/x:rbind")),
        ("ExecStart", exec(&format!("/usr/bin/env --config={env}"))),
        ("ExecStop", exec(&format!("/usr/bin/env -c{env}"))),
        ("ExecReload", exec("/usr/bin/env ../etc/env")),
    ] {
        assert_eq!(
            w.with(name, value.clone()).err(),
            Some("ai_could_change"),
            "{name}={value}"
        );
    }
    // A program with no folder to work in is looked at with what lies next to it.
    w.has.remove("WorkingDirectory");
    let run = exec(&w.text("app/run"));
    assert_eq!(
        w.with("ExecStart", run.clone()).unwrap().service.programs[0].path,
        w.text("app/run")
    );
    w.give("app/lib/util.py");
    assert_eq!(w.with("ExecStart", run).err(), Some("ai_could_change"));
    assert!(w.look().is_ok(), "a relative name from / is no file here");
}

#[test]
fn a_file_goes_only_where_no_ai_can_read_it() {
    if !root() {
        return;
    }
    let mut w = World::new();
    let shared = Account::new("g");
    let to = |path: String, reader: Value| json!({ "as": "file", "path": path, "reader": reader });
    let user = json!({ "user": w.site.name });
    let own = to(w.text("etc/db"), user.clone());
    assert_eq!(
        w.look_at(&own, &[], &[]).unwrap().reader,
        Some(ReaderId::User(w.site.uid))
    );
    let by_group = to(w.text("etc/db"), json!({ "group": w.site.name }));
    assert!(matches!(
        w.look_at(&by_group, &[], &[]).unwrap().reader,
        Some(ReaderId::Group(_))
    ));

    // Another reader than the service is a mistake, unless the service starts as root.
    let other = to(w.text("etc/db"), json!({ "user": shared.name }));
    assert_eq!(
        w.look_at(&other, &[], &[]).err(),
        Some("reader_is_not_the_service")
    );
    w.has.insert("User", String::new());
    assert!(w.look_at(&other, &[], &[]).is_ok());
    w.has.insert("User", w.site.name.clone());

    let look = |to: &Value| w.look_at(to, &[], &[]).err();
    assert_eq!(
        look(&to(w.text("none/db"), user.clone())),
        Some("no_folder")
    );
    symlink(w.at("etc"), w.at("link")).unwrap();
    assert_eq!(
        look(&to(w.text("link/db"), user.clone())),
        Some("goes_through_a_link")
    );
    assert_eq!(
        w.look_at(&own, &[w.text("etc")], &[]).err(),
        Some("in_a_lent_folder")
    );
    w.give("etc");
    assert_eq!(look(&own), Some("ai_could_change"));
    w.take("etc");

    // Only a file of the helper's own is replaced, and only while it has one name.
    let ours = [w.text("etc/db")];
    fs::write(w.at("etc/db"), "x").unwrap();
    assert_eq!(look(&own), Some("file_exists"));
    assert!(w.look_at(&own, &[], &ours).is_ok());
    fs::hard_link(w.at("etc/db"), w.at("etc/db2")).unwrap();
    assert_eq!(w.look_at(&own, &[], &ours).err(), Some("file_exists"));
    fs::remove_file(w.at("etc/db")).unwrap();
    symlink("/etc/passwd", w.at("etc/db")).unwrap();
    assert_eq!(w.look_at(&own, &[], &ours).err(), Some("file_exists"));
}

#[test]
fn no_reader_shares_a_group_with_an_ai() {
    if !root() {
        return;
    }
    let (ai, site, shared) = (Account::new("a"), Account::new("s"), Account::new("g"));
    let check = |r: Reader| {
        let ais = [Ai::of(&ai.name).unwrap().unwrap()];
        check_reader(&r, &ais).map_err(|e| e.rule)
    };
    let user = |a: &str| Reader::User(a.to_owned());
    let group = |a: &str| Reader::Group(a.to_owned());
    assert_eq!(check(user(&site.name)), Ok(ReaderId::User(site.uid)));
    assert!(check(group(&shared.name)).is_ok());
    assert_eq!(check(user(&ai.name)), Err("reader_is_an_ai"));
    assert_eq!(
        check(group(&ai.name)),
        Err("group_of_an_ai"),
        "its main group"
    );
    assert_eq!(check(user("no-such-user")), Err("no_such_reader"));
    assert_eq!(check(group("no-such-group")), Err("no_such_reader"));
    assert_eq!(check(user("root")), Err("reader_is_root"));
    assert_eq!(check(group("root")), Err("reader_is_root"));

    run("usermod", &["-a", "-G", &shared.name, &site.name]);
    assert!(check(user(&site.name)).is_ok());
    run("usermod", &["-a", "-G", &shared.name, &ai.name]);
    assert_eq!(
        check(group(&shared.name)),
        Err("group_of_an_ai"),
        "one more group"
    );
    assert_eq!(
        check(user(&site.name)),
        Err("group_of_an_ai"),
        "a group of both"
    );
}

#[test]
fn a_running_service_is_looked_at_too() {
    if !root() {
        return;
    }
    let mut w = World::new();
    let group = w.at("cgroups/system.slice/site.service/more");
    fs::create_dir_all(&group).unwrap();
    fs::write(group.parent().unwrap().join("cgroup.procs"), "").unwrap();
    w.has
        .insert("ControlGroup", "/system.slice/site.service".to_owned());
    let procs = |pid: u32| fs::write(group.join("cgroup.procs"), format!("{pid}\n")).unwrap();

    // This test itself, which listens.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    procs(std::process::id());
    let f = w.look().unwrap();
    assert!(f.service.ports.contains(&l.local_addr().unwrap().port()));

    // Its unit says one user, and it became another.
    let mut child = Command::new("setpriv")
        .args([
            "--reuid",
            &w.ai.uid.to_string(),
            "--clear-groups",
            "sleep",
            "60",
        ])
        .spawn()
        .unwrap();
    procs(child.id());
    let status = format!("/proc/{}/status", child.id());
    while !fs::read_to_string(&status)
        .unwrap()
        .starts_with("Name:\tsleep\n")
    {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let said = w.look().err();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(said, Some("service_is_an_ai"));
}

/// Needs systemd, so it runs in CI: `scripts/test-deliver-systemd.sh`.
#[test]
fn the_machines_own_systemd_is_understood() {
    const NAME: &str = "kh-deliver-test.service";
    const OTHER: &str = "kh-deliver-test-other.service";
    if !root() {
        return;
    }
    if std::env::var_os("KH_TEST_SYSTEMD").is_none() {
        eprintln!("skipped: needs systemd and KH_TEST_SYSTEMD=1");
        return;
    }
    struct Clean;
    impl Drop for Clean {
        fn drop(&mut self) {
            for name in [NAME, OTHER] {
                let _ = Command::new("systemctl").args(["stop", name]).output();
                let _ = fs::remove_file(Path::new("/etc/systemd/system").join(name));
            }
            let _ = Command::new("systemctl").arg("daemon-reload").output();
        }
    }
    let w = World::new();
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let unit = Path::new("/etc/systemd/system").join(NAME);
    let write = |more: &str| {
        let text = format!(
            "[Service]\nUser={}\nWorkingDirectory={}\nExecStart=/usr/bin/python3 -m http.server --bind 127.0.0.1 {port}\n{more}",
            w.site.name,
            w.text("app")
        );
        fs::write(&unit, text).unwrap();
    };
    let ais = [Ai::of(&w.ai.name).unwrap().unwrap()];
    let s = Systemd::installed().unwrap();
    let look = || {
        let a = Around {
            ais: &ais,
            lent: &[],
            ours: &[],
        };
        s.look("site-db", &rule(NAME, &credential()), a)
            .map_err(|e| {
                eprintln!("{}: {}", e.rule, e.message);
                e.rule
            })
    };
    let clean = Clean;
    assert_eq!(look().err(), Some("no_such_service"));
    write("");
    run("systemctl", &["daemon-reload"]);
    run("systemctl", &["start", NAME]);
    let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let f = loop {
        let f = look().unwrap();
        if f.service.ports.contains(&port) {
            break f;
        }
        assert!(std::time::Instant::now() < until, "{f:?}");
        std::thread::sleep(std::time::Duration::from_millis(200));
    };
    assert!(f.encrypted);
    assert_eq!((f.service.uid, &f.service.user), (w.site.uid, &w.site.name));
    assert_eq!(f.service.unit[0].path, unit.display().to_string());
    assert!(f.service.programs[0].path.contains("python3"));

    w.give("app/lib/util.py");
    assert_eq!(look().err(), Some("ai_could_change"));
    w.take("app/lib/util.py");
    for (more, why) in [
        (format!("Group={}\n", w.ai.name), "group_of_an_ai"),
        ("DynamicUser=yes\n".to_owned(), "service_has_no_fixed_user"),
        ("RootDirectory=/srv\n".to_owned(), "service_in_a_container"),
        ("Delegate=yes\n".to_owned(), "service_in_a_container"),
        (
            "EnvironmentFile=-/tmp/kh-deliver-test\n".to_owned(),
            "ai_could_change",
        ),
        (
            "ExecStartPre=-/usr/bin/env FOO=1 /tmp/kh-deliver-test\n".to_owned(),
            "ai_could_change",
        ),
        (
            "LoadCredential=db_password:/etc/hostname\n".to_owned(),
            "credential_exists",
        ),
        (
            "LoadCredentialEncrypted=db_password:/etc/hostname\n".to_owned(),
            "credential_exists",
        ),
        (
            "LoadCredential=x:/tmp/kh-deliver-test\n".to_owned(),
            "ai_could_change",
        ),
    ] {
        write(&more);
        assert_eq!(look().err(), Some("service_changed"), "{more}");
        run("systemctl", &["daemon-reload"]);
        assert_eq!(look().err(), Some(why), "{more}");
    }

    // Another service with the same user, which nothing else would show once it has ended.
    write("");
    let other = unit.with_file_name(OTHER);
    let text = format!(
        "[Service]\nType=oneshot\nRemainAfterExit=yes\nUser={}\nExecStart=/bin/true\n",
        w.site.name
    );
    fs::write(&other, text).unwrap();
    run("systemctl", &["daemon-reload"]);
    look().unwrap();
    run("systemctl", &["start", OTHER]);
    assert_eq!(look().err(), Some("user_is_shared"));
    drop(clean);
}
