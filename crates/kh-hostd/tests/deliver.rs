//! Whether a value may be delivered to a service on this machine. Most tests ask a stand-in for `systemctl`, and one asks the
//! machine's own systemd, in CI.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Key, ORIGIN, approval, host};
use kh_core::id::{DeliveryId, IdentityId, KeyId};
use kh_core::root::Section;
use kh_core::root::delivery::{DeliveryDoc, DeliveryRule, Reader, renewal_list};
use kh_core::root::talk::Delivered;
use kh_hostd::deliver::keeper::{self, Deliveries, Tap};
use kh_hostd::deliver::{Ai, Around, Found, ReaderId, Systemd, check_reader};
use kh_hostd::folders::survey::Refusal;
use kh_hostd::recording::files::Files;
use kh_hostd::service::Net;
use kh_hostd::trust::{Trust, TrustFile};
use kh_hostd::wire::{Call, DeliveryReport, DeliveryTask, Reply};
use kh_proof::enrol::Answer;
use kh_seal::{OneTimeKey, Purpose, seal};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, Permissions};
use std::net::TcpListener;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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

impl Account {
    fn gid(&self) -> u32 {
        let o = Command::new("id")
            .args(["-g", &self.name])
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap().trim().parse().unwrap()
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
        for d in ["units", "app", "app/lib", "cgroups", "etc"] {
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
            "#!/bin/sh\ncase \"$1\" in --version) exec cat {0}/version;; esac\nfor u; do :; done\ncase \"$1\" in show) ;; *) echo \"$@\" >>{0}/ran; exit 0;; esac\nexec cat \"{0}/$u.show\"\n",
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
            creds: Some("/bin/false".into()),
            dropins: at("units"),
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
    w.s.creds = None;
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
    fs::create_dir(w.at("store")).unwrap();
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

thread_local! {
    /// How far this test's clock is ahead.
    static AHEAD: Cell<u64> = const { Cell::new(0) };
}

fn clock() -> u64 {
    1000 + AHEAD.get()
}

fn later(secs: u64) {
    AHEAD.set(AHEAD.get() + secs);
}

/// A Keyholder that notes what it is told.
#[derive(Default)]
struct Told {
    all: Mutex<Vec<(DeliveryId, DeliveryReport)>>,
    work: Mutex<Vec<DeliveryTask>>,
    away: AtomicBool,
    /// Doesn't know this machine any more.
    unknown: AtomicBool,
    /// Refuses every machine for now, as after an older copy of its database was put back.
    halted: AtomicBool,
}

impl Net for Told {
    fn call(&self, call: Call) -> Reply {
        match call {
            _ if self.away.load(Ordering::SeqCst) => Reply::Unreachable,
            _ if self.halted.load(Ordering::SeqCst) => Reply::No {
                code: "lending_halted".to_owned(),
            },
            Call::DeliveryWork if self.unknown.load(Ordering::SeqCst) => Reply::No {
                code: "unauthorized".to_owned(),
            },
            Call::DeliveryWork => Reply::DeliveryWork {
                work: self.work.lock().unwrap().clone(),
            },
            Call::DeliveryReport { id, report } => {
                self.all.lock().unwrap().push((id, report));
                Reply::Done
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The rules of an owner, and a helper that delivers by them.
struct Desk {
    key: Key,
    section: Section,
    trust: TrustFile,
    d: Deliveries,
    net: Told,
    records: PathBuf,
    ai: String,
}

const VALUE: &[u8] = b"correct horse battery";

impl Desk {
    fn new(w: &World, s: Systemd, rule: &DeliveryRule) -> Self {
        let state = w.at("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, Permissions::from_mode(0o700)).unwrap();
        let mut key = Key::new("pk_1");
        let section: Section = serde_json::from_value(json!({
            "host": host(1), "serial": 1,
            "accounts": { &w.ai.name: {
                "identity": IdentityId::from_parts(1, [1; 10]).unwrap(), "tasks": [], "one_off": false,
                "deliveries": ["site-db"] } },
            "tasks": {}, "alarms": [], "deliveries": { "site-db": rule },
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
        t.add_account(&w.ai.name, w.ai.uid);
        t.take_policy(&key.policy(&[&section]), Some(&section.text()))
            .unwrap();
        t.accept_policy(&t.pending_mark()).unwrap();
        let trust = TrustFile::new(state.join("trust.json"));
        trust.create(&t).unwrap();
        let records = state.join("deliveries");
        let files = Files::new(state.join("files"), w.at("places"));
        let d = Deliveries::start(records.clone(), Some(s), files, clock).unwrap();
        Self {
            key,
            section,
            trust,
            d,
            net: Told::default(),
            records,
            ai: w.ai.name.clone(),
        }
    }

    /// Another helper takes over, as after a restart.
    fn again(&mut self, w: &World, s: Systemd) {
        let files = Files::new(w.at("state/files"), w.at("places"));
        self.d = Deliveries::start(self.records.clone(), Some(s), files, clock).unwrap();
    }

    fn doc(&self, n: u8, key: &OneTimeKey) -> Result<DeliveryDoc, Refusal> {
        let id = DeliveryId::from_parts(1, [n; 10]).unwrap();
        self.d
            .write_doc(&self.trust, &[], (id, &self.ai), "site-db", key)
    }

    fn signed(&mut self, doc: &DeliveryDoc) -> Tap {
        let t = self.key.terms("delivery.approve");
        Tap {
            approval: approval(self.key.sign(&t.with("delivery", doc.text()).text())),
            list: None,
        }
    }

    fn deliver(&mut self, n: u8, value: &[u8]) -> Result<Delivered, Refusal> {
        let key = OneTimeKey::generate();
        let doc = self.doc(n, &key)?;
        let a = self.signed(&doc);
        let text = doc.text();
        let purpose = Purpose {
            host: doc.host,
            delivery: doc.id,
            document: &text,
        };
        let sealed = seal(key.public(), purpose, value).unwrap();
        self.d
            .deliver(&self.trust, &[], doc, a, key, &mut || Ok(sealed.clone()))
    }

    fn tick(&self) {
        self.d.tick(&self.trust, &[]);
    }

    /// What Keyholder hears now.
    fn hears(&self) -> Vec<DeliveryReport> {
        self.d.tell(&self.net);
        let all = std::mem::take(&mut *self.net.all.lock().unwrap());
        all.into_iter().map(|(_, r)| r).collect()
    }

    fn stand(&self) -> Vec<DeliveryId> {
        let all = keeper::all(&self.records).unwrap();
        all.into_iter().map(|(id, _)| id).collect()
    }
}

fn gone(why: &str) -> Vec<DeliveryReport> {
    vec![DeliveryReport::Removed {
        why: why.to_owned(),
    }]
}

fn written(restarted: bool) -> Vec<DeliveryReport> {
    vec![DeliveryReport::Written { restarted }]
}

fn mode(p: &Path) -> (u32, u32, u32) {
    let m = fs::metadata(p).unwrap();
    (m.uid(), m.gid(), m.mode() & 0o7777)
}

/// Whether any file under here has the value in it.
fn holds(dir: &Path, value: &[u8]) -> bool {
    fs::read_dir(dir).unwrap().any(|e| {
        let p = e.unwrap().path();
        if p.is_dir() {
            holds(&p, value)
        } else {
            let b = fs::read(&p).unwrap_or_default();
            b.windows(value.len()).any(|x| x == value)
        }
    })
}

impl World {
    /// The stand-in answers, and encrypts by turning the bits over.
    fn ready(&mut self) {
        let _ = self.look();
        let creds = self.at("creds");
        let text = "#!/bin/sh\n[ \"$1 $2\" = \"encrypt --name=db_password\" ] || exit 1\nexec od -An -tx1\n";
        fs::write(&creds, text).unwrap();
        fs::set_permissions(&creds, Permissions::from_mode(0o755)).unwrap();
        self.s.creds = Some(creds);
    }

    fn dropin(&self) -> PathBuf {
        self.at("units/site.service.d/60-keyholder-site-db.conf")
    }

    fn ran(&self) -> String {
        let all = fs::read_to_string(self.at("ran")).unwrap_or_default();
        let _ = fs::remove_file(self.at("ran"));
        all
    }
}

#[test]
fn a_credential_is_written_looked_after_and_removed() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    let mut r = rule("site.service", &credential());
    r.restart = true;
    let mut k = Desk::new(&w, w.s.clone(), &r);
    let got = k.deliver(1, VALUE).unwrap();
    assert_eq!(got.place, "$CREDENTIALS_DIRECTORY/db_password");
    assert_eq!(
        k.d.list(&k.trust, &k.ai).unwrap(),
        std::slice::from_ref(&got)
    );
    let kept = w.at("store/site-db");
    assert_eq!(mode(&kept), (0, 0, 0o400));
    assert_eq!(mode(&w.at("store")), (0, 0, 0o700));
    let conf = fs::read_to_string(w.dropin()).unwrap();
    let line = format!("LoadCredentialEncrypted=db_password:{}\n", kept.display());
    assert!(conf.ends_with(&line), "{conf}");
    // Encrypted, and nowhere else either.
    assert!(!holds(w.dir.path(), VALUE));
    assert_eq!(
        w.ran(),
        "daemon-reload\ntry-restart --no-block -- site.service\n"
    );
    assert_eq!(k.hears(), written(true));

    // A new helper knows of it, and it stands without Keyholder.
    k.again(&w, w.s.clone());
    k.net.away.store(true, Ordering::SeqCst);
    assert_eq!(k.d.follow(&k.net), None);
    for _ in 0..20 {
        later(60);
        k.tick();
    }
    assert!(kept.exists());
    k.net.away.store(false, Ordering::SeqCst);
    assert_eq!(k.hears(), []);

    // A new value of the same rule takes its place.
    k.deliver(2, b"another").unwrap();
    assert_eq!(k.stand().len(), 1);
    let mut heard = written(true);
    heard.extend(gone("replaced"));
    // While Keyholder refuses everything, nothing is lost and nothing ends.
    k.net.halted.store(true, Ordering::SeqCst);
    assert_eq!(k.hears(), []);
    assert_eq!(k.d.follow(&k.net), None);
    assert_eq!(k.stand().len(), 1);
    k.net.halted.store(false, Ordering::SeqCst);
    assert_eq!(k.hears(), heard);
    k.tick();

    // Keyholder names it, and then wants it gone.
    let id = k.stand()[0];
    let task = |order: &str| DeliveryTask {
        id,
        order: order.to_owned(),
    };
    *k.net.work.lock().unwrap() = vec![task("keep")];
    assert_eq!(k.d.follow(&k.net), Some(Vec::new()));
    k.tick();
    assert!(kept.exists());
    // What the owner wants again stays until the new value is there.
    *k.net.work.lock().unwrap() = vec![task("renew")];
    assert_eq!(k.d.follow(&k.net), Some(k.stand()));
    k.tick();
    assert!(kept.exists());
    *k.net.work.lock().unwrap() = vec![task("remove")];
    assert_eq!(k.d.follow(&k.net), Some(Vec::new()));
    w.ran();
    k.tick();
    assert!(!kept.exists() && !w.dropin().exists() && !w.at("units/site.service.d").exists());
    assert_eq!(w.ran(), "daemon-reload\n");
    assert_eq!(k.hears(), gone("taken_back"));
    assert_eq!(k.hears(), []);
    // One that it takes for delivered and that isn't here.
    assert_eq!(k.d.follow(&k.net), Some(Vec::new()));
    assert_eq!(k.hears(), gone("not_here"));

    k.deliver(3, VALUE).unwrap();
    k.net.unknown.store(true, Ordering::SeqCst);
    assert_eq!(k.d.follow(&k.net), None);
    k.tick();
    assert!(!kept.exists());
}

#[test]
fn a_file_goes_when_it_is_no_longer_right() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    let at = w.at("etc/db");
    let to =
        json!({ "as": "file", "path": at.to_str().unwrap(), "reader": { "group": w.site.name } });
    let mut k = Desk::new(&w, w.s.clone(), &rule("site.service", &to));
    let mut n = 0;
    let mut again = |k: &mut Desk| {
        n += 1;
        k.deliver(n, VALUE).unwrap();
        assert_eq!(fs::read(&at).unwrap(), VALUE);
        assert_eq!(k.hears(), written(false));
        k.tick();
        assert!(at.exists());
        later(31);
    };
    again(&mut k);
    assert_eq!(mode(&at), (0, w.site.gid(), 0o440));
    assert!(!holds(&w.at("state"), VALUE));

    // The AI could change what the service does.
    w.give("app/lib/util.py");
    k.tick();
    assert!(!at.exists());
    assert_eq!(k.hears(), gone("ai_could_change"));
    assert_eq!(k.deliver(50, VALUE).unwrap_err().rule, "ai_could_change");
    w.take("app/lib/util.py");

    // Someone gave another service the same user.
    again(&mut k);
    let units = fs::read_to_string(w.at("*.show")).unwrap();
    let other = format!("{units}\nId=other.service\nUser={}\n", w.site.name);
    fs::write(w.at("*.show"), other).unwrap();
    k.tick();
    assert!(!at.exists());
    assert_eq!(k.hears(), gone("user_is_shared"));
    assert_eq!(k.deliver(51, VALUE).unwrap_err().rule, "user_is_shared");
    fs::write(w.at("*.show"), units).unwrap();

    // The service runs as someone else.
    again(&mut k);
    let user = w.has.insert("User", "daemon".to_owned()).unwrap();
    let _ = w.look();
    k.tick();
    assert!(!at.exists());
    let why = k.hears();
    assert!(
        why == gone("service_has_another_user") || why == gone("reader_is_not_the_service"),
        "{why:?}"
    );
    w.has.insert("User", user);
    let _ = w.look();

    // The owner is changing the unit. That may take a while, but not for ever.
    again(&mut k);
    let _ = w.with("NeedDaemonReload", "yes");
    k.tick();
    later(200);
    k.tick();
    assert!(at.exists());
    later(200);
    k.tick();
    assert_eq!(k.hears(), gone("service_changed"));
    let _ = w.look();

    // Someone removed it, or the owner at the console.
    again(&mut k);
    fs::remove_file(&at).unwrap();
    k.tick();
    assert_eq!(k.hears(), gone("gone"));
    again(&mut k);
    keeper::ask_to_remove(&k.records, k.stand()[0]).unwrap();
    k.tick();
    assert!(!at.exists());
    assert_eq!(k.hears(), gone("console"));

    // A folder on the way was swapped for a link to another. What lies there isn't touched.
    again(&mut k);
    fs::rename(w.at("etc"), w.at("etc.old")).unwrap();
    fs::create_dir(w.at("other")).unwrap();
    fs::write(w.at("other/db"), "mine").unwrap();
    symlink(w.at("other"), w.at("etc")).unwrap();
    k.tick();
    assert_eq!(fs::read(w.at("other/db")).unwrap(), b"mine");
    assert!(!w.at("etc.old/db").exists());
    assert_eq!(k.hears(), gone("moved"));
    assert_eq!(k.stand(), []);
}

/// A value for a file that the service's user may read.
fn file_desk(w: &World) -> Desk {
    let to = json!({ "as": "file", "path": w.text("etc/db"), "reader": { "user": w.site.name } });
    Desk::new(w, w.s.clone(), &rule("site.service", &to))
}

#[test]
fn a_value_goes_when_more_could_read_it() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    // New files in this folder would be the AI's to read.
    let ai = format!("d:u:{}:r", w.ai.name);
    run("setfacl", &["-m", &ai, &w.text("etc")]);
    let mut k = file_desk(&w);
    let (at, uid) = (w.at("etc/db"), w.site.uid);
    let gid = w.ai.uid.to_string();
    let changes: [(&str, &[&str]); 5] = [
        ("chmod", &["444"]),
        ("setfacl", &["-m", &format!("u:{}:r", w.ai.name)]),
        ("chown", &[&w.ai.name]),
        ("chgrp", &[&gid]),
        // Narrower is fine.
        ("chmod", &["0"]),
    ];
    for (n, (program, args)) in (1..).zip(changes) {
        k.deliver(n, VALUE).unwrap();
        assert_eq!(mode(&at), (uid, 0, 0o400));
        let list = Command::new("getfacl")
            .arg("-cp")
            .arg(&at)
            .output()
            .unwrap();
        let list = String::from_utf8(list.stdout).unwrap();
        assert!(!list.contains(&w.ai.name), "{list}");
        k.tick();
        assert_eq!(k.hears(), written(false));
        let args = [args, &[at.to_str().unwrap()]].concat();
        run(program, &args);
        later(31);
        k.tick();
        if n < 5 {
            assert_eq!(k.hears(), gone("rights_changed"), "{program}");
        }
        assert_eq!(at.exists(), n == 5, "{program}");
    }
}

#[test]
fn a_value_that_was_moved_is_found_or_said_to_be_left() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    let mut k = file_desk(&w);
    let (etc, away) = (w.at("etc"), w.at("away"));
    let swap = |from: &Path, to: &Path| {
        fs::rename(from, to).unwrap();
        fs::create_dir(from).unwrap();
    };
    // While the helper runs, also when the file has a second name.
    k.deliver(1, VALUE).unwrap();
    k.hears();
    fs::hard_link(w.at("etc/db"), w.at("app/copy")).unwrap();
    swap(&etc, &away);
    fs::write(w.at("etc/db"), "mine").unwrap();
    later(31);
    k.tick();
    assert_eq!(k.hears(), gone("moved"));
    assert_eq!(fs::read(w.at("etc/db")).unwrap(), b"mine");
    assert!(!holds(w.dir.path(), VALUE));
    fs::remove_dir_all(&away).unwrap();
    fs::remove_file(w.at("etc/db")).unwrap();

    // Another name in the same folder, while no helper ran.
    k.deliver(2, VALUE).unwrap();
    k.hears();
    fs::rename(w.at("etc/db"), w.at("etc/db.bak")).unwrap();
    k.again(&w, w.s.clone());
    k.tick();
    assert_eq!(k.hears(), gone("moved"));
    assert!(!holds(w.dir.path(), VALUE));

    // It was deleted while no helper ran, and other files got its number. They are the owner's.
    k.deliver(6, VALUE).unwrap();
    k.hears();
    let number = fs::metadata(w.at("etc/db")).unwrap().ino();
    // This one holds no files.
    let files = Files::new(w.at("state/files"), w.at("places"));
    k.d = Deliveries::start(k.records.clone(), None, files, clock).unwrap();
    fs::remove_file(w.at("etc/db")).unwrap();
    let theirs: Vec<PathBuf> = (0..200).map(|n| w.at(&format!("etc/set{n}"))).collect();
    theirs.iter().for_each(|p| fs::write(p, "mine").unwrap());
    let again = |p: &PathBuf| fs::metadata(p).unwrap().ino() == number;
    println!("the number was used again: {}", theirs.iter().any(again));
    k.again(&w, w.s.clone());
    k.tick();
    assert_eq!(k.hears(), gone("gone"));
    for p in theirs {
        assert_eq!(fs::read(&p).unwrap(), b"mine");
        fs::remove_file(p).unwrap();
    }

    // The folder went while no helper ran, so nobody knows where. A new value has to wait.
    k.deliver(3, VALUE).unwrap();
    k.hears();
    swap(&etc, &away);
    k.again(&w, w.s.clone());
    k.tick();
    assert_eq!(k.hears(), [DeliveryReport::Stuck]);
    assert_eq!(k.deliver(4, VALUE).unwrap_err().rule, "cannot_write");
    assert_eq!(k.hears(), gone("cannot_write"));
    // It is found once the folder is back.
    fs::remove_dir(&etc).unwrap();
    fs::rename(&away, &etc).unwrap();
    later(31);
    k.tick();
    assert_eq!(k.hears().len(), 1);
    assert!(k.stand().is_empty() && !holds(w.dir.path(), VALUE));

    // Or the owner says that it is gone, which counts only after they were told.
    k.deliver(5, VALUE).unwrap();
    k.hears();
    swap(&etc, &away);
    k.again(&w, w.s.clone());
    let ids = k.stand();
    keeper::ask_to_remove(&k.records, ids[0]).unwrap();
    k.tick();
    later(31);
    k.tick();
    assert_eq!(k.hears(), [DeliveryReport::Stuck]);
    fs::remove_dir_all(&away).unwrap();
    keeper::ask_to_remove(&k.records, ids[0]).unwrap();
    later(31);
    k.tick();
    assert_eq!(k.hears(), gone("console"));
    assert_eq!(k.stand(), []);
}

#[test]
fn a_failed_delivery_leaves_the_value_before_it() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    let mut k = Desk::new(&w, w.s.clone(), &rule("site.service", &credential()));
    k.deliver(1, VALUE).unwrap();
    k.hears();
    let (kept, conf) = (w.at("store/site-db"), w.dropin());
    let was = (fs::read(&kept).unwrap(), fs::read(&conf).unwrap());
    let is = || (fs::read(&kept).unwrap(), fs::read(&conf).unwrap());
    let works = fs::read(w.at("creds")).unwrap();
    // One that fails, and one that hangs and leaves something running.
    for (n, script) in [(2, "exit 1"), (3, "sleep 30 &\nsleep 30")] {
        fs::write(w.at("creds"), format!("#!/bin/sh\n{script}\n")).unwrap();
        let t = std::time::Instant::now();
        assert_eq!(k.deliver(n, b"next").unwrap_err().rule, "cannot_write");
        assert!(t.elapsed().as_secs() < 20);
        assert_eq!(k.hears(), gone("cannot_write"));
        assert_eq!(is(), was);
    }
    later(31);
    k.tick();
    assert_eq!((k.hears(), k.stand().len()), (vec![], 1));
    fs::write(w.at("creds"), works).unwrap();

    // It failed after the new value took the place of the old one, so both are over.
    let next = DeliveryId::from_parts(1, [4; 10]).unwrap();
    let in_the_way = conf.with_file_name(format!(".keyholder-{next}"));
    fs::create_dir(&in_the_way).unwrap();
    let e = k.deliver(4, b"next").unwrap_err();
    assert_eq!(k.hears(), [DeliveryReport::Stuck]);
    fs::remove_dir(&in_the_way).unwrap();
    assert_eq!(e.rule, "cannot_write");
    later(31);
    k.tick();
    assert_eq!(k.hears().len(), 2);
    assert!(k.stand().is_empty() && !kept.exists() && !conf.exists());
}

#[test]
fn nothing_is_written_without_the_owners_signature_and_the_right_value() {
    if !root() {
        return;
    }
    let mut w = World::new();
    w.ready();
    let mut k = Desk::new(&w, w.s.clone(), &rule("site.service", &credential()));
    let never = &mut || -> Result<Vec<u8>, Refusal> { panic!("the value was fetched") };

    // Signed for another request, and for one that Keyholder wrote.
    let key = OneTimeKey::generate();
    let doc = k.doc(1, &key).unwrap();
    let mut other = doc.clone();
    other.nonce = "00".repeat(32);
    let a = k.signed(&other);
    let e = k.d.deliver(&k.trust, &[], doc, a, key, never).unwrap_err();
    assert_eq!(e.rule, "approval_not_valid");
    assert_eq!(k.hears(), gone("approval_not_valid"));

    // One signature may cover several that the owner wants again, if it says so and names this one.
    for (action, key_of, named, covered) in [
        ("delivery.renew", 3, true, true),
        ("delivery.renew", 2, true, true),
        ("delivery.renew", 3, false, true),
        ("delivery.renew", 3, true, false),
        ("delivery.approve", 3, true, true),
    ] {
        let key = OneTimeKey::generate();
        let doc = k.doc(9, &key).unwrap();
        let list = |named: bool| {
            let this = if named { doc.text() } else { "one".into() };
            renewal_list([this.as_str(), "another"])
        };
        let of = KeyId::from_parts(1, [key_of; 10]).unwrap();
        let right = (action, of, named, covered) == ("delivery.renew", doc.rule.key, true, true);
        let t = k.key.terms(action).with("key", of.to_string());
        let tap = Tap {
            approval: approval(k.key.sign(&t.with("deliveries", list(named)).text())),
            list: Some(list(covered)),
        };
        let mut fetched = false;
        let e = k.d.deliver(&k.trust, &[], doc, tap, key, &mut || {
            fetched = true;
            Ok(Vec::new())
        });
        assert_eq!((fetched, e.is_err()), (right, true), "{action} {key_of}");
        k.hears();
    }

    // The program changed since the owner was asked.
    let key = OneTimeKey::generate();
    let doc = k.doc(2, &key).unwrap();
    let a = k.signed(&doc);
    fs::write(w.at("units/site.service"), "[Service]\nNice=1\n").unwrap();
    let e = k.d.deliver(&k.trust, &[], doc, a, key, never).unwrap_err();
    assert_eq!(e.rule, "service_changed_since");
    k.hears();

    // Sealed for another delivery.
    let (key, old) = (OneTimeKey::generate(), OneTimeKey::generate());
    let (doc, before) = (k.doc(3, &key).unwrap(), k.doc(4, &old).unwrap());
    let a = k.signed(&doc);
    let text = before.text();
    let purpose = Purpose {
        host: before.host,
        delivery: before.id,
        document: &text,
    };
    let sealed = seal(key.public(), purpose, VALUE).unwrap();
    let mut fetch = || Ok(sealed.clone());
    let e =
        k.d.deliver(&k.trust, &[], doc, a, key, &mut fetch)
            .unwrap_err();
    assert_eq!(e.rule, "fetch_failed");
    assert_eq!(k.hears(), gone("fetch_failed"));
    assert!(!w.at("store/site-db").exists());

    // Half written: nothing of it is left.
    let mut s = w.s.clone();
    s.creds = Some("/bin/false".into());
    k.again(&w, s);
    assert_eq!(k.deliver(5, VALUE).unwrap_err().rule, "cannot_write");
    assert_eq!(k.hears(), gone("cannot_write"));
    assert!(!w.dropin().exists() && k.stand().is_empty());

    // The helper was killed while it wrote.
    k.again(&w, w.s.clone());
    k.deliver(6, VALUE).unwrap();
    k.hears();
    let file = k.records.join(format!("{}.delivery", k.stand()[0]));
    let text = fs::read_to_string(&file).unwrap();
    let mut half: Value = serde_json::from_str(&text).unwrap();
    assert!(half["placed"].take().is_object());
    fs::write(&file, half.to_string()).unwrap();
    let parts = ["store", "units/site.service.d"]
        .map(|d| w.at(d).join(format!(".keyholder-{}", k.stand()[0])));
    parts.iter().for_each(|p| fs::write(p, VALUE).unwrap());
    k.again(&w, w.s.clone());
    // As when the service has stopped.
    k.d.close().unwrap();
    k.d.close().unwrap();
    assert!(!parts.iter().any(|p| p.exists()));
    assert!(!w.at("store/site-db").exists() && !w.dropin().exists());
    assert_eq!(k.hears(), gone("helper_restarted"));

    // Not on this account's list any longer, by rules that the owner signed.
    k.deliver(7, VALUE).unwrap();
    k.hears();
    let mut section = k.section.clone();
    section.serial = 2;
    section.accounts.get_mut(&k.ai).unwrap().deliveries.clear();
    let signed = k.key.policy(&[&section]);
    k.trust
        .with(|t| t.take_policy(&signed, Some(&section.text())))
        .unwrap()
        .unwrap();
    later(31);
    k.tick();
    assert_eq!(k.hears(), gone("rules_changed"));
    let key = OneTimeKey::generate();
    assert_eq!(k.doc(8, &key).unwrap_err().rule, "delivery_not_allowed");
}

/// The whole way with the machine's own systemd: the service gets the value and only it does, and afterwards it is gone.
#[test]
fn the_machines_own_systemd_hands_the_value_over() {
    const NAME: &str = "kh-deliver-whole.service";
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
            let _ = Command::new("systemctl").args(["stop", NAME]).output();
            let at = Path::new("/etc/systemd/system");
            let _ = fs::remove_file(at.join(NAME));
            let _ = fs::remove_dir_all(at.join(format!("{NAME}.d")));
            let _ = Command::new("systemctl").arg("daemon-reload").output();
        }
    }
    let w = World::new();
    fs::create_dir(w.at("out")).unwrap();
    chown(w.at("out"), Some(w.site.uid), None).unwrap();
    // What a service does with its password is its own business. This one writes it down.
    let main = "import os, pathlib, sys, time\nd = os.environ.get('CREDENTIALS_DIRECTORY')\n\
                p = pathlib.Path(d or '/nowhere', 'db_password')\nv = p.read_bytes() if p.exists() else b'none'\n\
                pathlib.Path(sys.argv[1]).write_bytes(v)\ntime.sleep(600)\n";
    fs::write(w.at("app/main.py"), main).unwrap();
    let clean = Clean;
    let unit = format!(
        "[Service]\nUser={}\nWorkingDirectory={}\nExecStart=/usr/bin/python3 main.py {}\n",
        w.site.name,
        w.text("app"),
        w.text("out/v")
    );
    fs::write(Path::new("/etc/systemd/system").join(NAME), unit).unwrap();
    run("systemctl", &["daemon-reload"]);
    run("systemctl", &["start", NAME]);
    let sees = |what: &[u8]| {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while fs::read(w.at("out/v")).ok().as_deref() != Some(what) {
            let now = fs::read(w.at("out/v"));
            assert!(std::time::Instant::now() < until, "{now:?}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    sees(b"none");
    let s = Systemd {
        credstore: w.at("store"),
        ..Systemd::installed().unwrap()
    };
    let mut r = rule(NAME, &credential());
    r.restart = true;
    let mut k = Desk::new(&w, s, &r);
    k.deliver(1, VALUE)
        .unwrap_or_else(|e| panic!("{}: {}", e.rule, e.message));
    sees(VALUE);
    fs::remove_file(w.at("out/v")).unwrap();
    assert!(!holds(w.dir.path(), VALUE));
    assert_eq!(k.hears(), written(true));
    // Its own drop-in is no reason to remove it, or to refuse the next value.
    later(31);
    k.tick();
    assert_eq!(k.hears(), []);
    k.deliver(2, b"the next one")
        .unwrap_or_else(|e| panic!("{}: {}", e.rule, e.message));
    sees(b"the next one");
    k.hears();
    keeper::ask_to_remove(&k.records, k.stand()[0]).unwrap();
    k.tick();
    assert_eq!(k.hears(), gone("console"));
    run("systemctl", &["restart", NAME]);
    sees(b"none");
    drop(clean);
}
