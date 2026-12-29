//! The whole way of a root command, with the real programs: a machine is added, `kh sudo` asks, the owner approves
//! with a passkey, and the command runs as root. What it prints must reach nobody but root on that machine.
//!
//! Needs root and cgroup v2: `scripts/test-root.sh`. The agent is the account `nobody`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)]

#[path = "../../kh-hostd-net/tests/common/mod.rs"]
mod common;
#[path = "../../kh-hostd/tests/common/mod.rs"]
mod helper;

#[path = "world/mod.rs"]
mod world;

use common::tls_fronts;
use helper::{Cgroups, copy, safe_dir, script};
use kh_hostd::beside::Beside;
use kh_hostd::console::{Console, Stopped};
use kh_hostd::daemon::{Place, serve};
use kh_hostd::deliver::Systemd;
use kh_hostd::run::Runner;
use kh_hostd::trust::Trust;
use kh_noleak::{Harness, Shape};
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;
use tokio::net::TcpListener;
use world::{Doors, World, world_behind};

const NOBODY: u32 = 65534;
/// The owner of the folder. No such account has to be there.
const SAM: u32 = 54_060;
const WHY: &str = "the site needs its new config";

/// A program that was built with this test.
fn built(name: &str) -> PathBuf {
    let here = std::env::current_exe().unwrap();
    let p = here.parent().unwrap().parent().unwrap().join(name);
    assert!(p.exists(), "build {name} first");
    p
}

/// Runs a console command with `typed` as the owner's answers. Returns what it showed.
async fn at_console(
    place: &Place,
    typed: String,
    f: impl FnOnce(&mut Console<'_>, &Place) -> Result<(), Stopped> + Send + 'static,
) -> (String, Result<(), Stopped>) {
    let place = place.clone();
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let r = f(
            &mut Console {
                from: &mut Cursor::new(typed),
                to: &mut out,
            },
            &place,
        );
        (String::from_utf8(out).unwrap(), r)
    })
    .await
    .unwrap()
}

struct Agent {
    kh: PathBuf,
    socket: PathBuf,
    /// The cgroup that its programs are in, as in a login. When a loan ends, the helper ends every program of an account that
    /// shares a cgroup with the helper, which here is this test.
    login: Cgroups,
}

impl Agent {
    /// Starts `kh sudo` in the agent's account.
    fn sudo(&self, args: &[&str]) -> tokio::task::JoinHandle<Output> {
        let socket = self.socket.to_str().unwrap();
        let first = ["--json", "sudo", "--socket", socket, "--why", WHY];
        self.start(&[&first, args].concat())
    }

    /// Starts `kh folder` there.
    fn folder(&self, args: &[&str]) -> tokio::task::JoinHandle<Output> {
        let socket = self.socket.to_str().unwrap();
        self.start(&[&["--json", "folder"], args, &["--socket", socket]].concat())
    }

    /// Starts `kh deliver` there.
    fn deliver(&self, args: &[&str]) -> tokio::task::JoinHandle<Output> {
        let socket = self.socket.to_str().unwrap();
        self.start(&[&["--json", "deliver"], args, &["--socket", socket]].concat())
    }

    fn start(&self, args: &[&str]) -> tokio::task::JoinHandle<Output> {
        let mut c = Command::new(&self.kh);
        c.args(args)
            .env_clear()
            .current_dir("/")
            .uid(NOBODY)
            .gid(NOBODY)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = c.spawn().unwrap();
        fs::write(self.login.0.join("cgroup.procs"), child.id().to_string()).unwrap();
        tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
    }
}

/// The request that waits for the owner.
async fn waiting(w: &World) -> String {
    for _ in 0..200 {
        let id: Option<String> =
            sqlx::query_scalar("SELECT id FROM root_requests WHERE state = 'pending'")
                .fetch_optional(w.store.pool())
                .await
                .unwrap();
        if let Some(id) = id {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no request came");
}

async fn approve(w: &mut World) {
    let id = waiting(w).await;
    let (_, r) = w
        .owner
        .step_up("root.approve", Some(&id), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
}

async fn save_policy(w: &mut World, host: &str, rules: &Value) {
    let input = json!({ "machines": { host: rules } });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
}

/// The one folder request, once it is in one of these states, or the one loan.
async fn folder_is(w: &World, state: &str) -> String {
    for _ in 0..400 {
        let id: Option<String> = sqlx::query_scalar(
            "SELECT r.id FROM folder_requests r LEFT JOIN folder_loans l ON l.request_id = r.id
              WHERE coalesce(l.state, r.state) = ?",
        )
        .bind(state)
        .fetch_optional(w.store.pool())
        .await
        .unwrap();
        if let Some(id) = id {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no folder is {state}");
}

/// A folder is asked for, approved, used and given back.
async fn lend(w: &mut World, h: &mut Harness, agent: &Agent, folder: &Path) {
    let path = folder.to_str().unwrap();
    let ask = ["--why", WHY, "--write", "--for", "1h", path];
    let run = agent.folder(&ask);
    let id = folder_is(w, "pending").await;
    let (_, r) = w
        .owner
        .step_up("grant.approve", Some(&id), json!({ "minutes": 30 }), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let o = run.await.unwrap();
    let (code, said) = end(&o);
    assert_eq!(code, Some(0), "{o:?}");
    assert_eq!(
        (&said["say"], &said["folder"]["minutes_left"]),
        (&json!("lent"), &json!(30))
    );
    h.observe("kh folder's standard output", &o.stdout);
    h.observe("kh folder's standard error", &o.stderr);
    folder_is(w, "open").await;
    let place = said["folder"]["place"].as_str().unwrap().to_owned();
    let as_ai = |script: String| {
        Command::new("/bin/sh")
            .args(["-c", &script])
            .uid(NOBODY)
            .gid(NOBODY)
            .status()
            .unwrap()
            .success()
    };
    assert!(as_ai(format!(
        "cat {place}/notes >/dev/null && echo x > {place}/new && echo more >> {place}/notes"
    )));
    assert!(!as_ai(format!("cat {place}/.env 2>/dev/null")));

    let o = agent.folder(&["list"]).await.unwrap();
    assert_eq!(end(&o).1["folders"][0]["id"], json!(id));
    let o = agent.folder(&["done", &id]).await.unwrap();
    assert_eq!(end(&o), (Some(0), json!({ "say": "given_back" })), "{o:?}");
    assert!(!as_ai(format!("ls {place} 2>/dev/null")));
    assert_eq!(folder_is(w, "ended").await, id);
    // The AI hears that it gave the folder back as soon as it has no access, before the files change hands.
    assert_eq!(fs::metadata(folder.join("new")).unwrap().uid(), SAM);
    let why: String = sqlx::query_scalar("SELECT ended_why FROM folder_loans")
        .fetch_one(w.store.pool())
        .await
        .unwrap();
    assert_eq!(why, "given_back");
}

/// Keyholder and its broker behind TLS, with their CA.
async fn start() -> (World, String) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let broker = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = [&server, &broker].map(|l| l.local_addr().unwrap());
    let (origins, ca) = tls_fronts(&at).await;
    let doors = Doors {
        server,
        broker,
        origins: origins.try_into().unwrap(),
    };
    (world_behind(doors, axum::Router::new()).await, ca)
}

/// A key with this value, which no AI has. Returns its id.
async fn delivered_key(w: &mut World, value: &str) -> String {
    let lent = w
        .lend("db-password", "token", "bearer", "GET /**", value)
        .await;
    w.give_back(&lent).await;
    sqlx::query_scalar("SELECT id FROM keys WHERE name = 'db-password'")
        .fetch_one(w.store.pool())
        .await
        .unwrap()
}

/// The service's user, gone after the test. An own one, because the helper refuses one that anything else runs as, and in a
/// container that shares the machine's processes the same number is another user there.
struct SiteUser(String);

impl SiteUser {
    /// Its number, which no system gives to an account by itself.
    const UID: u32 = 58_231;

    fn new() -> Self {
        let name = format!("khsite{}", std::process::id());
        let run = |program: &str, args: &[&str]| {
            let o = Command::new(program).args(args).output();
            o.is_ok_and(|o| o.status.success())
        };
        let id = Self::UID.to_string();
        // Alpine has no `useradd`.
        let made = run("useradd", &["-U", "-M", "-u", &id, &name])
            || (run("addgroup", &["-g", &id, &name])
                && run("adduser", &["-D", "-H", "-u", &id, "-G", &name, &name]));
        assert!(made, "no account could be made");
        Self(name)
    }
}

impl Drop for SiteUser {
    fn drop(&mut self) {
        for program in ["userdel", "deluser"] {
            if Command::new(program).arg(&self.0).output().is_ok() {
                return;
            }
        }
    }
}

/// A stand-in for systemd, with one service. `scripts/test-deliver-systemd.sh` has the real one.
fn systemd(dir: &Path, user: &str) -> Systemd {
    for d in ["units", "cgroups", "app"] {
        fs::create_dir(dir.join(d)).unwrap();
    }
    let unit = dir.join("units/site.service");
    fs::write(&unit, "[Service]\n").unwrap();
    let show = format!(
        "Id=site.service\nLoadState=loaded\nNeedDaemonReload=no\nDynamicUser=no\nUser={user}\nFragmentPath={}\n\
         WorkingDirectory={}\nExecStart={{ path=/bin/sh ; argv[]=/bin/sh ; ignore_errors=no ; start_time=[n/a] ; pid=0 }}\n",
        unit.display(),
        dir.join("app").display()
    );
    fs::write(dir.join("show"), show).unwrap();
    let text = format!(
        "#!/bin/sh\ncase \"$1\" in --version) echo 'systemd 255';; show) exec cat {0}/show;; *) echo \"$@\" >>{0}/ran;; esac\n",
        dir.display()
    );
    let none = r#"#!/bin/sh
echo '{"type":"a(ss)","data":[]}'
"#;
    Systemd {
        systemctl: script(dir, "systemctl", &text).into(),
        busctl: script(dir, "busctl", none).into(),
        creds: None,
        dropins: dir.join("units"),
        units: vec![dir.join("units")],
        cgroups: dir.join("cgroups"),
        credstore: dir.join("store"),
    }
}

/// The one delivery, once it is in this state.
async fn delivery_is(w: &World, state: &str) -> String {
    for _ in 0..1200 {
        let id: Option<String> =
            sqlx::query_scalar("SELECT id FROM delivery_requests WHERE state = ?1 OR EXISTS (SELECT 1 FROM deliveries d WHERE d.request_id = delivery_requests.id AND d.state = ?1)")
                .bind(state)
                .fetch_optional(w.store.pool())
                .await
                .unwrap();
        if let Some(id) = id {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no delivery is {state}");
}

/// A value goes from the vault to a service, and the AI that asked hears only where the service finds it.
async fn deliver(
    w: &mut World,
    h: &mut Harness,
    agent: &Agent,
    place: &Place,
    file: &Path,
    value: &str,
) {
    let o = agent.deliver(&["list"]).await.unwrap();
    assert_eq!(end(&o).1["deliveries"][0]["id"], Value::Null, "{o:?}");
    // The address counts only while it is the one that the owner accepted.
    let broker = format!("https://{}", w.broker);
    let old = "https://old.example".to_owned();
    place.trust().with(|t| t.pin_broker(old)).unwrap();
    let o = agent.deliver(&["site-db", "--why", WHY]).await.unwrap();
    assert_eq!(end(&o).1["rule"], "broker_changed", "{o:?}");
    let pinned = || {
        place
            .trust()
            .with(|t| t.broker().map(str::to_owned))
            .unwrap()
    };
    let no = "no\n".to_owned();
    let (_, r) = at_console(place, no, |c, p| c.trust_broker(p)).await;
    r.unwrap_err();
    assert_eq!(pinned().unwrap(), "https://old.example");
    let yes = "yes\n".to_owned();
    let (shown, r) = at_console(place, yes, |c, p| c.trust_broker(p)).await;
    r.unwrap();
    assert!(shown.contains("https://old.example") && shown.contains(&broker));
    assert_eq!(pinned().unwrap(), broker);
    let mut run = agent.deliver(&["site-db", "--why", WHY]);
    let id = tokio::select! {
        id = delivery_is(w, "pending") => id,
        o = &mut run => panic!("it was refused: {:?}", o.unwrap()),
    };
    let (_, r) = w
        .owner
        .step_up("delivery.approve", Some(&id), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let o = run.await.unwrap();
    let (code, said) = end(&o);
    assert_eq!(code, Some(0), "{o:?}");
    assert_eq!(said["delivery"]["place"], json!(file));
    h.observe("kh deliver's standard output", &o.stdout);
    h.observe("kh deliver's standard error", &o.stderr);
    // The service's user has it, and nobody else but root.
    assert_eq!(fs::read_to_string(file).unwrap(), value);
    let m = fs::metadata(file).unwrap();
    assert_eq!((m.uid(), m.mode() & 0o777), (SiteUser::UID, 0o400));
    assert_eq!(
        fs::read_to_string(place.state.with_file_name("ran")).unwrap(),
        "try-restart --no-block -- site.service\n"
    );
    delivery_is(w, "written").await;
    let o = agent.deliver(&["list"]).await.unwrap();
    assert_eq!(end(&o).1["deliveries"][0]["id"], json!(id));
    let (shown, r) = at_console(place, String::new(), |c, p| c.delivery_list(p)).await;
    r.unwrap();
    assert!(
        shown.contains(&id) && shown.contains("site.service"),
        "{shown}"
    );
}

/// The owner changes the key, and the machine gets the new value in the old one's place, without the AI.
async fn deliver_again(w: &mut World, agent: &Agent, key: &str, file: &Path, value: &str) {
    let old = delivery_is(w, "written").await;
    let (_, r) = w
        .owner
        .step_up("key.replace_value", Some(key), json!({}), Some(value))
        .await
        .unwrap();
    let next = r.ok_json().unwrap()["next"].as_str().unwrap().to_owned();
    let new = delivery_is(w, "pending").await;
    let page = w.owner.browser.get(&next).await.unwrap().body;
    assert!(page.contains(&format!("data-deliveries=\"{new}\"")));
    assert_ne!(fs::read_to_string(file).unwrap(), value);
    let input = json!({ "deliveries": [new] });
    let (_, r) = w
        .owner
        .step_up("delivery.renew", Some(key), input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    for _ in 0..1200 {
        if delivery_is(w, "written").await == new && delivery_is(w, "removed").await == old {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fs::read_to_string(file).unwrap(), value);
    let o = agent.deliver(&["list"]).await.unwrap();
    assert_eq!(end(&o).1["deliveries"][0]["id"], json!(new));
}

/// The owner sees what changed in the folder, and lets recording go on after a loss, each with one signature.
async fn owner_looks(w: &mut World, place: &Place, in_file: &str) {
    let id = folder_is(w, "ended").await;
    let (_, r) = w
        .owner
        .step_up("activity.show", Some(&id), json!({}), None)
        .await
        .unwrap();
    let next = r.ok_json().unwrap()["next"].as_str().unwrap().to_owned();
    let page = w.owner.browser.get(&next).await.unwrap().body;
    // It is the owner's own file, and only their page shows it.
    for t in ["+more", "+x", "new, 2 bytes", in_file] {
        assert!(page.contains(t), "{t}: {page}");
    }
    assert!(!page.contains(".env"));
    let (shown, r) = at_console(place, String::new(), move |c, p| c.activity_show(p, &id)).await;
    r.unwrap();
    assert!(
        shown.contains("+more") && shown.contains(in_file),
        "{shown}"
    );

    let lost = place.recording().log.join("lost.json");
    fs::write(&lost, "{\"at\":123,\"how\":\"kernel\"}").unwrap();
    fs::set_permissions(&lost, Permissions::from_mode(0o600)).unwrap();
    let state = async |want: &str| {
        for _ in 0..1200 {
            let s: String = sqlx::query_scalar("SELECT state FROM host_recording")
                .fetch_one(w.store.pool())
                .await
                .unwrap();
            if s == want {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("recording never was {want}");
    };
    state("lost").await;
    let host = place.trust().with(|t| t.host().to_string()).unwrap();
    let (_, r) = w
        .owner
        .step_up("activity.gap_seen", Some(&host), json!({}), None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    state("on").await;
    assert!(!lost.exists());
}

fn end(o: &Output) -> (Option<i32>, Value) {
    let last = String::from_utf8_lossy(&o.stdout);
    let v = serde_json::from_str(last.trim()).unwrap_or(Value::Null);
    (o.status.code(), v)
}

/// The machine: its folder, its programs and how to reach them.
fn machine(dir: &Path, user: &str) -> (Place, Agent) {
    for name in ["kh", "kh-hostd-net", "kh-hostd"] {
        copy(&built(name), &dir.join(name));
    }
    fs::create_dir(dir.join("state")).unwrap();
    fs::set_permissions(dir.join("state"), Permissions::from_mode(0o700)).unwrap();
    let place = Place {
        state: dir.join("state"),
        run: dir.join("run"),
        socket: dir.join("run/agent.sock"),
        places: dir.join("places"),
        program: dir.join("kh-hostd"),
        net_program: dir.join("kh-hostd-net"),
        net_ids: Some((NOBODY - 1, NOBODY - 1)),
        systemd: Some(systemd(dir, user)),
        beside: Beside::allowed(),
    };
    let agent = Agent {
        kh: dir.join("kh"),
        socket: place.socket.clone(),
        login: Cgroups::new(),
    };
    (place, agent)
}

async fn enrol(w: &mut World, in_base64: &str, place: &Place) -> String {
    let (_, r) = w
        .owner
        .step_up("host.enrol", None, json!({ "name": "web" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let ca = place.state.join("ca.pem");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        in_base64
    );
    fs::write(&ca, pem).unwrap();

    let origin = w.server.clone();
    // A machine with nothing on it, but Keyholder's address is its own.
    let m = tempfile::tempdir().unwrap();
    fs::create_dir(m.path().join("proc")).unwrap();
    let far = Place {
        beside: Beside::at(m.path()),
        ..place.clone()
    };
    let refused = async |says: &str| {
        let (o, c) = (origin.clone(), ca.clone());
        let (_, r) = at_console(&far, String::new(), move |k, p| k.enrol(p, &o, Some(&c))).await;
        let e = r.unwrap_err().to_string();
        assert!(e.contains(says), "{e}");
    };
    refused("runs on this machine").await;
    // What Keyholder left there says it whatever its address is. A vault may be another one, so the owner is asked.
    let volume = m.path().join("var/lib/docker/volumes/left/_data");
    fs::create_dir_all(volume.join("raft")).unwrap();
    fs::write(volume.join("vault.db"), "").unwrap();
    refused("nothing was changed").await;
    fs::write(volume.join("keyholder.sqlite3"), "").unwrap();
    refused("volume left holds Keyholder").await;
    // Its CA is in no list, so it isn't found without the file.
    let o = origin.clone();
    let (_, r) = at_console(place, String::new(), move |k, p| k.enrol(p, &o, None)).await;
    assert!(r.unwrap_err().to_string().contains("--ca"));
    // A wrong code changes nothing.
    let (o, c) = (origin.clone(), ca.clone());
    let wrong = "0000-0000-0000-0000\nyes\n".to_owned();
    let (_, r) = at_console(place, wrong, move |k, p| k.enrol(p, &o, Some(&c))).await;
    r.unwrap_err();
    assert!(!place.trust().exists().unwrap());

    let typed = format!("{code}\nyes\n");
    let (shown, r) = at_console(place, typed, move |k, p| k.enrol(p, &origin, Some(&ca))).await;
    r.unwrap();
    let key = place.trust().with(|t| t.keys()[0].fingerprint()).unwrap();
    assert!(shown.contains(&key), "{shown}");
    place.trust().with(|t| t.host().to_string()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_root_command_goes_all_the_way_and_its_output_stays() {
    if !helper::root() {
        return;
    }
    let mut h = Harness::new();
    let printed = h.plant("a root command's output", Shape::Secret);
    let in_file = h.plant("a file in a lent folder", Shape::Secret);
    let in_secret = h.plant("a file that a lent folder leaves out", Shape::Secret);
    let (mut w, ca) = start().await;
    let value = h.plant("a value that is delivered", Shape::Secret);
    let key = delivered_key(&mut w, value.value()).await;
    let dir = safe_dir();
    let site = SiteUser::new();
    let (place, agent) = machine(dir.path(), &site.0);
    let host = enrol(&mut w, &ca, &place).await;

    let (_, r) = at_console(&place, String::new(), |c, p| c.account_add(p, "root")).await;
    r.unwrap_err();
    let cgroups = Cgroups::new();
    let runner = Runner {
        cgroups: cgroups.0.clone(),
        starter: dir.path().join("kh-hostd"),
    };
    let service = place.clone();
    std::thread::spawn(move || serve(&service, runner).unwrap());
    // A program of the AI's from before the first look counts as not recorded, so the AI comes after it.
    while !(place.socket.exists() && place.recording().boot.exists()) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Before the account is added at the console, it gets nowhere.
    let o = agent.sudo(&["job", "who=me"]).await.unwrap();
    assert_eq!(end(&o).1["rule"], "account_not_added", "{o:?}");
    let (_, r) = at_console(&place, String::new(), |c, p| c.account_add(p, "nobody")).await;
    r.unwrap();

    let text = format!(
        "#!/bin/sh\nid -u\necho {0}\necho {0} >&2\nexit 7\n",
        printed.value()
    );
    let job = script(dir.path(), "job", &text);
    let sams = tempfile::Builder::new()
        .prefix("kh-helper-test-")
        .tempdir_in("/srv")
        .unwrap();
    fs::write(sams.path().join("notes"), format!("{}\n", in_file.value())).unwrap();
    fs::write(sams.path().join(".env"), in_secret.value()).unwrap();
    for p in ["", "notes", ".env"] {
        chown(sams.path().join(p), Some(SAM), Some(SAM)).unwrap();
    }
    // Not beside the programs: in the Alpine container those are on an overlay, where the helper writes no value.
    let kept = tempfile::Builder::new()
        .prefix("kh-helper-test-")
        .tempdir_in("/srv")
        .unwrap();
    fs::set_permissions(kept.path(), Permissions::from_mode(0o755)).unwrap();
    let db = kept.path().join("db");
    let folders = json!({ sams.path().to_str().unwrap(): { "write": true, "max_minutes": 60 } });
    let rules = json!({
        "accounts": { "nobody": {
            "identity": w.identity, "deliveries": ["site-db"], "tasks": ["job"], "one_off": true, "folders": folders } },
        "tasks": { "job": { "title": "A job", "program": job, "args": ["{who}"],
            "inputs": { "who": { "type": "name" } }, "timeout_secs": 20 } },
        "alarms": [],
        "deliveries": { "site-db": { "key": key, "key_name": "db-password", "service": "site.service",
            "to": { "as": "file", "path": db, "reader": { "user": site.0 } },
            "restart": true } },
    });
    save_policy(&mut w, &host, &rules).await;
    // The owner signed it, but nobody has accepted it here.
    let o = agent.sudo(&["job", "who=me"]).await.unwrap();
    assert_eq!(end(&o).0, Some(120), "{o:?}");
    let no = "no\n".to_owned();
    at_console(&place, no, |c, p| c.policy_accept(p))
        .await
        .1
        .unwrap_err();
    // One for the broker's address and one for the rules.
    let yes = "yes\nyes\n".to_owned();
    let (shown, r) = at_console(&place, yes, |c, p| c.policy_accept(p)).await;
    r.unwrap();
    let broker = format!("https://{}", w.broker);
    assert!(shown.contains(&broker), "{shown}");
    assert!(
        shown.contains(&format!("+ tasks.job.program = \"{job}\"")),
        "{shown}"
    );
    assert!(
        shown.contains("+ accounts.nobody.one_off = true"),
        "{shown}"
    );

    // A task.
    let run = agent.sudo(&["job", "who=me"]);
    approve(&mut w).await;
    let o = run.await.unwrap();
    assert_eq!(
        end(&o),
        (Some(7), json!({ "say": "exited", "code": 7 })),
        "{o:?}"
    );
    h.observe("kh sudo's standard output", &o.stdout);
    h.observe("kh sudo's standard error", &o.stderr);

    // An exact command with a file.
    let mine = tempfile::tempdir().unwrap();
    fs::set_permissions(mine.path(), Permissions::from_mode(0o755)).unwrap();
    let conf = mine.path().join("app.conf");
    fs::write(&conf, "listen 80\n").unwrap();
    let target = dir.path().join("app.conf");
    let file = format!("conf={}", conf.display());
    let run = agent.sudo(&[
        "--once",
        "--file",
        &file,
        "--",
        "/usr/bin/install",
        "-m",
        "640",
        "{conf}",
        target.to_str().unwrap(),
    ]);
    let id = waiting(&w).await;
    // Too late: the helper has its own copy.
    fs::write(&conf, "listen 81\n").unwrap();
    assert_eq!(waiting(&w).await, id);
    approve(&mut w).await;
    let o = run.await.unwrap();
    assert_eq!(end(&o).0, Some(0), "{o:?}");
    assert_eq!(fs::read_to_string(&target).unwrap(), "listen 80\n");

    lend(&mut w, &mut h, &agent, sams.path()).await;
    // What was done with the files is with Keyholder, and what they held is on this machine.
    let used: Vec<(String, String, Option<String>)> = loop {
        let rows = sqlx::query_as(
            "SELECT action, path, account FROM activity_files WHERE identity_id IS NOT NULL ORDER BY id",
        )
        .fetch_all(w.store.pool())
        .await
        .unwrap();
        if !rows.is_empty() {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    for (action, path) in [("read", "notes"), ("created", "new")] {
        let row = (
            action.to_owned(),
            path.to_owned(),
            Some("nobody".to_owned()),
        );
        assert!(used.contains(&row), "{row:?}: {used:?}");
    }
    assert!(
        used.iter().all(|(.., account)| account.is_some()),
        "{used:?}"
    );

    deliver(&mut w, &mut h, &agent, &place, &db, value.value()).await;
    let changed = h.plant("the new value of a delivered key", Shape::Secret);
    deliver_again(&mut w, &agent, &key, &db, changed.value()).await;

    owner_looks(&mut w, &place, in_file.value()).await;

    // The task again, now that the owner has taken everything away: it applies at once, with no console.
    let none = json!({ "accounts": {}, "tasks": {}, "alarms": [] });
    save_policy(&mut w, &host, &none).await;
    let o = agent.sudo(&["job", "who=me"]).await.unwrap();
    assert_eq!(end(&o).0, Some(120), "{o:?}");

    // And the value goes with the rule. Keyholder hears of it.
    for _ in 0..1200 {
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM deliveries WHERE state <> 'removed'")
                .fetch_one(w.store.pool())
                .await
                .unwrap();
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!db.exists());
    h.observe_dir("what the helper keeps of deliveries", &place.deliveries())
        .unwrap();
    for e in w.store.events_after(0, 10_000).await.unwrap() {
        h.observe_str("event data", &e.record.data);
    }

    // The output is on this machine, for root only.
    let kept: Vec<PathBuf> = fs::read_dir(place.state.join("output"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let with = |p: &&PathBuf| fs::read_to_string(p).unwrap().contains(printed.value());
    let kept: Vec<&PathBuf> = kept.iter().filter(with).collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        fs::metadata(kept[0]).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(fs::read_to_string(kept[0]).unwrap().starts_with("0\n"));
    h.observe(
        "the machine's log of runs",
        &fs::read(place.state.join("runs.log")).unwrap(),
    );
    h.observe_dir("everything Keyholder keeps", w.data.path())
        .unwrap();
    let r = w.agent.get("/api/v1/status").await.unwrap();
    h.observe_str("the agent's status", &r.body);
    for (kind, n) in [("root.started", 2), ("root.ran", 2), ("root.approved", 2)] {
        let got: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = ?")
            .bind(kind)
            .fetch_one(w.store.pool())
            .await
            .unwrap();
        assert_eq!(got, n, "{kind}");
    }
    h.assert_clean();

    let token = fs::read_to_string(place.connect()).unwrap();
    let token = serde_json::from_str::<Value>(&token).unwrap()["token"].to_string();
    let token = token.trim_matches('"').to_owned();
    assert!(token.starts_with("khh_"));
    for p in fs::read_dir(w.data.path()).unwrap() {
        let bytes = fs::read(p.unwrap().path()).unwrap_or_default();
        assert!(!bytes.windows(token.len()).any(|b| b == token.as_bytes()));
    }
    at_console(&place, String::new(), |c, p| c.policy_drop(p))
        .await
        .1
        .unwrap();
    let s = place.trust().with(|t: &mut Trust| t.section()).unwrap();
    assert!(s.accounts.is_empty());
}
