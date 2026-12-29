//! Whether Keyholder or its vault is on this very machine, where root is root over every key. Decision 0003.
//!
//! This is for a mistake in the setup, not for someone who hides one of them on purpose. It knows them by their usual
//! names and places, so it can miss one. Decision 0003 says which.

use crate::procs;
use kh_core::root::shown::shown;
use serde::Deserialize;
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Keyholder's own programs.
const KEYHOLDER: &[&str] = &["keyholder", "keyholder-broker", "keyholder-watcher"];
/// What makes `keyholder` only the receiver of the event log's outside copy, which belongs on another machine.
const RECEIVER: &str = "anchor-log";
/// The vault's program, by the names it comes with. The same one is also a client.
const VAULT: &[&str] = &["bao", "openbao", "vault"];
/// What the vault's images start, which starts the vault.
const VAULT_ENTRY: &str = "docker-entrypoint.sh";
/// Keyholder's database.
const DATABASE: &str = "keyholder.sqlite3";
/// Where someone may keep that outside a container.
const DATA: &[&str] = &[
    "data",
    "opt/keyholder",
    "opt/keyholder/data",
    "srv/keyholder",
    "srv/keyholder/data",
    "var/lib/keyholder",
];
/// Where Docker keeps its things, unless its settings say another place.
const DOCKER: &[&str] = &["var/lib/docker", "var/snap/docker/common/var-lib-docker"];
/// Where Podman keeps those of root.
const PODMAN: &str = "var/lib/containers/storage";

/// Which of the two something belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whose {
    /// Keyholder. It is never right beside the helper.
    Keyholder,
    /// A vault. It may be another one than Keyholder's, which only the owner knows.
    Vault,
}

/// One thing that was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sign {
    /// What it belongs to.
    pub of: Whose,
    /// What it is and where, in words that can be shown.
    pub what: String,
}

impl fmt::Display for Sign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)
    }
}

/// What the owner can do about these signs.
#[must_use]
pub fn advice(signs: &[Sign]) -> &'static str {
    if signs.iter().any(|s| s.of == Whose::Keyholder) {
        "Root here is root over Keyholder, so nothing may start here. Use another machine for the AI: sudo ./install.sh \
         --remove takes the helper off this one. If this is only left from an old Keyholder, it counts until you remove \
         it, such as with docker rm or docker volume rm. That deletes what is in it"
    } else {
        "Root here is root over that vault, so nothing may start here. If it is Keyholder's, use another machine for the \
         AI. If it is another vault, run: sudo kh-hostd trust other-vault"
    }
}

/// All signs in one line, with what to do.
#[must_use]
pub fn line(signs: &[Sign]) -> String {
    let all: Vec<&str> = signs.iter().map(|s| s.what.as_str()).collect();
    format!("{}. {}", all.join("; "), advice(signs))
}

/// The sign that Keyholder's address belongs to this machine.
#[must_use]
pub fn address() -> Sign {
    Sign {
        of: Whose::Keyholder,
        what: "Keyholder runs on this machine, or is reached through it: its address is one of this machine's own"
            .to_owned(),
    }
}

/// How far to look.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    /// Only what runs. This is quick.
    Running,
    /// Also stopped containers and what lies on the disk.
    All,
}

/// The machine to look at.
#[derive(Debug, Clone)]
pub struct Beside {
    /// `None` to find nothing.
    root: Option<PathBuf>,
}

/// The name in a path, also of a program whose file was replaced since it started.
fn name(path: &str) -> &str {
    let path = path.strip_suffix(" (deleted)").unwrap_or(path);
    path.rsplit('/').next().unwrap_or(path)
}

/// One of the names looked for, from what the kernel keeps of it: its first 15 characters. Any other stays as it is.
fn whole_name(kept: &str) -> &str {
    let mut all = KEYHOLDER.iter().chain(VAULT);
    let is = |n: &&&str| **n == kept || (kept.len() == 15 && n.starts_with(kept));
    all.find(is).copied().unwrap_or(kept)
}

/// Whose a program is, by its file and its arguments without its own name.
fn of_program(file: &str, args: &[String]) -> Option<Whose> {
    let first = args.first().map(String::as_str);
    let file = name(file);
    if KEYHOLDER.contains(&file) {
        return (first != Some(RECEIVER)).then_some(Whose::Keyholder);
    }
    (VAULT.contains(&file) && first == Some("server")).then_some(Whose::Vault)
}

/// Whose a container is, by its image and the whole command that it starts.
fn of_container(image: &str, command: &[String]) -> Option<Whose> {
    // Without the digest and the tag. A port has a slash after it.
    let image = image.split('@').next().unwrap_or(image);
    let image = name(image).split(':').next().unwrap_or(image);
    // Something small may start it, such as `tini -- bao server`.
    let direct = (0..command.len()).find_map(|i| of_program(&command[i], &command[i + 1..]));
    direct.or_else(|| {
        let (entry, args) = command.split_first()?;
        let serves = name(entry) == VAULT_ENTRY && args.first().is_some_and(|a| a == "server");
        (serves && VAULT.contains(&image)).then_some(Whose::Vault)
    })
}

/// A file or folder that needn't be there.
fn maybe<T>(r: io::Result<T>, at: &Path) -> io::Result<Option<T>> {
    match r {
        Ok(t) => Ok(Some(t)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Ok(None),
        Err(e) => Err(io::Error::new(e.kind(), format!("{}: {e}", at.display()))),
    }
}

fn inside(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let Some(all) = maybe(fs::read_dir(dir), dir)? else {
        return Ok(Vec::new());
    };
    all.map(|e| Ok(e?.path())).collect()
}

fn json<T: for<'a> Deserialize<'a>>(file: &Path) -> io::Result<Option<T>> {
    let Some(text) = maybe(fs::read(file), file)? else {
        return Ok(None);
    };
    serde_json::from_slice(&text)
        .map(Some)
        .map_err(|e| io::Error::other(format!("{}: {e}", file.display())))
}

fn last(path: &Path) -> String {
    let n = path.file_name().unwrap_or_default();
    n.to_string_lossy().into_owned()
}

#[derive(Deserialize)]
struct DockerSettings {
    #[serde(rename = "data-root")]
    data_root: Option<PathBuf>,
}

#[derive(Deserialize)]
struct DockerContainer {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Path", default)]
    path: String,
    #[serde(rename = "Args", default)]
    args: Option<Vec<String>>,
    #[serde(rename = "Config")]
    config: Option<DockerConfig>,
}

#[derive(Deserialize)]
struct DockerConfig {
    #[serde(rename = "Image", default)]
    image: String,
}

#[derive(Deserialize)]
struct PodmanContainer {
    id: String,
    #[serde(default)]
    names: Option<Vec<String>>,
    /// JSON in a string.
    #[serde(default)]
    metadata: String,
}

#[derive(Deserialize, Default)]
struct PodmanMetadata {
    #[serde(rename = "image-name", default)]
    image: String,
}

#[derive(Deserialize)]
struct PodmanConfig {
    process: Option<PodmanProcess>,
}

#[derive(Deserialize)]
struct PodmanProcess {
    #[serde(default)]
    args: Option<Vec<String>>,
}

impl Beside {
    /// This machine.
    #[must_use]
    pub fn here() -> Self {
        Self::at("/")
    }

    /// The machine whose files are in this folder. Only a test has another one than `/`.
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: Some(root.into()),
        }
    }

    /// Finds nothing, whatever is there. Only for a test that has Keyholder beside the helper.
    #[must_use]
    pub const fn allowed() -> Self {
        Self { root: None }
    }

    /// Whether Keyholder may be here. Only in a test.
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        self.root.is_none()
    }

    /// Looks for Keyholder and a vault. What belongs to `ais`, the uids of the AIs' accounts, doesn't count: an AI could
    /// otherwise turn the helper off with a program of that name.
    ///
    /// # Errors
    ///
    /// Something can't be read. The caller must treat that as if they were here.
    pub fn look(&self, ais: &[u32], depth: Depth) -> io::Result<Vec<Sign>> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let mut out = running(&root.join("proc"), ais)?;
        if depth == Depth::All {
            docker(root, &mut out)?;
            podman(&root.join(PODMAN), &mut out)?;
            for dir in DATA {
                let file = root.join(dir).join(DATABASE);
                let Some(f) = maybe(fs::metadata(&file), &file)? else {
                    continue;
                };
                if !ais.contains(&f.uid()) {
                    let what = format!(
                        "Keyholder's database is here: {}",
                        shown(&file.to_string_lossy())
                    );
                    out.push(Sign {
                        of: Whose::Keyholder,
                        what,
                    });
                }
            }
        }
        Ok(out)
    }
}

/// The programs that run, also those in containers: from here, the kernel shows them all.
fn running(proc: &Path, ais: &[u32]) -> io::Result<Vec<Sign>> {
    let mut out = Vec::new();
    for e in fs::read_dir(proc)? {
        let Some(pid) = e?.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let file = match fs::read_link(proc.join(format!("{pid}/exe"))) {
            Ok(f) => f.to_string_lossy().into_owned(),
            // It has ended, or it is a part of the kernel.
            Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(3) => continue,
            // Something keeps even root from this one's file, but not from its name.
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                let Some(status) = procs::read_in(proc, pid, "status")? else {
                    continue;
                };
                whole_name(procs::field(&status, "Name:")).to_owned()
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("process {pid}: {e}"))),
        };
        // Most are neither, and need no second look.
        if !KEYHOLDER.contains(&name(&file)) && !VAULT.contains(&name(&file)) {
            continue;
        }
        let (Some(status), Some(line)) = (
            procs::read_in(proc, pid, "status")?,
            procs::read_in(proc, pid, "cmdline")?,
        ) else {
            continue;
        };
        let uids = procs::numbers(&status, "Uid:");
        if uids.iter().any(|u| ais.contains(u)) {
            continue;
        }
        let args: Vec<String> = line.split('\0').skip(1).map(str::to_owned).collect();
        if let Some(of) = of_program(&file, &args) {
            let uid = uids.first().map_or("?".to_owned(), u32::to_string);
            let what = format!(
                "{} runs here: process {pid} of the user number {uid}",
                shown(&file)
            );
            out.push(Sign { of, what });
        }
    }
    Ok(out)
}

fn container(of: Whose, with: &str, name: &str) -> Sign {
    let whose = match of {
        Whose::Keyholder => "Keyholder",
        Whose::Vault => "a vault",
    };
    let name = shown(name.trim_start_matches('/'));
    Sign {
        of,
        what: format!("there is a {with} container of {whose} here, running or not: {name}"),
    }
}

fn docker(root: &Path, out: &mut Vec<Sign>) -> io::Result<()> {
    let settings: Option<DockerSettings> = json(&root.join("etc/docker/daemon.json"))?;
    let mut places: Vec<PathBuf> = DOCKER.iter().map(|d| root.join(d)).collect();
    if let Some(set) = settings.and_then(|s| s.data_root) {
        let set = root.join(set.strip_prefix("/").unwrap_or(&set));
        if !places.contains(&set) {
            places.push(set);
        }
    }
    // With user namespaces, it keeps all that in a folder named after the first uid and gid.
    for p in places.clone() {
        places.extend(inside(&p)?.into_iter().filter(|p| {
            let n = last(p);
            let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            n.split_once('.')
                .is_some_and(|(u, g)| number(u) && number(g))
        }));
    }
    for p in places {
        for dir in inside(&p.join("containers"))? {
            let Some(c) = json::<DockerContainer>(&dir.join("config.v2.json"))? else {
                continue;
            };
            let image = c.config.map(|c| c.image).unwrap_or_default();
            let command: Vec<String> = [c.path]
                .into_iter()
                .chain(c.args.unwrap_or_default())
                .collect();
            if let Some(of) = of_container(&image, &command) {
                out.push(container(of, "Docker", &c.name));
            }
        }
        volumes(&p.join("volumes"), "Docker", out)?;
    }
    Ok(())
}

fn podman(at: &Path, out: &mut Vec<Sign>) -> io::Result<()> {
    // Named after how it keeps its disks, such as `overlay-containers`.
    let dirs = inside(at)?.into_iter();
    for dir in dirs.filter(|d| last(d).ends_with("-containers")) {
        let all: Vec<PodmanContainer> = json(&dir.join("containers.json"))?.unwrap_or_default();
        for c in all {
            // Not there before its first start.
            let config: Option<PodmanConfig> = json(&dir.join(&c.id).join("userdata/config.json"))?;
            let args = config.and_then(|c| c.process).and_then(|p| p.args);
            let more: PodmanMetadata = serde_json::from_str(&c.metadata).unwrap_or_default();
            if let Some(of) = of_container(&more.image, &args.unwrap_or_default()) {
                let name = c.names.unwrap_or_default().into_iter().next();
                out.push(container(of, "Podman", &name.unwrap_or(c.id)));
            }
        }
    }
    volumes(&at.join("volumes"), "Podman", out)
}

/// The volumes that hold Keyholder's database or a vault's.
fn volumes(at: &Path, with: &str, out: &mut Vec<Sign>) -> io::Result<()> {
    for dir in inside(at)? {
        let data = dir.join("_data");
        let has = |file: &str| {
            let file = data.join(file);
            maybe(fs::symlink_metadata(&file), &file).map(|f| f.is_some())
        };
        let (of, whose) = if has(DATABASE)? {
            (Whose::Keyholder, "Keyholder's database")
        } else if has("vault.db")? && has("raft")? {
            (Whose::Vault, "a vault's data")
        } else {
            continue;
        };
        let what = format!("the {with} volume {} holds {whose}", shown(&last(&dir)));
        out.push(Sign { of, what });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    /// A machine in a folder.
    struct Machine(TempDir);

    impl Machine {
        fn new() -> Self {
            let m = Self(tempfile::tempdir().unwrap());
            m.runs(1, "/usr/lib/systemd/systemd", &["/sbin/init"], 0);
            // A part of the kernel has no file.
            fs::create_dir_all(m.0.path().join("proc/2")).unwrap();
            m
        }

        fn file(&self, at: &str, text: &str) {
            let at = self.0.path().join(at);
            fs::create_dir_all(at.parent().unwrap()).unwrap();
            fs::write(at, text).unwrap();
        }

        fn runs(&self, pid: u32, file: &str, line: &[&str], uid: u32) {
            let status = format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n");
            self.file(&format!("proc/{pid}/status"), &status);
            let line: String = line.iter().map(|a| format!("{a}\0")).collect();
            self.file(&format!("proc/{pid}/cmdline"), &line);
            symlink(file, self.0.path().join(format!("proc/{pid}/exe"))).unwrap();
        }

        fn docker(&self, at: &str, image: &str, command: &[&str]) {
            let c = serde_json::json!({ "Name": "/one", "Path": command[0], "Args": command[1..],
                "State": { "Running": false }, "Config": { "Image": image } });
            self.file(
                &format!("{at}/containers/abc/config.v2.json"),
                &c.to_string(),
            );
        }

        fn look(&self, depth: Depth) -> Vec<(Whose, String)> {
            let all = Beside::at(self.0.path()).look(&[1001], depth).unwrap();
            all.into_iter().map(|s| (s.of, s.what)).collect()
        }

        /// Whose the only sign is, and that it names this.
        fn only(&self, depth: Depth, has: &str) -> Whose {
            let all = self.look(depth);
            let [(of, what)] = &all[..] else {
                panic!("{all:?}");
            };
            assert!(what.contains(has), "{what}");
            *of
        }
    }

    use Depth::{All, Running};
    use Whose::{Keyholder, Vault};

    #[test]
    fn a_running_keyholder_or_vault_is_found_also_in_a_container() {
        for (file, line, of) in [
            ("/usr/local/bin/keyholder", &["keyholder"][..], Keyholder),
            ("/usr/local/bin/keyholder-broker", &["x"], Keyholder),
            ("/usr/local/bin/keyholder-watcher", &["x"], Keyholder),
            ("/keyholder (deleted)", &["keyholder"], Keyholder),
            ("/bin/bao", &["bao", "server", "-config=x"], Vault),
            ("/usr/bin/vault", &["vault", "server"], Vault),
        ] {
            let m = Machine::new();
            m.runs(77, file, line, 65532);
            assert_eq!(m.only(Running, "process 77 of the user number 65532"), of);
        }
    }

    #[test]
    fn clients_and_the_receiver_of_the_log_are_not_taken_for_them() {
        let m = Machine::new();
        m.runs(3, "/usr/bin/vault", &["vault", "kv", "get", "server"], 0);
        m.runs(4, "/usr/bin/bao", &["bao", "agent"], 0);
        m.runs(5, "/usr/bin/bao", &["bao"], 0);
        m.runs(6, "/bin/sleep", &["keyholder", "server"], 0);
        m.runs(7, "/bin/keyholder", &["keyholder", RECEIVER, "x"], 0);
        m.docker("var/lib/docker", "x", &["/bin/keyholder", RECEIVER]);
        assert_eq!(m.look(All), []);
    }

    #[test]
    fn an_ai_cannot_turn_the_helper_off_with_a_name() {
        let m = Machine::new();
        m.runs(9, "/home/ai/keyholder", &["keyholder"], 1001);
        m.runs(10, "/home/ai/vault", &["vault", "server"], 1001);
        assert_eq!(m.look(All), []);
        m.runs(11, "/home/sam/keyholder", &["keyholder"], 1002);
        assert_eq!(m.only(Running, "/home/sam/keyholder"), Keyholder);
    }

    #[test]
    fn a_stopped_container_is_found_only_by_the_whole_look() {
        let bao = "reg.example:5000/openbao/openbao:2.7.3@sha256:ab";
        for (image, command, of) in [
            ("x", &["/usr/local/bin/keyholder"][..], Keyholder),
            ("x", &["/sbin/tini", "--", "/k/keyholder"], Keyholder),
            (bao, &["bao", "server", "-config=x"], Vault),
            (bao, &["docker-entrypoint.sh", "server"], Vault),
        ] {
            for at in ["var/lib/docker", "var/lib/docker/100000.100000"] {
                let m = Machine::new();
                m.docker(at, image, command);
                assert_eq!(m.look(Running), []);
                assert_eq!(m.only(All, "Docker container"), of);
            }
            let m = Machine::new();
            let dir = "var/lib/containers/storage/overlay-containers";
            let more = serde_json::json!({ "image-name": image }).to_string();
            let all = serde_json::json!([{ "id": "abc", "names": ["one"], "metadata": more },
                { "id": "never-started" }]);
            m.file(&format!("{dir}/containers.json"), &all.to_string());
            let config = serde_json::json!({ "process": { "args": command } });
            m.file(
                &format!("{dir}/abc/userdata/config.json"),
                &config.to_string(),
            );
            assert_eq!(m.only(All, "Podman container"), of);
        }
        let m = Machine::new();
        m.docker("var/lib/docker", "db", &["docker-entrypoint.sh", "server"]);
        assert_eq!(m.look(All), []);
    }

    #[test]
    fn what_they_left_on_the_disk_is_found() {
        let m = Machine::new();
        m.file("etc/docker/daemon.json", "{\"data-root\":\"/big/docker\"}");
        m.file("big/docker/volumes/k_kh-data/_data/keyholder.sqlite3", "");
        m.file("big/docker/volumes/other/_data/x", "");
        m.file("big/docker/volumes/metadata.db", "");
        assert_eq!(m.look(Running), []);
        assert_eq!(m.only(All, "k_kh-data"), Keyholder);

        let m = Machine::new();
        m.file("var/lib/docker/volumes/v/_data/vault.db", "");
        assert_eq!(m.look(All), []);
        m.file("var/lib/docker/volumes/v/_data/raft/raft.db", "");
        assert_eq!(m.only(All, "volume v "), Vault);

        let m = Machine::new();
        m.file("var/lib/keyholder/keyholder.sqlite3", "");
        assert_eq!(m.only(All, "var/lib/keyholder"), Keyholder);
    }

    #[test]
    fn what_cannot_be_read_is_an_error() {
        let m = tempfile::tempdir().unwrap();
        Beside::at(m.path()).look(&[], Running).unwrap_err();
        assert_eq!(Beside::allowed().look(&[], All).unwrap(), []);
        let m = Machine::new();
        m.file("var/lib/docker/containers/abc/config.v2.json", "{");
        let e = Beside::at(m.0.path()).look(&[], All).unwrap_err();
        assert!(e.to_string().contains("config.v2.json"), "{e}");
    }

    #[test]
    fn a_cut_name_is_still_known() {
        assert_eq!(whole_name("keyholder"), "keyholder");
        assert_eq!(whole_name("keyholder-broke"), "keyholder-broker");
        assert_eq!(whole_name("keyholder-watch"), "keyholder-watcher");
        assert_eq!(whole_name("keyholder-proxy"), "keyholder-proxy");
    }

    /// The real `/proc`, with a program that only has the name.
    #[test]
    fn a_real_process_is_found_by_its_file() {
        // Without root, other accounts' processes can't be looked at.
        if !rustix::process::geteuid().is_root() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let program = dir.path().join("keyholder");
        fs::copy("/bin/sleep", &program).unwrap();
        let mut p = std::process::Command::new(&program)
            .arg("60")
            .spawn()
            .unwrap();
        let pid = format!("process {} ", p.id());
        let mut found = false;
        for _ in 0..100 {
            let all = Beside::here().look(&[], Running).unwrap();
            found = all.iter().any(|s| s.what.contains(&pid));
            if found {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        p.kill().unwrap();
        p.wait().unwrap();
        assert!(found);
    }
}
