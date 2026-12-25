//! What the helper's tests share.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout
)]

use kh_core::id::{HostId, PersonId};
use kh_core::root::{RunDoc, Section};
use kh_hostd::records::Approval;
use kh_hostd::trust::Signed;
use kh_proof::enrol::TrustedKey;
use kh_proof::passkey::Passkeys;
use kh_proof::terms::{Terms, challenge, terms_hash};
use kh_testkit::SoftKey;
use std::fmt::Write as _;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use tempfile::TempDir;
use url::Url;

pub const ORIGIN: &str = "https://keyholder.example";
/// Only ever written down. Still not 1001, which GitHub's machines run their own programs as.
pub const UID: u32 = 54_200;

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub fn host(n: u8) -> HostId {
    HostId::from_parts(1, [n; 10]).unwrap()
}

/// An owner's passkey, with what the helper knows of it.
pub struct Key {
    pub soft: SoftKey,
    pub known: TrustedKey,
}

impl Key {
    pub fn new(id: &str) -> Self {
        let origin = Url::parse(ORIGIN).unwrap();
        let p = Passkeys::new("keyholder.example", origin.clone());
        let mut soft = SoftKey::new(&origin);
        let (o, state) = p.start_registration(&[1; 16], "o", true, vec![]).unwrap();
        let r = soft.register(&serde_json::to_value(o).unwrap()).unwrap();
        let r = serde_json::from_value(r).unwrap();
        let (credential, _) = p.finish_registration(&r, &state, true).unwrap();
        let known = TrustedKey {
            id: id.to_owned(),
            person: PersonId::from_parts(1, [1; 10]).unwrap(),
            nickname: "Key".to_owned(),
            credential,
        };
        Self { soft, known }
    }

    /// Signs any terms, as a hacked Keyholder can get a tap to do.
    pub fn sign(&mut self, terms: &str) -> Signed {
        let nonce = [9; 32];
        let ch = challenge(&terms_hash(terms), &nonce);
        let p = Passkeys::new("keyholder.example", Url::parse(ORIGIN).unwrap());
        let creds = vec![self.known.credential.clone()];
        let (o, _) = p.start_bound(creds, true, ch).unwrap();
        let a = self.soft.assert(&serde_json::to_value(o).unwrap()).unwrap();
        Signed {
            passkey: self.known.id.clone(),
            terms: terms.to_owned(),
            nonce: hex(&nonce),
            assertion: a.to_string(),
        }
    }

    pub fn terms(&self, action: &'static str) -> Terms {
        Terms::new(action).with("person", self.known.person.to_string())
    }

    pub fn policy(&mut self, sections: &[&Section]) -> Signed {
        let mut t = self
            .terms("root.policy")
            .with("serial", sections[0].serial.to_string());
        for s in sections {
            t = t.with("section", format!("{} {}", s.host, hex(&s.hash())));
        }
        self.sign(&t.text())
    }

    pub fn approve(&mut self, doc: &RunDoc) -> Approval {
        let t = self.terms("root.approve").with("run", doc.text());
        approval(self.sign(&t.text()))
    }
}

pub fn approval(s: Signed) -> Approval {
    Approval {
        passkey: s.passkey,
        nonce: s.nonce,
        assertion: s.assertion,
    }
}

pub fn root() -> bool {
    let yes = rustix::process::geteuid().is_root();
    assert!(
        yes || std::env::var_os("KH_TEST_ROOT").is_none(),
        "KH_TEST_ROOT is set, but this isn't root"
    );
    // As the service does at its start.
    kh_core::quiet::no_dumps_of_its_own().unwrap();
    if !yes {
        println!("not run: this test needs root");
    }
    yes
}

/// A folder that only root can write to, all the way up.
pub fn safe_dir() -> TempDir {
    tempfile::Builder::new()
        .prefix("kh-helper-test-")
        .permissions(Permissions::from_mode(0o755))
        .tempdir_in("/var/lib")
        .unwrap()
}

pub fn script(dir: &Path, name: &str, text: &str) -> String {
    let p = dir.join(name);
    let made = dir.join(".new");
    fs::write(&made, text).unwrap();
    copy(&made, &p);
    p.to_str().unwrap().to_owned()
}

/// Copies a program in a process of its own. A test that starts a process at the wrong moment would otherwise hand it
/// this one's open file, and Linux doesn't run a program that is open for writing.
pub fn copy(from: &Path, to: &Path) {
    let done = std::process::Command::new("install")
        .args(["-m", "755"])
        .args([from, to])
        .status()
        .unwrap();
    assert!(done.success());
}

/// Where cgroup v2 is.
pub fn cgroup_mount() -> PathBuf {
    let mounts = fs::read_to_string("/proc/self/mounts").unwrap();
    mounts
        .lines()
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .find(|f| f[2] == "cgroup2")
        .map(|f| PathBuf::from(f[1]))
        .expect("these tests need cgroup v2")
}

/// A cgroup of the test's own.
pub struct Cgroups(pub PathBuf);

impl Cgroups {
    pub fn new() -> Self {
        let dir = cgroup_mount().join(format!("kh-test-{}", unique()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Cgroups {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

/// A name no other test uses. In a container the process id is the same each time, so the time is in it too.
fn unique() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!(
        "{}-{}-{}",
        std::process::id(),
        std::time::UNIX_EPOCH.elapsed().unwrap().as_micros(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}
