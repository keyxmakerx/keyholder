//! The service itself: starts clean, listens for agents, and looks after things now and then.

use crate::account;
use crate::beside::Beside;
use crate::deliver::Systemd;
use crate::deliver::keeper::{Deliveries, REST};
use crate::folders::Folders;
use crate::folders::keeper::Keeper;
use crate::netproc::{NetProcess, Source};
use crate::recording::files::Files;
use crate::recording::{Places, Recorder};
use crate::records::Records;
use crate::run::Runner;
use crate::service::{Service, boot_secs, clear_inputs};
use crate::ssh::visits::{Visits, With};
use crate::trust::TrustFile;
use kh_core::id::FolderLoanId;
use kh_core::root::talk::SOCKET;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How often the policy is fetched, and Keyholder is told how things stand, when nothing happens. Keyholder counts on
/// it: see `REPORT_COUNTS_MS` in `kh_core::activity`.
const TICK: Duration = Duration::from_secs(60);
/// The least time between two such rounds.
const PAUSE: Duration = Duration::from_secs(5);
/// How long to wait before Keyholder is asked again for orders, once it didn't answer.
const ASK_AGAIN: Duration = Duration::from_secs(15);
/// How often the lent folders and the visits are looked after.
const FOLDERS: Duration = Duration::from_secs(1);
/// How many connections may be open at once, over all accounts.
const MOST: usize = 64;
/// The account of the network process.
pub const NET_ACCOUNT: &str = "kh-hostd-net";

/// Where things are on this machine.
#[derive(Debug, Clone)]
pub struct Place {
    /// What must survive a restart. Only root can open it.
    pub state: PathBuf,
    /// What is only true until the next boot. Only root can write to it.
    pub run: PathBuf,
    /// The socket for agents.
    pub socket: PathBuf,
    /// Where the accounts find the folders that are lent to them.
    pub places: PathBuf,
    /// The helper's own program, where any account may start it.
    pub program: PathBuf,
    /// The network process's program.
    pub net_program: PathBuf,
    /// Its uid and gid, or `None` to run it as the caller, which only a test without root does.
    pub net_ids: Option<(u32, u32)>,
    /// How services are looked at and get their values, or `None` where there is no systemd.
    pub systemd: Option<Systemd>,
    /// Where to look for Keyholder and its vault, which may not be on this machine.
    pub beside: Beside,
}

impl Place {
    /// Where an installed helper has them. The network process's program is beside this one.
    ///
    /// # Errors
    ///
    /// The network process's account is missing.
    pub fn installed() -> io::Result<Self> {
        let ids = account::numbers(NET_ACCOUNT).map_err(io::Error::other)?;
        let program = std::env::current_exe()?;
        Ok(Self {
            state: "/var/lib/kh-hostd".into(),
            run: "/run/kh-hostd".into(),
            socket: SOCKET.into(),
            places: "/run/keyholder".into(),
            net_program: program.with_file_name("kh-hostd-net"),
            program,
            net_ids: Some(ids),
            systemd: Systemd::installed().ok(),
            beside: Beside::here(),
        })
    }

    /// What this machine trusts.
    #[must_use]
    pub fn trust(&self) -> TrustFile {
        TrustFile::new(self.state.join("trust.json"))
    }

    /// The file with Keyholder's address and the machine's token.
    #[must_use]
    pub fn connect(&self) -> PathBuf {
        self.state.join("connect.json")
    }

    /// The way to the Keyholder that this machine was added to.
    #[must_use]
    pub fn net(&self) -> NetProcess {
        self.net_to(Source::File(self.connect()))
    }

    /// The way to a given Keyholder.
    #[must_use]
    pub fn net_to(&self, to: Source) -> NetProcess {
        NetProcess::new(self.net_program.clone(), self.net_ids, to)
    }

    /// Where the record of what the accounts do is.
    #[must_use]
    pub fn recording(&self) -> Places {
        Places {
            log: self.state.join("activity"),
            boot: self.run.join("recording.json"),
            probe: self.program.clone(),
        }
    }

    /// Where the lent folders are.
    #[must_use]
    pub fn folders(&self) -> Folders {
        Folders {
            records: self.state.join("folders"),
            places: self.places.clone(),
            // Without cgroup v2 the helper doesn't start.
            cgroups: crate::procs::cgroups().unwrap_or_else(|_| "/sys/fs/cgroup".into()),
        }
    }

    /// The machine's own SSH server.
    ///
    /// # Errors
    ///
    /// There is none.
    pub fn ssh(&self) -> Result<crate::ssh::server::Server, crate::ssh::Trouble> {
        crate::ssh::server::Server::installed(self.run.join("ssh"))
    }

    /// Where the visits' files are.
    #[must_use]
    pub fn visits(&self) -> PathBuf {
        self.state.join("visits")
    }

    /// Where the deliveries' files are.
    #[must_use]
    pub fn deliveries(&self) -> PathBuf {
        self.state.join("deliveries")
    }

    /// The delivered values, to look after.
    ///
    /// # Errors
    ///
    /// The records can't be read.
    pub fn take_deliveries(&self, files: Arc<Files>) -> io::Result<Deliveries> {
        Deliveries::start(self.deliveries(), self.systemd.clone(), files, boot_secs)
    }

    /// The record of what is done with the files in them.
    #[must_use]
    pub fn files(&self) -> Arc<Files> {
        Files::new(self.state.join("files"), self.places.clone())
    }

    /// The part of it about one loan.
    #[must_use]
    pub fn files_of(&self, loan: FolderLoanId) -> PathBuf {
        self.state.join("files").join(loan.to_string())
    }

    /// The machine's records.
    ///
    /// # Errors
    ///
    /// The folder can't be made, or isn't root's alone.
    pub fn records(&self) -> io::Result<Records> {
        Records::open(&self.state)
    }
}

/// The socket that any account may connect to. Who it is gets checked on each connection.
fn listen(at: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = at.parent() {
        DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    }
    match fs::remove_file(at) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let l = UnixListener::bind(at)?;
    fs::set_permissions(at, Permissions::from_mode(0o666))?;
    Ok(l)
}

/// Runs the service, with programs under `runner`. Only comes back if it can't.
///
/// # Errors
///
/// Something that it needs isn't there. Then nothing can be run as root through it.
pub fn serve(place: &Place, runner: Runner) -> io::Result<()> {
    // First of all, because an earlier helper may have left a folder open.
    let files = place.files();
    let keeper = Keeper::start(place.folders(), files.clone(), boot_secs)?;
    runner.clear()?;
    clear_inputs(Path::new("/run/kh-hostd/in"))?;
    // The door of an earlier helper's visits, before anything that may take time.
    let visits = Arc::new(Visits::start(
        place.visits(),
        &place.run.join("ssh"),
        place.ssh().ok(),
        runner.cgroups.clone(),
        boot_secs,
    )?);
    let deliveries = Arc::new(place.take_deliveries(files.clone())?);
    let records = place.records()?;
    records.recover()?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&place.run)?;
    let recorder = Recorder::start(
        place.recording(),
        place.trust(),
        files.clone(),
        runner.clone(),
        place.beside.clone(),
    )?;
    let watcher = recorder.clone();
    std::thread::Builder::new().spawn(move || watcher.watch())?;
    std::thread::Builder::new().spawn(move || files.run())?;
    let service = Arc::new(Service {
        net: place.net(),
        trust: place.trust(),
        records,
        recording: recorder.clone(),
        runner,
        keeper: Arc::new(keeper),
        deliveries,
        running: Mutex::new(()),
        busy: Mutex::new(BTreeMap::new()),
    });
    let folders = service.clone();
    std::thread::Builder::new().spawn(move || {
        loop {
            folders.keep_folders();
            std::thread::sleep(FOLDERS);
        }
    })?;
    look_after(&visits, &service)?;
    look_after_deliveries(&service)?;
    let ticker = service.clone();
    std::thread::Builder::new().spawn(move || {
        loop {
            let rest = ticker.tick();
            // News goes to Keyholder soon, but it can't keep this going without a pause.
            std::thread::sleep(PAUSE);
            if rest {
                recorder.wait(TICK.saturating_sub(PAUSE));
            }
        }
    })?;
    let asker = service.clone();
    std::thread::Builder::new().spawn(move || {
        loop {
            let answered = asker.follow_orders();
            // Keyholder keeps an order in its list until it has the answer, and that may fail.
            std::thread::sleep(if answered {
                Duration::from_secs(1)
            } else {
                ASK_AGAIN
            });
        }
    })?;
    let open = Arc::new(AtomicUsize::new(0));
    for s in listen(&place.socket)?.incoming() {
        let s = match s {
            Ok(s) => s,
            Err(e) => {
                // Such as too many open files. It passes, and spinning wouldn't help.
                eprintln!("kh-hostd: a connection could not be taken: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if open.fetch_add(1, Ordering::SeqCst) >= MOST {
            open.fetch_sub(1, Ordering::SeqCst);
            continue;
        }
        let (service, count) = (service.clone(), Count(open.clone()));
        let begun = std::thread::Builder::new().spawn(move || {
            service.serve(s);
            drop(count);
        });
        if let Err(e) = begun {
            eprintln!("kh-hostd: a request could not be taken: {e}");
        }
    }
    Ok(())
}

/// Looks after the delivered values, with a thread for each part so that none holds up another.
fn look_after_deliveries(service: &Arc<Service<NetProcess>>) -> io::Result<()> {
    let every = |part: fn(&Arc<Service<NetProcess>>)| {
        let service = service.clone();
        std::thread::Builder::new().spawn(move || {
            loop {
                part(&service);
                std::thread::sleep(REST);
            }
        })
    };
    every(|s| s.keep_deliveries())?;
    every(|s| s.deliveries.tell(&s.net))?;
    every(|s| {
        let again = match s.trust.exists() {
            Ok(true) => s.deliveries.follow(&s.net),
            _ => None,
        };
        let Some(again) = again else {
            std::thread::sleep(ASK_AGAIN);
            return;
        };
        for id in again {
            // It waits for the owner, so it can't hold up the others.
            let s = s.clone();
            let begun = std::thread::Builder::new().spawn(move || s.deliver_again(id));
            if let Err(e) = begun {
                eprintln!("kh-hostd: {id} can't be delivered again now: {e}");
            }
        }
    })?;
    Ok(())
}

/// Looks after the visits over SSH, with a thread for each part so that none holds up another.
fn look_after(visits: &Arc<Visits>, service: &Arc<Service<NetProcess>>) -> io::Result<()> {
    let every = |rest: Duration, part: fn(&Visits, With<'_>)| {
        let (visits, service) = (visits.clone(), service.clone());
        std::thread::Builder::new().spawn(move || {
            loop {
                part(&visits, with(&service));
                std::thread::sleep(rest);
            }
        })
    };
    every(FOLDERS, Visits::tick)?;
    every(FOLDERS, Visits::chores)?;
    every(FOLDERS, |v, w| {
        // Nobody can be let in before the machine is added.
        if !(matches!(w.trust.exists(), Ok(true)) && v.follow(w)) {
            std::thread::sleep(ASK_AGAIN);
        }
    })?;
    Ok(())
}

fn with(s: &Service<NetProcess>) -> With<'_> {
    With {
        net: &s.net,
        trust: &s.trust,
        recording: s.recording.as_ref(),
        records: &s.records,
    }
}

/// One open connection. Counted back even if its thread never began, or broke.
struct Count(Arc<AtomicUsize>);

impl Drop for Count {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
