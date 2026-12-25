//! Scheduled Raft snapshots (spec 4.7, Backups).
//!
//! Taken with a dedicated snapshot token (`kh-snapshot`), never the lending or observer token.
//! Each snapshot is streamed to a temporary file (mode 0600, in a 0700 directory), checked to be a
//! gzip stream, then renamed to `snapshot-YYYYMMDDTHHMMSSZ.snap`. The newest `keep` are kept.
//!
//! A snapshot is encrypted by the vault's barrier, so it reads nothing without the unseal keys.
//! Still, keep the directory out of `/data` and out of anything that is not a backup target.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::{Method, header::HeaderValue};
use tokio::sync::{mpsc, watch};

use crate::client::VaultClient;
use crate::error::VaultError;
use crate::health::SealState;

const PREFIX: &str = "snapshot-";
const SUFFIX: &str = ".snap";
const PATH: &str = "sys/storage/raft/snapshot";
/// Longest a snapshot download may take.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(600);
/// Largest snapshot accepted: 8 GiB.
const MAX_SNAPSHOT: u64 = 8 << 30;

/// One snapshot on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFile {
    /// Its file name, which sorts by time.
    pub name: String,
    /// Its size in bytes.
    pub bytes: u64,
}

/// The snapshot directory and its retention.
#[derive(Debug)]
pub struct SnapshotStore {
    dir: PathBuf,
    keep: usize,
}

/// What one scheduled run did.
#[derive(Debug)]
pub struct SnapshotRun {
    /// The new snapshot, or why there is none.
    pub result: Result<SnapshotFile, VaultError>,
    /// Old snapshots removed by retention.
    pub pruned: Vec<String>,
}

impl SnapshotStore {
    /// Opens (and creates, mode 0700) the snapshot directory. `keep` is at least 1.
    ///
    /// # Errors
    /// [`VaultError::Config`] for `keep == 0`; I/O errors creating the directory.
    pub fn open(dir: impl Into<PathBuf>, keep: usize) -> Result<Self, VaultError> {
        if keep == 0 {
            return Err(VaultError::Config(
                "snapshot retention must keep at least one".into(),
            ));
        }
        let dir = dir.into();
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir)?;
        Ok(Self { dir, keep })
    }

    /// The snapshots on disk, newest first.
    ///
    /// # Errors
    /// I/O errors reading the directory.
    pub fn list(&self) -> Result<Vec<SnapshotFile>, VaultError> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name.starts_with(PREFIX) && name.ends_with(SUFFIX) {
                out.push(SnapshotFile {
                    name,
                    bytes: entry.metadata()?.len(),
                });
            }
        }
        out.sort_by(|a, b| b.name.cmp(&a.name));
        Ok(out)
    }

    /// Removes all but the newest `keep` snapshots and returns the names removed.
    ///
    /// # Errors
    /// I/O errors.
    pub fn prune(&self) -> Result<Vec<String>, VaultError> {
        let mut removed = Vec::new();
        for old in self.list()?.into_iter().skip(self.keep) {
            fs::remove_file(self.dir.join(&old.name))?;
            removed.push(old.name);
        }
        Ok(removed)
    }
}

impl VaultClient {
    /// Takes one Raft snapshot into `store`. Needs `kh-snapshot`. Does not prune.
    ///
    /// # Errors
    /// Any vault or transport error; [`VaultError::Response`] if the answer is not a gzip stream or
    /// is too large. A failed download leaves no file behind.
    pub async fn save_snapshot(&self, store: &SnapshotStore) -> Result<SnapshotFile, VaultError> {
        let name = format!("{PREFIX}{}{SUFFIX}", utc_stamp(SystemTime::now()));
        let final_path = store.dir.join(&name);
        if final_path.exists() {
            return Err(VaultError::Response {
                path: PATH.into(),
                what: "a snapshot with this time already exists",
            });
        }
        let tmp = store.dir.join(format!(".{name}.partial"));
        let result = self.download_snapshot(&tmp).await;
        let result = result.and_then(|bytes| {
            fs::hard_link(&tmp, &final_path)?;
            fs::remove_file(&tmp)?;
            sync_dir(&store.dir)?;
            Ok(SnapshotFile { name, bytes })
        });
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    async fn download_snapshot(&self, tmp: &Path) -> Result<u64, VaultError> {
        let transport = |kind| VaultError::Transport {
            path: PATH.into(),
            kind,
        };
        let mut token = HeaderValue::from_str(self.token_str())
            .map_err(|_| VaultError::Config("token is not a header value".into()))?;
        token.set_sensitive(true);
        let mut resp = self
            .http
            .request(Method::GET, self.url(PATH)?)
            .header("X-Vault-Token", token)
            .timeout(SNAPSHOT_TIMEOUT)
            .send()
            .await
            .map_err(|e| {
                transport(if e.is_timeout() {
                    "timed out"
                } else {
                    "request failed"
                })
            })?;
        if !resp.status().is_success() {
            let status = resp.status();
            let mut body = Vec::new();
            while let Some(c) = resp
                .chunk()
                .await
                .map_err(|_| transport("response was cut off"))?
            {
                if body.len() < 64 * 1024 {
                    body.extend_from_slice(&c);
                }
            }
            let answer = crate::client::Answer {
                status,
                body: zeroize::Zeroizing::new(body),
            };
            crate::client::ok(answer, PATH)?;
            return Err(transport("unexpected status"));
        }

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let mut file = opts.open(tmp)?;
        let mut total: u64 = 0;
        let mut head: Vec<u8> = Vec::with_capacity(2);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|_| transport("snapshot download was cut off"))?
        {
            let need = 2 - head.len();
            head.extend(chunk.iter().take(need));
            total += chunk.len() as u64;
            if total > MAX_SNAPSHOT {
                return Err(VaultError::Response {
                    path: PATH.into(),
                    what: "snapshot too large",
                });
            }
            file.write_all(&chunk)?;
        }
        file.sync_all()?;
        if head != [0x1f, 0x8b] {
            return Err(VaultError::Response {
                path: PATH.into(),
                what: "answer is not a snapshot",
            });
        }
        Ok(total)
    }

    /// One scheduled run: take a snapshot, then apply retention (only after a success, so a broken
    /// vault never deletes the last good snapshot).
    pub async fn snapshot_run(&self, store: &SnapshotStore) -> SnapshotRun {
        let result = self.save_snapshot(store).await;
        let pruned = if result.is_ok() {
            store.prune().unwrap_or_default()
        } else {
            Vec::new()
        };
        SnapshotRun { result, pruned }
    }
}

/// How long the vault must have been unsealed before a snapshot is taken. A vault that has just been unsealed is
/// still choosing its Raft leader and refuses snapshots for a moment.
pub const SETTLE: Duration = Duration::from_secs(30);

/// Takes a snapshot at start and then every `every`, and sends each run's outcome. A run that falls due while the
/// vault is not unsealed waits, and happens [`SETTLE`] after it is: whoever watches `seal` already reports a vault
/// that is away, so that is not sent as a failed run. Stops when the receiver or the sender of `seal` is dropped.
#[must_use]
pub fn schedule_snapshots(
    client: Arc<VaultClient>,
    store: SnapshotStore,
    every: Duration,
    seal: watch::Receiver<SealState>,
) -> mpsc::Receiver<SnapshotRun> {
    let store = Arc::new(store);
    schedule(every, seal, move || {
        let (client, store) = (client.clone(), store.clone());
        async move { client.snapshot_run(&store).await }
    })
}

/// [`schedule_snapshots`] over any way to take one.
fn schedule<F, Fut>(
    every: Duration,
    mut seal: watch::Receiver<SealState>,
    run: F,
) -> mpsc::Receiver<SnapshotRun>
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = SnapshotRun> + Send,
{
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                ready = settled(&mut seal) => if !ready { return },
                () = tx.closed() => return,
            }
            let done = run().await;
            // Sealed since the last poll of its state. Still due, so wait for it like any other sealed vault.
            if matches!(done.result, Err(VaultError::Sealed)) {
                continue;
            }
            if tx.send(done).await.is_err() {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = tx.closed() => return,
            }
        }
    });
    rx
}

/// Waits until the vault has been unsealed for [`SETTLE`]. `false` once nobody reports its state any more.
async fn settled(seal: &mut watch::Receiver<SealState>) -> bool {
    loop {
        if seal.wait_for(|s| *s == SealState::Unsealed).await.is_err() {
            return false;
        }
        match tokio::time::timeout(SETTLE, seal.wait_for(|s| *s != SealState::Unsealed)).await {
            Err(_) => return true,
            Ok(Err(_)) => return false,
            Ok(Ok(_)) => {}
        }
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    let _ = dir;
    Ok(())
}

/// `YYYYMMDDTHHMMSSZ` for a time, in UTC.
fn utc_stamp(t: SystemTime) -> String {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (era * 400 + yoe + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_sort_and_are_right() {
        assert_eq!(utc_stamp(UNIX_EPOCH), "19700101T000000Z");
        assert_eq!(
            utc_stamp(UNIX_EPOCH + Duration::from_secs(1_797_706_501)),
            "20261219T185501Z"
        );
        assert_eq!(
            utc_stamp(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "20000229T000000Z"
        );
    }

    #[test]
    fn retention_keeps_the_newest() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        assert!(SnapshotStore::open(dir.path().join("s"), 0).is_err());
        let store = SnapshotStore::open(dir.path().join("s"), 2)?;
        for n in ["20261201T000000Z", "20261203T000000Z", "20261202T000000Z"] {
            fs::write(dir.path().join(format!("s/snapshot-{n}.snap")), b"x")?;
        }
        fs::write(dir.path().join("s/unrelated.txt"), b"x")?;
        assert_eq!(store.prune()?, ["snapshot-20261201T000000Z.snap"]);
        let left: Vec<_> = store.list()?.into_iter().map(|s| s.name).collect();
        assert_eq!(
            left,
            [
                "snapshot-20261203T000000Z.snap",
                "snapshot-20261202T000000Z.snap"
            ]
        );
        assert!(dir.path().join("s/unrelated.txt").exists());
        Ok(())
    }

    const DAY: Duration = Duration::from_secs(86_400);

    /// A schedule whose runs answer with `answer(n)` for the n-th run, from 0.
    fn runs(
        seal: watch::Receiver<SealState>,
        answer: fn(u32) -> Result<(), VaultError>,
    ) -> mpsc::Receiver<SnapshotRun> {
        let n = std::sync::atomic::AtomicU32::new(0);
        schedule(DAY, seal, move || {
            let n = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let result = answer(n).map(|()| SnapshotFile {
                name: format!("run-{n}"),
                bytes: 1,
            });
            async move {
                SnapshotRun {
                    result,
                    pruned: Vec::new(),
                }
            }
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_vault_that_is_away_gives_no_run_until_it_is_unsealed() {
        for away in [
            SealState::Sealed,
            SealState::Unreachable,
            SealState::Uninitialized,
        ] {
            let (tx, seal) = watch::channel(away);
            let mut rx = runs(seal, |_| Ok(()));
            assert!(
                tokio::time::timeout(10 * DAY, rx.recv()).await.is_err(),
                "{away:?}"
            );
            tx.send_replace(SealState::Unsealed);
            let t0 = tokio::time::Instant::now();
            assert!(rx.recv().await.is_some_and(|r| r.result.is_ok()));
            assert!(t0.elapsed() < SETTLE + Duration::from_secs(1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_seal_between_two_runs_changes_nothing() {
        let (tx, seal) = watch::channel(SealState::Unsealed);
        let mut rx = runs(seal, |_| Ok(()));
        assert!(rx.recv().await.is_some());
        let t0 = tokio::time::Instant::now();
        tx.send_replace(SealState::Sealed);
        tokio::time::sleep(DAY / 2).await;
        tx.send_replace(SealState::Unsealed);
        assert!(rx.recv().await.is_some());
        assert!(t0.elapsed() >= DAY);
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_that_finds_the_vault_sealed_is_tried_again_and_not_sent() {
        let (_tx, seal) = watch::channel(SealState::Unsealed);
        let mut rx = runs(seal, |n| {
            if n == 0 {
                Err(VaultError::Sealed)
            } else {
                Ok(())
            }
        });
        let t0 = tokio::time::Instant::now();
        assert!(rx.recv().await.is_some_and(|r| r.result.is_ok()));
        assert!(t0.elapsed() < 3 * SETTLE);
    }

    #[tokio::test(start_paused = true)]
    async fn a_real_failure_is_sent() {
        let (_tx, seal) = watch::channel(SealState::Unsealed);
        let mut rx = runs(seal, |_| {
            Err(VaultError::Response {
                path: PATH.into(),
                what: "answer is not a snapshot",
            })
        });
        assert!(rx.recv().await.is_some_and(|r| r.result.is_err()));
    }

    #[tokio::test(start_paused = true)]
    async fn it_stops_with_the_seal_watcher() {
        let (tx, seal) = watch::channel(SealState::Sealed);
        let mut rx = runs(seal, |_| Ok(()));
        drop(tx);
        assert!(rx.recv().await.is_none());
    }
}
