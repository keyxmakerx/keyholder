//! The connected service with its key, in one file that only this user can read.

use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use kh_core::watch::wire::Connect;
use zeroize::Zeroizing;

const NAME: &str = "service.json";

/// Where the connection is kept.
#[derive(Debug, Clone)]
pub struct Keep {
    dir: PathBuf,
}

impl Keep {
    /// Keeps it in `dir`.
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(NAME)
    }

    /// The connection, if there is one. A file that can't be read back counts as none, and the server tells the owner.
    ///
    /// # Errors
    ///
    /// The file is there and can't be opened.
    pub fn load(&self) -> std::io::Result<Option<Connect>> {
        let text = match std::fs::read(self.path()) {
            Ok(t) => Zeroizing::new(t),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let read = serde_json::from_slice(&text).ok();
        if read.is_none() {
            tracing::error!("the file with the connected service is damaged");
        }
        Ok(read)
    }

    /// Keeps a connection in place of the one before.
    ///
    /// # Errors
    ///
    /// It can't be written. The one before stays.
    pub fn store(&self, c: &Connect) -> std::io::Result<()> {
        let new = self.dir.join(format!("{NAME}.new"));
        remove(&new)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)?;
        let mut text = Zeroizing::new(Vec::with_capacity(8192));
        serde_json::to_writer(&mut *text, c)?;
        f.write_all(&text)?;
        f.sync_all()?;
        std::fs::rename(&new, self.path())?;
        std::fs::File::open(&self.dir)?.sync_all()
    }

    /// Deletes the connection and its key.
    ///
    /// # Errors
    ///
    /// It is still there.
    pub fn forget(&self) -> std::io::Result<()> {
        remove(&self.dir.join(format!("{NAME}.new")))?;
        remove(&self.path())
    }
}

fn remove(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
