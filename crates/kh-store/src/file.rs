//! Whether the database file is still where it was opened.

use rustix::fs::{Mode, OFlags};
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// The database file, and the two that SQLite keeps beside it for as long as a connection is open. The pool never closes
/// its last one while Keyholder runs, so all three stay the same.
#[derive(Debug)]
pub(crate) struct OpenFiles {
    main: OpenFile,
    beside: OnceLock<Vec<OpenFile>>,
}

impl OpenFiles {
    pub(crate) fn of(path: &Path) -> io::Result<Self> {
        Ok(Self {
            main: OpenFile::of(path)?,
            beside: OnceLock::new(),
        })
    }

    /// Looks for the write-ahead log and its index, which are there once the database was read.
    pub(crate) fn add_beside(&self) -> io::Result<()> {
        // SQLite follows a link to the database and puts them beside the real file.
        let real = std::fs::canonicalize(&self.main.path)?;
        let mut found = Vec::new();
        for end in ["-wal", "-shm"] {
            let mut name = real.clone().into_os_string();
            name.push(end);
            match OpenFile::of(Path::new(&name)) {
                Ok(f) => found.push(f),
                // A file system without shared memory has neither.
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        let _ = self.beside.set(found);
        Ok(())
    }

    /// Whether each path still leads to the file it led to. If that can't be told, it doesn't.
    pub(crate) fn are_in_place(&self) -> bool {
        self.main.is_in_place()
            && self
                .beside
                .get()
                .is_none_or(|b| b.iter().all(OpenFile::is_in_place))
    }
}

/// A file that was opened, and where.
#[derive(Debug)]
struct OpenFile {
    path: PathBuf,
    /// Held open, so that its inode number can't go to another file. Only a reference (`O_PATH`): closing any other kind
    /// of handle would drop SQLite's own locks on the file.
    handle: OwnedFd,
}

impl OpenFile {
    fn of(path: &Path) -> io::Result<Self> {
        let handle = rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
        Ok(Self {
            path: std::path::absolute(path)?,
            handle,
        })
    }

    fn is_in_place(&self) -> bool {
        match (
            rustix::fs::fstat(&self.handle),
            rustix::fs::stat(&self.path),
        ) {
            (Ok(a), Ok(b)) => (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino),
            _ => false,
        }
    }
}
