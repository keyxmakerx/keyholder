//! `kh get --to-file`: the value goes into a new file with mode 0600.
//!
//! The file is created before the value is asked for, with `O_EXCL`, so a path
//! that already exists (including a symbolic link, dangling or not) is refused
//! without spending a use. If the read then fails, the empty file is removed.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::Error;

/// A new, empty file that is removed again unless [`NewFile::keep`] is called.
#[derive(Debug)]
pub struct NewFile {
    path: PathBuf,
    file: Option<File>,
}

impl NewFile {
    /// Creates the file. It must not exist.
    ///
    /// # Errors
    /// [`Error::Usage`] when the path exists; [`Error::Io`] otherwise.
    pub fn create(path: &Path) -> Result<Self, Error> {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let file = o.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::Usage(format!(
                    "{} already exists; kh get only writes a new file",
                    path.display()
                ))
            } else {
                Error::io(format!("cannot create {}", path.display()), e)
            }
        })?;
        #[cfg(unix)]
        {
            // The umask can only remove bits, but make sure.
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::io(format!("cannot set the mode of {}", path.display()), e))?;
        }
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
        })
    }

    /// Writes the bytes, flushes them to disk and keeps the file.
    ///
    /// # Errors
    /// [`Error::Io`]; the file is removed.
    pub fn write_and_keep(mut self, bytes: &[u8]) -> Result<(), Error> {
        let Some(mut file) = self.file.take() else {
            return Err(Error::Usage("the file was already written".into()));
        };
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        match result {
            Ok(()) => {
                self.path = PathBuf::new();
                Ok(())
            }
            Err(e) => Err(Error::io(
                format!("cannot write {}", self.path.display()),
                e,
            )),
        }
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            drop(self.file.take());
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_0600_and_refuses_existing_paths() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v");
        NewFile::create(&p).unwrap().write_and_keep(b"x").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        assert!(matches!(NewFile::create(&p), Err(Error::Usage(_))));
    }

    #[test]
    fn removes_the_file_when_not_kept() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v");
        drop(NewFile::create(&p).unwrap());
        assert!(!p.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("target"), &link).unwrap();
        assert!(NewFile::create(&link).is_err());
        assert!(!dir.path().join("target").exists());
    }
}

/// What `kh get` was asked to do.
#[derive(Debug)]
pub struct GetArgs {
    /// The key, by id or name.
    pub key: String,
    /// A particular loan.
    pub loan: Option<kh_core::LoanId>,
    /// Why.
    pub why: String,
    /// The new file.
    pub to_file: PathBuf,
    /// Which field to write, for a key with several.
    pub field: Option<String>,
}

/// `kh get --to-file`: one use, written to a new 0600 file.
///
/// A key with one field is written as it is. With `--field`, that field is
/// written. A key with several fields and no `--field`, such as a login, is
/// written as a JSON object of its fields.
///
/// # Errors
/// Any check, refusal or failure. The file is removed on failure.
pub fn get(api: &crate::api::Api, args: &GetArgs) -> Result<(), Error> {
    get_to(api, args, &mut std::io::stderr())
}

/// [`get`], writing `kh`'s note to `notes`.
///
/// # Errors
/// Any check, refusal or failure. The file is removed on failure.
pub fn get_to(api: &crate::api::Api, args: &GetArgs, notes: &mut dyn Write) -> Result<(), Error> {
    use kh_core::text::TextField;
    crate::run::check_text(TextField::Reason, &args.why)?;
    crate::run::check_text(TextField::KeyRef, &args.key)?;
    let own = crate::selfhash::check(api)?;
    let file = NewFile::create(&args.to_file)?;
    let result = api.read(&crate::api::ReadBody {
        key: &args.key,
        loan: args.loan.map(|l| l.to_string()),
        reason: &args.why,
        client_sha256: Some(&own),
        argv: None,
    })?;
    let bytes = zeroize::Zeroizing::new(match &args.field {
        Some(f) => result
            .fields
            .get(f)
            .ok_or_else(|| {
                let names: Vec<String> = result
                    .fields
                    .keys()
                    .map(|k| crate::output::clean(k, 40))
                    .collect();
                Error::Usage(format!(
                    "the key has no field '{}'; it has {}. The use was spent; the file was not written",
                    crate::output::clean(f, 40),
                    names.join(", ")
                ))
            })?
            .expose()
            .as_bytes()
            .to_vec(),
        None if result.fields.len() == 1 => result
            .fields
            .values()
            .next()
            .map(|s| s.expose().as_bytes().to_vec())
            .unwrap_or_default(),
        None => {
            let map: std::collections::BTreeMap<&str, &str> = result
                .fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.expose()))
                .collect();
            serde_json::to_vec(&map).map_err(|_| Error::Usage("cannot encode the fields".into()))?
        }
    });
    file.write_and_keep(&bytes)?;
    crate::output::note_to(
        notes,
        &format!(
            "kh: wrote {} (mode 0600); use {} of loan {}, {} left",
            args.to_file.display(),
            result.use_.n,
            crate::output::clean(&result.loan.id, 40),
            result.loan.uses_left
        ),
    );
    Ok(())
}
