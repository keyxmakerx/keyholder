//! `kh ssh key`: the AI's own key pair, for getting into other machines.
//!
//! The private key never leaves this machine. The system's OpenSSH makes it and later uses it, so `kh` never reads it.

use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use kh_core::root::SshKey;

use crate::Error;
use crate::api::Api;
use crate::config::config_dir;

/// The folder that holds the pair. It is made if it isn't there.
pub(crate) fn dir() -> Result<PathBuf, Error> {
    let dir = config_dir().ok_or_else(|| {
        Error::Config("no place for the key: HOME and XDG_CONFIG_HOME are not set".into())
    })?;
    make_private_dir(&dir).map_err(|e| Error::io(format!("cannot make {}", dir.display()), e))?;
    Ok(dir)
}

/// The private key's file, if there is one and only this account can read it.
pub(crate) fn pair(dir: &Path) -> Result<PathBuf, Error> {
    let path = dir.join("ssh_ed25519");
    if !path.exists() {
        return Err(Error::Config(
            "there is no key pair yet; run kh ssh key, and have the owner put the key in the machine's rules".into(),
        ));
    }
    public_half(&path)?;
    Ok(path)
}

/// Shows this AI's public key to Keyholder, and makes the pair first if there is none, or if `new` asks for another
/// one. Returns the key as it is in the file here, whatever Keyholder answers.
///
/// # Errors
/// OpenSSH isn't installed, the file isn't safe or can't be written, or Keyholder refused. A pair that was there is
/// still in use then.
pub fn key(api: &Api, new: bool) -> Result<SshKey, Error> {
    let dir = dir()?;
    let path = dir.join("ssh_ed25519");
    let there = path
        .try_exists()
        .map_err(|e| Error::io(format!("cannot look at {}", path.display()), e))?;
    if there && !new {
        let key = public_half(&path)?;
        api.set_ssh_key(&key)?;
        return Ok(key);
    }
    if !there {
        make(&path)?;
        let key = public_half(&path)?;
        api.set_ssh_key(&key)?;
        return Ok(key);
    }
    // The old pair stays until Keyholder has the new one.
    let next = dir.join("ssh_ed25519.new");
    remove(&next)?;
    make(&next)?;
    let key = public_half(&next)?;
    api.set_ssh_key(&key)?;
    std::fs::rename(&next, &path)
        .map_err(|e| Error::io(format!("cannot replace {}", path.display()), e))?;
    Ok(key)
}

pub(crate) fn make_private_dir(dir: &Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}

fn remove(path: &Path) -> Result<(), Error> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(Error::io(format!("cannot remove {}", path.display()), e))
        }
        _ => Ok(()),
    }
}

fn keygen(args: &[&str], path: &Path) -> Result<Vec<u8>, Error> {
    let out = Command::new("ssh-keygen")
        .args(args)
        .arg("-f")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::io("cannot run ssh-keygen; install OpenSSH's client", e))?;
    if !out.status.success() {
        return Err(Error::io(
            format!("ssh-keygen failed for {}", path.display()),
            io::Error::other(crate::output::clean(
                String::from_utf8_lossy(&out.stderr).trim(),
                300,
            )),
        ));
    }
    Ok(out.stdout)
}

fn make(path: &Path) -> Result<(), Error> {
    // No passphrase, since nobody is there to type one. No comment, since it would name the account and the machine.
    keygen(&["-q", "-t", "ed25519", "-N", "", "-C", ""], path)?;
    // The public half is read from the private one, so the file beside it could only go stale.
    let mut beside = path.as_os_str().to_owned();
    beside.push(".pub");
    remove(&PathBuf::from(beside))
}

fn public_half(path: &Path) -> Result<SshKey, Error> {
    let shown = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path)
            .map_err(|e| Error::io(format!("cannot look at the key {shown}"), e))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(Error::Config(format!(
                "the key {shown} can be read by other users; run kh ssh key --new to make another one"
            )));
        }
    }
    let line = keygen(&["-y", "-P", ""], path)?;
    std::str::from_utf8(&line)
        .ok()
        .and_then(SshKey::parse)
        .ok_or_else(|| Error::Config(format!("{shown} doesn't hold an Ed25519 key")))
}
