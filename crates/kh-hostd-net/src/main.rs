//! `kh-hostd-net`: started by `kh-hostd`, never by hand.

use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::process::ExitCode;

fn main() -> ExitCode {
    let run = || -> std::io::Result<()> {
        // Root's own file rights would defeat the split, so it doesn't even begin.
        if rustix::process::geteuid().is_root() {
            return Err(std::io::Error::other("this must not run as root"));
        }
        // It holds this machine's token for Keyholder.
        kh_core::quiet::no_dumps()?;
        let socket = std::io::stdin().as_fd().try_clone_to_owned()?;
        kh_hostd_net::serve(UnixStream::from(socket))
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("kh-hostd-net: {e}");
            ExitCode::FAILURE
        }
    }
}
