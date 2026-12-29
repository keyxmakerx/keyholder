//! `kh-hostd`: the root helper.

use kh_hostd::console::Console;
use kh_hostd::daemon::{self, Place};
use kh_hostd::run::Runner;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
kh-hostd: runs what the owner approved as root, for an AI that has no root itself

Run these as root, at this machine:

  kh-hostd enrol https://<your Keyholder> [--ca <file>]
  kh-hostd account add|remove <name>
  kh-hostd group add|remove <name>      groups that count as root, beside the built-in ones
  kh-hostd policy show|accept|drop
  kh-hostd trust accept                 accept a new passkey
  kh-hostd trust ca [--ca <file>]       after Keyholder's certificate authority changed
  kh-hostd trust broker                 after Keyholder's broker moved
  kh-hostd trust other-vault            the vault on this machine isn't the one that Keyholder uses
  kh-hostd folder list
  kh-hostd folder end <id>|all          take back what is lent, also without Keyholder
  kh-hostd folder close                 the same until the service runs again; the service does it when it stops
  kh-hostd activity show <folder id>    what changed in a lent folder; Keyholder shows the id with the folder
  kh-hostd ssh setup                    set the SSH server up for the accounts that an AI may visit
  kh-hostd ssh release <account>        let an account go that an AI may no longer visit, after a look at its keys
  kh-hostd ssh remove                   the same for all of them
  kh-hostd ssh list
  kh-hostd ssh end <id>|all             end a visit and all that runs in it, also without Keyholder
  kh-hostd ssh close                    the same for all; the service does it when it stops
  kh-hostd delivery list
  kh-hostd delivery end <id>|all        remove a value that was delivered to a service, also without Keyholder
  kh-hostd delivery close               remove what a crash left half written; the service does it when it stops
  kh-hostd recording resume             after records were lost, and you have looked
  kh-hostd doctor
  kh-hostd serve                        the service itself";

fn run(args: &[&str]) -> Result<ExitCode, Box<dyn std::error::Error>> {
    if let [] | ["help" | "--help" | "-h"] = args {
        writeln!(io::stdout(), "{USAGE}")?;
        return Ok(ExitCode::SUCCESS);
    }
    if let ["--version" | "-V"] = args {
        writeln!(io::stdout(), "kh-hostd {}", env!("CARGO_PKG_VERSION"))?;
        return Ok(ExitCode::SUCCESS);
    }
    if !rustix::process::geteuid().is_root() {
        return Err("this needs root".into());
    }
    // Nothing that is made here is for anyone else, whatever the shell says.
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let place = Place::installed()?;
    if let ["serve"] = args {
        daemon::serve(&place, Runner::here()?)?;
        return Ok(ExitCode::FAILURE);
    }
    let mut c = Console {
        from: &mut io::stdin().lock(),
        to: &mut io::stdout().lock(),
    };
    match args {
        ["enrol", origin] => c.enrol(&place, origin, None)?,
        ["enrol", origin, "--ca", ca] => c.enrol(&place, origin, Some(Path::new(ca)))?,
        ["account", "add", name] => c.account_add(&place, name)?,
        ["account", "remove", name] => c.account_remove(&place, name)?,
        ["group", "add", name] => c.group(&place, name, true)?,
        ["group", "remove", name] => c.group(&place, name, false)?,
        ["policy", "show"] => c.policy_show(&place)?,
        ["policy", "accept"] => c.policy_accept(&place)?,
        ["policy", "drop"] => c.policy_drop(&place)?,
        ["trust", "accept"] => c.trust_accept(&place)?,
        ["trust", "broker"] => c.trust_broker(&place)?,
        ["trust", "other-vault"] => c.trust_other_vault(&place)?,
        ["trust", "ca"] => c.trust_ca(&place, None)?,
        ["trust", "ca", "--ca", ca] => c.trust_ca(&place, Some(Path::new(ca)))?,
        ["folder", "list"] => c.folder_list(&place)?,
        ["folder", "end", which] => c.folder_end(&place, which)?,
        ["folder", "close"] => c.folder_close(&place)?,
        ["activity", "show", loan] => c.activity_show(&place, loan)?,
        ["ssh", "setup"] => c.ssh_setup(&place)?,
        ["ssh", "list"] => c.ssh_list(&place)?,
        ["ssh", "end", which] => c.ssh_end(&place, which)?,
        ["ssh", "close"] => c.ssh_close(&place)?,
        ["ssh", "release", account] => c.ssh_release(&place.ssh()?, Some(account))?,
        ["ssh", "remove"] => c.ssh_release(&place.ssh()?, None)?,
        ["delivery", "list"] => c.delivery_list(&place)?,
        ["delivery", "end", which] => c.delivery_end(&place, which)?,
        ["delivery", "close"] => c.delivery_close(&place)?,
        ["recording", "resume"] => c.recording_resume(&place)?,
        ["doctor"] => {
            if !c.doctor(&place)? {
                return Ok(ExitCode::FAILURE);
            }
        }
        _ => {
            eprintln!("{USAGE}");
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|a| a == kh_hostd::start::WORD) {
        return kh_hostd::start::main(args.skip(1));
    }
    if args.peek().is_some_and(|a| a == kh_hostd::start::TEST) {
        return kh_hostd::start::test(args.skip(1));
    }
    // Started as nobody, only to see what the kernel does with x32 programs.
    if args
        .peek()
        .is_some_and(|a| a == kh_hostd::recording::x32::WORD)
    {
        return kh_hostd::recording::x32::main();
    }
    // Started as an AI's account, only to see whether that is recorded.
    if args.peek().is_some_and(|a| a == kh_hostd::recording::PROBE) {
        return ExitCode::SUCCESS;
    }
    // Not for the starts above: those become another program or end at once.
    if let Err(e) = kh_core::quiet::no_dumps_of_its_own() {
        eprintln!("kh-hostd: crash dumps can't be turned off: {e}");
        return ExitCode::FAILURE;
    }
    let Ok(args) = args.map(|a| a.into_string()).collect::<Result<Vec<_>, _>>() else {
        eprintln!("kh-hostd: an argument isn't plain text");
        return ExitCode::from(2);
    };
    match run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("kh-hostd: {e}");
            ExitCode::FAILURE
        }
    }
}
