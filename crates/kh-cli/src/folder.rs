//! `kh folder`: ask this machine's helper to open a folder to this account for some time.
//!
//! As with `kh sudo`, this only asks. The owner approves, and the helper opens the folder and closes it again.

use crate::Error;
use crate::output;
use crate::sudo::{DECLINED, ENDED, EXPIRED, FAILED, REFUSED, follow};
use kh_core::id::FolderLoanId;
use kh_core::root::folder::MAX_INCLUDED;
use kh_core::root::talk::{Ask, LentFolder, SOCKET, Say, What};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// What was asked for on the command line.
#[derive(Debug)]
pub struct Asked<'a> {
    /// The folder.
    pub path: &'a str,
    /// Whether to write to it.
    pub write: bool,
    /// For how long.
    pub secs: u32,
    /// Files in it that look like secrets and are needed.
    pub include: &'a [String],
    /// Why, for the owner.
    pub why: &'a str,
}

fn about(what: What) -> Ask {
    Ask {
        reason: String::new(),
        what,
        files: BTreeMap::new(),
    }
}

/// Builds the request for a folder.
///
/// # Errors
/// Something in it is out of form. Nothing was sent.
pub fn ask(a: &Asked<'_>) -> Result<Ask, Error> {
    let path = match a.path.trim_end_matches('/') {
        p if p.starts_with('/') => p,
        _ => {
            return Err(Error::Usage(
                "give the folder's whole path, such as /srv/projects/site".to_owned(),
            ));
        }
    };
    if a.include.len() > MAX_INCLUDED {
        return Err(Error::Usage(format!(
            "at most {MAX_INCLUDED} files can be named with --include"
        )));
    }
    // Relative to the folder, whichever way it was typed.
    let include = a.include.iter().map(|i| {
        let i = i
            .strip_prefix(path)
            .and_then(|r| r.strip_prefix('/'))
            .unwrap_or(i);
        i.trim_start_matches("./").trim_end_matches('/').to_owned()
    });
    let mut asked = about(What::Folder {
        path: path.to_owned(),
        write: a.write,
        minutes: a.secs.div_ceil(60),
        include: include.collect(),
    });
    asked.reason = a.why.to_owned();
    Ok(asked)
}

/// Asks for this account's folders.
#[must_use]
pub fn list() -> Ask {
    about(What::FolderList)
}

/// Gives one back.
///
/// # Errors
/// It isn't the id of a folder loan.
pub fn done(id: &str) -> Result<Ask, Error> {
    let id = FolderLoanId::parse(id).map_err(|_| {
        Error::Usage(format!(
            "'{}' isn't a folder loan, which looks like g_…",
            output::clean(id, 60)
        ))
    })?;
    Ok(about(What::FolderDone { id }))
}

/// Sends it and tells each step. What a program needs goes to standard output: the place of a folder that is open now,
/// or one line for each folder. Returns 0, or one of the codes of `kh sudo`.
pub fn run(ask: &Ask, socket: Option<PathBuf>, json: bool) -> i32 {
    let end = follow(ask, &socket.unwrap_or_else(|| SOCKET.into()), |say| {
        if !json {
            output::note(&format!("kh: {}", words(say)));
        }
    });
    if json {
        output::json(&serde_json::to_value(&end).unwrap_or_default());
        return exit_code(&end);
    }
    match &end {
        Say::Lent { folder } => {
            output::note(&format!("kh: {}", words(&end)));
            output::line(&output::clean(&folder.place, 500));
        }
        Say::Folders { folders } if !folders.is_empty() => {
            for f in folders {
                output::line(&row(f));
            }
        }
        _ => output::note(&format!("kh: {}", words(&end))),
    }
    exit_code(&end)
}

fn row(f: &LentFolder) -> String {
    format!(
        "{}  {}  {}, {} min left{}  {}",
        f.id,
        output::clean(&f.path, 500),
        how(f),
        f.minutes_left,
        if f.closed { ", closed for now" } else { "" },
        output::clean(&f.place, 500)
    )
}

const fn how(f: &LentFolder) -> &'static str {
    if f.write {
        "read and write"
    } else {
        "read only"
    }
}

fn words(say: &Say) -> String {
    match say {
        Say::Received => "the root helper has the request".to_owned(),
        Say::FolderWaiting { id } => format!("{id} is waiting for the owner's approval"),
        Say::Starting => "approved, and opening the folder".to_owned(),
        Say::EndsAll => {
            "the helper can't pause this account's programs here, so closing the folder ends all of them, this one too"
                .to_owned()
        }
        Say::Lent { folder } => format!(
            "open, {}, for {} minutes. Files that look like secrets are left out. Give it back with: kh folder done \
             {}. It is at:",
            how(folder),
            folder.minutes_left,
            folder.id
        ),
        Say::Folders { .. } => "no folder is lent to this account".to_owned(),
        Say::GivenBack => "given back".to_owned(),
        Say::Refused { rule, message } => format!(
            "refused ({}): {}",
            output::clean(rule, 40),
            output::clean(message, 500)
        ),
        Say::Declined => "the owner declined".to_owned(),
        Say::Expired => "nobody approved it in time".to_owned(),
        Say::Failed { started: true, .. } => {
            "the root helper went away while it opened the folder. See: kh folder list".to_owned()
        }
        Say::Failed { part, message, .. } => format!(
            "{} ({})",
            output::clean(message, 500),
            output::clean(part, 40)
        ),
        _ => "the root helper's answer makes no sense".to_owned(),
    }
}

const fn exit_code(end: &Say) -> i32 {
    match end {
        Say::Lent { .. } | Say::Folders { .. } | Say::GivenBack => 0,
        Say::Refused { .. } => REFUSED,
        Say::Declined => DECLINED,
        Say::Expired => EXPIRED,
        Say::Failed { started: false, .. } => FAILED,
        _ => ENDED,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn asked(path: &str, secs: u32, include: &[&str]) -> Result<What, Error> {
        let include: Vec<String> = include.iter().map(ToString::to_string).collect();
        ask(&Asked {
            path,
            write: true,
            secs,
            include: &include,
            why: "to test it",
        })
        .map(|a| a.what)
    }

    #[test]
    fn requests_are_built_from_the_command_line() {
        let what = asked("/srv/site/", 61, &["/srv/site/.env", "./a/b.pem", "c.key"]).unwrap();
        let What::Folder {
            path,
            minutes,
            include,
            ..
        } = what
        else {
            panic!("{what:?}")
        };
        assert_eq!((path.as_str(), minutes), ("/srv/site", 2));
        assert_eq!(
            include.into_iter().collect::<Vec<_>>(),
            [".env", "a/b.pem", "c.key"]
        );
        asked("site", 60, &[]).unwrap_err();
        asked("/", 60, &[]).unwrap_err();
        asked("/srv/site", 60, &["x"; MAX_INCLUDED + 1]).unwrap_err();
        done("l_1").unwrap_err();
    }

    #[test]
    fn every_end_is_told_apart() {
        let failed = |started| Say::Failed {
            part: "helper".to_owned(),
            message: String::new(),
            started,
        };
        let refused = Say::Refused {
            rule: "folder_not_listed".to_owned(),
            message: "no".to_owned(),
        };
        let ends = [
            (Say::GivenBack, 0),
            (refused, REFUSED),
            (Say::Declined, DECLINED),
            (Say::Expired, EXPIRED),
            (failed(false), FAILED),
            (failed(true), ENDED),
            // Only an answer about a folder is one.
            (Say::Exited { code: 0 }, ENDED),
        ];
        for (say, code) in ends {
            assert_eq!(exit_code(&say), code, "{say:?}");
        }
    }
}
