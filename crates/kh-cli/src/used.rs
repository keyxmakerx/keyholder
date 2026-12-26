//! `kh used`: what an access was used for, in the AI's own few words, and the polite question for it.
//!
//! The question goes to standard error once an access is over. Nothing depends on an answer.

use kh_core::text::{TextField, validate};
use serde::Deserialize;
use serde_json::Value;

use crate::Error;
use crate::output;
use crate::secretlike::looks_secret;

/// Whether this is the id of something that can be over: a loan, a folder, a visit or a root run.
fn is_access(id: &str) -> bool {
    use kh_core::id::{FolderLoanId, RootRunId, SshVisitId};
    kh_core::LoanId::parse(id).is_ok()
        || FolderLoanId::parse(id).is_ok()
        || SshVisitId::parse(id).is_ok()
        || RootRunId::parse(id).is_ok()
}

/// Checks an answer before anything is sent.
///
/// # Errors
/// The id or a point is out of form, or a point looks like it holds a secret.
pub fn check(id: &str, points: &[String]) -> Result<(), Error> {
    if !is_access(id) {
        return Err(Error::Usage(format!(
            "'{}' isn't the id of a loan (l_…), folder (g_…), visit (s_…) or root run (x_…)",
            output::clean(id, 60)
        )));
    }
    for p in points {
        validate(TextField::Point, p).map_err(|e| Error::Usage(e.to_string()))?;
        if let Some(why) = looks_secret(p) {
            return Err(Error::Usage(format!(
                "a point looks like it holds a secret ({why}); say what you did without the value"
            )));
        }
    }
    Ok(())
}

/// The question itself.
fn question(id: &str) -> String {
    format!(
        "kh: If you don't mind, please say in 1 to 3 very short points what you used it for: \
         kh used {id} 'point' 'point'"
    )
}

/// Asks about one access that has just ended.
pub fn ask(id: &str) {
    if is_access(id) {
        output::note(&question(id));
    }
}

#[derive(Deserialize)]
struct Unsaid {
    id: String,
    kind: String,
    name: String,
}

/// Asks about what ended by itself, from the answer of `GET /api/v1/status`. An older Keyholder names nothing there.
pub fn ask_all(status: &Value) {
    let unsaid: Vec<Unsaid> = status
        .get("say_what_for")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    // A few are enough: this is a question, not a list of work.
    for u in unsaid.iter().filter(|u| is_access(&u.id)).take(3) {
        let what = match u.kind.as_str() {
            "key" => "the key",
            "folder" => "the folder",
            "visit" => "the visit to",
            _ => "the root run of",
        };
        output::note(&format!(
            "kh: {what} {} is over.",
            output::clean(&u.name, 80)
        ));
        output::note(&question(&u.id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOAN: &str = "l_01jfz3q8w2k7m4n6p8r0s2t4va";

    #[test]
    fn short_points_about_an_access_pass() {
        let ok = |id: &str, p: &str| check(id, &[p.to_owned()]).is_ok();
        assert!(ok(LOAN, "Pushed release tag v0.4.1"));
        assert!(ok(&LOAN.replace("l_", "x_"), "Restarted nginx"));
        assert!(!ok(&LOAN.replace("l_", "r_"), "Restarted nginx"));
        assert!(!ok("l_../status", "Restarted nginx"));
        assert!(!ok(LOAN, "ok"));
        assert!(!ok(LOAN, "two\nlines"));
        assert!(!ok(LOAN, &"a word ".repeat(12)));
        assert!(!ok(LOAN, "Logged in with password=hunter2hunter2"));
    }
}
