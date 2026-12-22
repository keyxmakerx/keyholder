//! "Show what changed": the difference between a lent folder at the first look and at the last. Decision 0005.
//!
//! It is put together from what [`super::files`] left on the disk. The names and the contents are the AI's, so nothing
//! here may take long or grow without a limit.

use super::files::{Content, Found};
use crate::records;
use kh_core::activity::{Answer, Change, MAX_CHANGE_PROGRAMS, MAX_CHANGES, MAX_CHANGES_BYTES};
use rustix::fs::OFlags;
use similar::TextDiff;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind};
use std::path::Path;
use std::time::{Duration, Instant};

/// Room in the answer for what is around the files.
const FRAME_BYTES: usize = 32 * 1024;
/// The most bytes of lines for one file in an answer to Keyholder.
const FILE_BYTES: usize = 128 * 1024;
/// How long all the comparing may take.
const TIME: Duration = Duration::from_secs(5);
/// How long it may take for one file. After that the difference is right but longer than it has to be.
const FILE_TIME: Duration = Duration::from_millis(200);

/// One path over the whole loan.
struct Net {
    was: Option<Content>,
    now: Option<Content>,
    programs: Vec<String>,
    unexplained: bool,
}

/// How much may be told.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    files: usize,
    bytes: usize,
    file_bytes: usize,
    time: Duration,
}

impl Limits {
    /// What Keyholder takes.
    const SENT: Self = Self {
        files: MAX_CHANGES,
        bytes: MAX_CHANGES_BYTES - FRAME_BYTES,
        file_bytes: FILE_BYTES,
        time: TIME,
    };
    /// At the console, everything that is there.
    pub const CONSOLE: Self = Self {
        files: usize::MAX,
        bytes: usize::MAX,
        file_bytes: usize::MAX,
        time: Duration::MAX,
    };
}

/// Every path that a look found different, or `None` if nothing is kept of the loan.
fn read(dir: &Path) -> io::Result<Option<BTreeMap<String, Net>>> {
    if !dir.try_exists()? {
        return Ok(None);
    }
    let mut all: BTreeMap<String, Net> = BTreeMap::new();
    let f = match records::open(&dir.join("changes"), OFlags::RDONLY) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Some(all)),
        f => f?,
    };
    for line in BufReader::new(f).split(b'\n') {
        // The last line may be half written, now or since a crash.
        let Ok(f) = serde_json::from_slice::<Found>(&line?) else {
            continue;
        };
        let n = all.entry(f.path).or_insert_with(|| Net {
            was: f.was,
            now: None,
            programs: Vec::new(),
            unexplained: false,
        });
        n.now = f.now;
        match f.program {
            Some(p) if n.programs.contains(&p) => {}
            Some(p) if n.programs.len() < MAX_CHANGE_PROGRAMS => n.programs.push(p),
            Some(_) => {}
            None => n.unexplained = true,
        }
    }
    Ok(Some(all))
}

/// The text of one side: empty if there was no file, and `None` if none is kept.
fn text(dir: &Path, c: Option<&Content>) -> io::Result<Option<String>> {
    let Some(c) = c else {
        return Ok(Some(String::new()));
    };
    let (true, Some(sum)) = (c.copy, &c.sha256) else {
        return Ok(None);
    };
    match fs::read(dir.join("copies").join(sum)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        b => Ok(String::from_utf8(b?).ok()),
    }
}

/// The lines that differ, with a few around them.
fn compare(was: &str, now: &str) -> String {
    TextDiff::configure()
        .timeout(FILE_TIME)
        .diff_lines(was, now)
        .unified_diff()
        .context_radius(3)
        .to_string()
}

/// Cuts after a whole line. Returns whether something is gone.
fn cut(t: &mut String, most: usize) -> bool {
    if t.len() <= most {
        return false;
    }
    let end = t.as_bytes()[..most]
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |i| i + 1);
    t.truncate(end);
    true
}

fn change(dir: &Path, path: String, n: Net, l: Limits, late: bool) -> io::Result<Change> {
    let sum = |c: &Option<Content>| c.as_ref().map(|c| (c.size, c.sha256.clone()));
    let same = match (sum(&n.was), sum(&n.now)) {
        (None, None) => true,
        (Some((a, Some(x))), Some((b, Some(y)))) => a == b && x == y,
        _ => false,
    };
    let sides = if same {
        (None, None)
    } else {
        (text(dir, n.was.as_ref())?, text(dir, n.now.as_ref())?)
    };
    let (mut lines, mut gone) = (None, false);
    if let (Some(a), Some(b)) = sides {
        if late {
            (lines, gone) = (Some(String::new()), true);
        } else {
            let mut t = compare(&a, &b);
            gone = cut(&mut t, l.file_bytes);
            lines = Some(t);
        }
    }
    Ok(Change {
        path,
        was: n.was.map(|c| c.size),
        now: n.now.map(|c| c.size),
        programs: n.programs,
        unexplained: n.unexplained,
        same,
        lines,
        cut: gone,
    })
}

/// What changed, by path, and how many more files did. `None` if nothing is kept of the loan.
///
/// # Errors
///
/// It can't be read.
pub fn changes(dir: &Path, l: Limits) -> io::Result<Option<(Vec<Change>, u32)>> {
    let Some(all) = read(dir)? else {
        return Ok(None);
    };
    let begun = Instant::now();
    let (mut files, mut more, mut left) = (Vec::new(), 0_u32, l.bytes);
    for (path, n) in all {
        if files.len() >= l.files {
            more = more.saturating_add(1);
            continue;
        }
        let mut c = change(dir, path, n, l, begun.elapsed() > l.time)?;
        let mut size = serde_json::to_string(&c)?.len();
        if size > left && c.lines.is_some() {
            // Its name may still fit.
            (c.lines, c.cut) = (Some(String::new()), true);
            size = serde_json::to_string(&c)?.len();
        }
        // The comma counts too.
        if size >= left {
            more = more.saturating_add(1);
            continue;
        }
        left -= size + 1;
        files.push(c);
    }
    Ok(Some((files, more)))
}

/// The same as Keyholder gets it.
pub(super) fn answer(dir: &Path) -> io::Result<Answer> {
    let Some((mut files, mut more)) = changes(dir, Limits::SENT)? else {
        return Ok(Answer::Nothing {});
    };
    // A name that is too long would make Keyholder refuse all of it.
    let before = files.len();
    files.retain(Change::fits);
    more = more.saturating_add(u32::try_from(before - files.len()).unwrap_or(u32::MAX));
    Ok(Answer::Changes { files, more })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::program::hex;
    use kh_core::activity::FileAction;
    use kh_core::id::FolderLoanId;
    use sha2::{Digest, Sha256};
    use std::io::Write as _;
    use std::path::PathBuf;

    struct Loan(tempfile::TempDir);

    impl Loan {
        fn new() -> Self {
            let d = tempfile::tempdir().unwrap();
            fs::create_dir(d.path().join("copies")).unwrap();
            Self(d)
        }

        fn at(&self, p: &str) -> PathBuf {
            self.0.path().join(p)
        }

        fn text(&self, t: &str) -> Content {
            let sum = hex(&Sha256::digest(t));
            fs::write(self.at("copies").join(&sum), t).unwrap();
            Content {
                size: t.len() as u64,
                sha256: Some(sum),
                copy: true,
            }
        }

        fn found(&self, path: &str, was: Option<Content>, now: Option<Content>, by: Option<&str>) {
            let f = Found {
                at: 1,
                loan: FolderLoanId::from_parts(1, [1; 10]).unwrap(),
                action: FileAction::Written,
                path: path.to_owned(),
                was,
                now,
                program: by.map(str::to_owned),
            };
            let mut to = records::open(
                &self.at("changes"),
                OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND,
            )
            .unwrap();
            writeln!(to, "{}", serde_json::to_string(&f).unwrap()).unwrap();
        }

        fn sent(&self) -> (Vec<Change>, u32) {
            match answer(self.0.path()).unwrap() {
                Answer::Changes { files, more } => (files, more),
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn a_file_is_compared_with_what_it_was_before_the_loan() {
        let l = Loan::new();
        let (a, b, c) = (l.text("1\n2\n"), l.text("1\nX\n"), l.text("1\n3\n"));
        let secret = Content {
            size: 9,
            sha256: Some("ab".repeat(32)),
            copy: false,
        };
        let vi = Some("/usr/bin/vi");
        l.found("edited", Some(a.clone()), Some(b.clone()), vi);
        l.found("edited", Some(b.clone()), Some(c), None);
        l.found("back", Some(a.clone()), Some(b.clone()), vi);
        l.found("back", Some(b), Some(a.clone()), vi);
        l.found("gone", Some(a), None, vi);
        l.found(".env", Some(secret), None, None);
        // Cut off by a crash.
        let mut half = fs::OpenOptions::new()
            .append(true)
            .open(l.at("changes"))
            .unwrap();
        half.write_all(b"{\"at\":1,").unwrap();
        let (files, more) = l.sent();
        assert_eq!((files.len(), more), (4, 0));
        let of = |p: &str| files.iter().find(|c| c.path == p).unwrap();
        let e = of("edited");
        assert_eq!(e.lines.as_deref(), Some("@@ -1,2 +1,2 @@\n 1\n-2\n+3\n"));
        assert_eq!(
            (e.programs.as_slice(), e.unexplained),
            (&["/usr/bin/vi".to_owned()][..], true)
        );
        assert_eq!((of("back").same, &of("back").lines), (true, &None));
        let g = of("gone");
        assert_eq!((g.was, g.now), (Some(4), None));
        assert!(g.lines.as_deref().unwrap().ends_with("-1\n-2\n"));
        assert_eq!((&of(".env").lines, of(".env").cut), (&None, false));
        assert_eq!(answer(&l.at("other")).unwrap(), Answer::Nothing {});
    }

    #[test]
    fn an_answer_stays_within_its_limits() {
        let l = Loan::new();
        // Each line of this grows sixfold as JSON.
        let big = l.text(&"\u{1}\n".repeat(100_000));
        for i in 0..20 {
            l.found(&format!("big{i:02}"), None, Some(big.clone()), None);
        }
        l.found(&"long".repeat(2000), None, None, None);
        for i in 0..MAX_CHANGES {
            l.found(&format!("small{i:04}"), None, None, None);
        }
        let (files, more) = l.sent();
        assert_eq!(files.len() + more as usize, MAX_CHANGES + 21);
        assert!(more > 0 && files.iter().any(|c| c.cut));
        let all = Answer::Changes { files, more };
        all.check().unwrap();
        assert!(serde_json::to_vec(&all).unwrap().len() < MAX_CHANGES_BYTES);
        // The console leaves nothing out.
        let (files, more) = changes(l.0.path(), Limits::CONSOLE).unwrap().unwrap();
        assert_eq!((files.len(), more), (MAX_CHANGES + 21, 0));
        assert!(!files.iter().any(|c| c.cut));
    }

    #[test]
    fn a_hard_comparison_ends_soon() {
        let odd =
            |n: u32| -> String { (0..60_000).map(|i| format!("{}\n", i * n % 7919)).collect() };
        let begun = Instant::now();
        assert!(!compare(&odd(3), &odd(5)).is_empty());
        assert!(begun.elapsed() < Duration::from_secs(5));
    }
}
