use crate::encode::{Encoding, patterns};
use crate::marker::{Marker, Shape, make};
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

struct Planted {
    marker: Marker,
    patterns: Vec<(Encoding, bool, Vec<u8>)>,
}

/// One place a marker was found. It holds no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Where it was seen: a name the test chose, or a file path.
    pub sink: String,
    /// The marker's label.
    pub marker: String,
    /// How it appeared.
    pub encoding: Encoding,
    /// Byte offset in the sink.
    pub offset: usize,
}

/// Every finding of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The findings, in the order they were seen.
    pub findings: Vec<Finding>,
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{} secret marker(s) leaked:", self.findings.len())?;
        for x in &self.findings {
            writeln!(
                f,
                "  - {:?} appeared in {} as {} at byte {}",
                x.marker, x.sink, x.encoding, x.offset
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for Report {}

/// A shared buffer that is also a writer, for capturing log output.
#[derive(Debug, Clone, Default)]
pub struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// An empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// What was written so far.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Plants markers and collects what the sinks show.
#[derive(Default)]
pub struct Harness {
    planted: Vec<Planted>,
    findings: Vec<Finding>,
    observed: usize,
}

impl fmt::Debug for Harness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Harness")
            .field("markers", &self.planted.len())
            .field("observed", &self.observed)
            .field("findings", &self.findings.len())
            .finish()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let (&first, rest) = needle.split_first()?;
    let mut from = 0;
    while from + needle.len() <= hay.len() {
        let i = from
            + hay[from..=hay.len() - needle.len()]
                .iter()
                .position(|b| *b == first)?;
        if &hay[i + 1..i + needle.len()] == rest {
            return Some(i);
        }
        from = i + 1;
    }
    None
}

impl Harness {
    /// A harness with nothing planted.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Makes a marker. Give its value to the system under test.
    pub fn plant(&mut self, label: &str, shape: Shape) -> Marker {
        let marker = make(label, shape);
        self.planted.push(Planted {
            patterns: patterns(marker.value()),
            marker: marker.clone(),
        });
        marker
    }

    /// Looks for every marker in `bytes`, which came from the sink `sink`.
    pub fn observe(&mut self, sink: &str, bytes: &[u8]) {
        self.observed += 1;
        let lower = bytes.to_ascii_lowercase();
        for p in &self.planted {
            for (enc, folded, pat) in &p.patterns {
                let hay: &[u8] = if *folded { &lower } else { bytes };
                if let Some(offset) = find(hay, pat) {
                    self.findings.push(Finding {
                        sink: sink.to_owned(),
                        marker: p.marker.label().to_owned(),
                        encoding: *enc,
                        offset,
                    });
                }
            }
        }
    }

    /// Looks in text.
    pub fn observe_str(&mut self, sink: &str, text: &str) {
        self.observe(sink, text.as_bytes());
    }

    /// Looks in the `Display` and `Debug` output of a value, such as an error.
    pub fn observe_value<T: fmt::Display + fmt::Debug>(&mut self, sink: &str, value: &T) {
        self.observe_str(&format!("{sink} (display)"), &value.to_string());
        self.observe_str(&format!("{sink} (debug)"), &format!("{value:?}"));
        self.observe_str(&format!("{sink} (pretty debug)"), &format!("{value:#?}"));
    }

    /// Looks in the `Debug` output of a value that is not a `Display`.
    pub fn observe_debug<T: fmt::Debug>(&mut self, sink: &str, value: &T) {
        self.observe_str(&format!("{sink} (debug)"), &format!("{value:?}"));
        self.observe_str(&format!("{sink} (pretty debug)"), &format!("{value:#?}"));
    }

    /// Looks at everything captured so far.
    pub fn observe_capture(&mut self, sink: &str, capture: &Capture) {
        self.observe(sink, &capture.bytes());
    }

    /// Looks in every file under `dir`, and in every file and directory
    /// name. Symbolic links are not followed. SQLite's `-wal` and `-shm`
    /// files are files like any other.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be read.
    pub fn observe_dir(&mut self, sink: &str, dir: &Path) -> io::Result<()> {
        self.walk(sink, dir, dir)
    }

    fn walk(&mut self, sink: &str, root: &Path, dir: &Path) -> io::Result<()> {
        let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(root).unwrap_or(&path);
            let name = format!("{sink}: {}", rel.display());
            self.observe(
                &format!("{name} (file name)"),
                rel.to_string_lossy().as_bytes(),
            );
            let kind = entry.file_type()?;
            if kind.is_dir() {
                self.walk(sink, root, &path)?;
            } else if kind.is_file() {
                self.observe(&name, &std::fs::read(&path)?);
            }
        }
        Ok(())
    }

    /// How many sinks have been looked at. A test that observed nothing
    /// proves nothing, so [`Harness::check`] refuses to pass without one.
    #[must_use]
    pub fn observed(&self) -> usize {
        self.observed
    }

    /// Fails if a marker appeared anywhere, or if nothing was observed.
    ///
    /// # Errors
    ///
    /// Returns the report of every finding.
    pub fn check(&self) -> Result<(), Report> {
        if self.observed == 0 && !self.planted.is_empty() {
            return Err(Report {
                findings: vec![Finding {
                    sink: "(nothing observed)".to_owned(),
                    marker: "(all)".to_owned(),
                    encoding: Encoding::Raw,
                    offset: 0,
                }],
            });
        }
        if self.findings.is_empty() {
            Ok(())
        } else {
            Err(Report {
                findings: self.findings.clone(),
            })
        }
    }

    /// Panics with the report if [`Harness::check`] fails.
    ///
    /// # Panics
    ///
    /// When a marker leaked.
    pub fn assert_clean(&self) {
        if let Err(report) = self.check() {
            panic!("{report}");
        }
    }

    /// The findings so far, for tests of the harness itself.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
}
