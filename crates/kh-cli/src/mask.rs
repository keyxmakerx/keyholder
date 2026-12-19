//! Masking values in a command's output.
//!
//! Spec 4.4 and 6.4: masking catches the careless case only. A command that
//! has a value can always print it in a form this does not recognise. What it
//! does catch: the value as it is, each field of a login, each value of an
//! `.env` blob, and each line of a multi-line value such as a PEM key, also
//! when the command writes it in pieces across many writes.
//!
//! The stream is masked without waiting for a whole line. Only bytes that could
//! still be the start of a value are held back, so ordinary output appears at
//! once.

use aho_corasick::{AhoCorasick, MatchKind};

/// What a masked value is replaced with.
pub const MARK: &[u8] = b"[masked by kh]";

/// Values shorter than this are not masked: masking `ab` would wreck the
/// output and hide nothing.
pub const MIN_LEN: usize = 4;

/// Lines of a multi-line value shorter than this are not masked on their own.
pub const MIN_LINE_LEN: usize = 8;

/// The set of byte strings to mask.
#[derive(Clone)]
pub struct Patterns {
    ac: AhoCorasick,
    list: Vec<Vec<u8>>,
    max_len: usize,
    first_bytes: [bool; 256],
}

impl std::fmt::Debug for Patterns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Patterns({} values, [redacted])", self.list.len())
    }
}

impl Patterns {
    /// Builds the patterns from labelled values, such as `("KH_SECRET", value)`.
    /// Returns `None` when there is nothing long enough to mask, and the labels
    /// of the values that are too short to mask.
    #[must_use]
    pub fn new<'a>(
        values: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> (Option<Self>, Vec<String>) {
        let mut list: Vec<Vec<u8>> = Vec::new();
        let mut too_short = Vec::new();
        for (label, v) in values {
            let whole = v.trim_end_matches(['\r', '\n']);
            if whole.len() < MIN_LEN {
                if !whole.is_empty() && !too_short.iter().any(|l| l == label) {
                    too_short.push(label.to_owned());
                }
                continue;
            }
            list.push(whole.as_bytes().to_vec());
            if whole.contains('\n') {
                for line in whole.lines() {
                    let line = line.trim();
                    if line.len() >= MIN_LINE_LEN {
                        list.push(line.as_bytes().to_vec());
                    }
                }
            }
        }
        list.sort();
        list.dedup();
        if list.is_empty() {
            return (None, too_short);
        }
        let Ok(ac) = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&list)
        else {
            return (None, too_short);
        };
        let max_len = list.iter().map(Vec::len).max().unwrap_or(0);
        let mut first_bytes = [false; 256];
        for p in &list {
            if let Some(&b) = p.first() {
                first_bytes[usize::from(b)] = true;
            }
        }
        (
            Some(Self {
                ac,
                list,
                max_len,
                first_bytes,
            }),
            too_short,
        )
    }

    /// The earliest position from which the rest of `buf` is a proper prefix
    /// of some pattern, or `buf.len()` if there is none.
    fn hold_from(&self, buf: &[u8]) -> usize {
        let start = buf.len().saturating_sub(self.max_len.saturating_sub(1));
        for s in start..buf.len() {
            if !self.first_bytes[usize::from(buf[s])] {
                continue;
            }
            let tail = &buf[s..];
            if self
                .list
                .iter()
                .any(|p| p.len() > tail.len() && p.starts_with(tail))
            {
                return s;
            }
        }
        buf.len()
    }
}

/// A streaming masker for one output stream.
#[derive(Debug)]
pub struct Masker {
    patterns: Patterns,
    carry: Vec<u8>,
}

impl Masker {
    /// A masker for these patterns.
    #[must_use]
    pub fn new(patterns: Patterns) -> Self {
        Self {
            patterns,
            carry: Vec::new(),
        }
    }

    /// Takes the next chunk of output and appends what is safe to show to
    /// `out`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) {
        self.carry.extend_from_slice(data);
        let buf = std::mem::take(&mut self.carry);
        let cut = self.patterns.hold_from(&buf);
        let mut pos = 0;
        for m in self.patterns.ac.find_iter(&buf) {
            if m.start() >= cut {
                break;
            }
            out.extend_from_slice(&buf[pos..m.start()]);
            out.extend_from_slice(MARK);
            pos = m.end();
        }
        let keep = pos.max(cut);
        out.extend_from_slice(&buf[pos.min(keep)..keep]);
        self.carry = buf[keep..].to_vec();
    }

    /// Ends the stream and appends whatever is left.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        let buf = std::mem::take(&mut self.carry);
        let mut pos = 0;
        for m in self.patterns.ac.find_iter(&buf) {
            out.extend_from_slice(&buf[pos..m.start()]);
            out.extend_from_slice(MARK);
            pos = m.end();
        }
        out.extend_from_slice(&buf[pos..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn masker(values: &[&str]) -> Masker {
        Masker::new(Patterns::new(values.iter().map(|v| ("V", *v))).0.unwrap())
    }

    fn run(values: &[&str], chunks: &[&[u8]]) -> String {
        let mut m = masker(values);
        let mut out = Vec::new();
        for c in chunks {
            m.push(c, &mut out);
        }
        m.finish(&mut out);
        String::from_utf8(out).unwrap()
    }

    fn bytewise(values: &[&str], text: &str) -> String {
        let chunks: Vec<&[u8]> = text.as_bytes().chunks(1).collect();
        run(values, &chunks)
    }

    #[test]
    fn masks_whole_values() {
        assert_eq!(
            run(&["s3cr3t-value"], &[b"token=s3cr3t-value done"]),
            "token=[masked by kh] done"
        );
    }

    #[test]
    fn masks_values_split_across_writes() {
        let text = "a s3cr3t-value b s3cr3t-value";
        assert_eq!(
            bytewise(&["s3cr3t-value"], text),
            "a [masked by kh] b [masked by kh]"
        );
        assert_eq!(
            run(&["s3cr3t-value"], &[b"xx s3cr", b"3t-va", b"lue yy"]),
            "xx [masked by kh] yy"
        );
    }

    #[test]
    fn shows_ordinary_output_at_once() {
        let mut m = masker(&["s3cr3t-value"]);
        let mut out = Vec::new();
        m.push(b"hello world\n", &mut out);
        assert_eq!(out, b"hello world\n");
        m.push(b"almost s3cr", &mut out);
        assert_eq!(out, b"hello world\nalmost ");
        m.push(b"ew", &mut out);
        assert_eq!(out, b"hello world\nalmost s3crew");
    }

    #[test]
    fn prefers_the_longest_value() {
        let text = "x abcdefgh y abcd z";
        assert_eq!(
            bytewise(&["abcd", "abcdefgh"], text),
            "x [masked by kh] y [masked by kh] z"
        );
    }

    #[test]
    fn masks_each_line_of_a_multiline_value() {
        let pem = "-----BEGIN KEY-----\nAAAABBBBCCCCDDDD\nEEEEFFFFGGGG\n-----END KEY-----\n";
        let out = bytewise(&[pem], "line: EEEEFFFFGGGG\n");
        assert_eq!(out, "line: [masked by kh]\n");
        let out = bytewise(&[pem], pem);
        assert!(!out.contains("AAAABBBB"));
    }

    #[test]
    fn leaves_short_values_alone_and_counts_them() {
        let (p, short) = Patterns::new([("A", "abc"), ("B", "longer-value")]);
        assert!(p.is_some());
        assert_eq!(short, ["A"]);
        assert!(Patterns::new([("A", "ab")]).0.is_none());
    }

    #[test]
    fn handles_repetitive_output() {
        let out = bytewise(&["aaaaab"], "aaaaaaaaaaab aaaa");
        assert_eq!(out, "aaaaaa[masked by kh] aaaa");
    }
}
