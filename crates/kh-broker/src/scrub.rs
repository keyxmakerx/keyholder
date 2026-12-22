//! Removing the credential from an answer, as a backstop for a service that echoes it.
//!
//! Every form found is overwritten with `*` of the same length, so sizes stay right. The scrubber
//! holds back just enough of the stream to find a form split across two chunks. It cannot find a
//! credential the service has compressed, encrypted or transformed in some other way.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use memchr::memmem::Finder;
use zeroize::{Zeroize as _, Zeroizing};

use crate::attach::Credential;

/// The forms of one credential.
pub struct Forms {
    forms: Vec<Zeroizing<Vec<u8>>>,
    longest: usize,
}

impl std::fmt::Debug for Forms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Forms({})", self.forms.len())
    }
}

impl Forms {
    /// The forms of `c`.
    #[must_use]
    pub fn new(c: &Credential) -> Self {
        let v = c.secret.as_str();
        let b = v.as_bytes();
        let mut forms: Vec<Zeroizing<Vec<u8>>> = vec![Zeroizing::new(b.to_vec())];
        let mut add = |s: String| forms.push(Zeroizing::new(s.into_bytes()));
        // Inside base64 a value starts at one of three offsets. The characters it shares with its
        // neighbours are left out, so this also finds it inside `any-user:value`.
        for engine in [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD] {
            for offset in 0..3usize {
                let mut padded = Zeroizing::new(vec![0u8; offset]);
                padded.extend_from_slice(b);
                let encoded = Zeroizing::new(engine.encode(&*padded));
                let start = (offset * 8).div_ceil(6);
                let end = padded.len() * 8 / 6;
                if let Some(s) = encoded.get(start..end) {
                    add(s.to_owned());
                }
            }
        }
        add(hex(b, false));
        add(hex(b, true));
        add(percent(b, false, true));
        add(percent(b, false, false));
        add(percent(b, true, true));
        if let Ok(json) = serde_json::to_string(v) {
            let json = Zeroizing::new(json);
            let inner = json.trim_start_matches('"');
            let inner = inner.strip_suffix('"').unwrap_or(inner);
            add(inner.replace('/', "\\/"));
            // Go writes these three as escapes, and Python every character that is not ASCII.
            add(inner
                .replace('&', "\\u0026")
                .replace('<', "\\u003c")
                .replace('>', "\\u003e"));
            add(ascii_json(inner, false));
            add(ascii_json(inner, true));
            add(inner.to_owned());
        }
        add(v
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;"));
        forms.sort_by(|a, b| a.as_slice().cmp(b));
        forms.dedup_by(|a, b| a.as_slice() == b.as_slice());
        forms.retain(|f| f.len() >= crate::attach::MIN_LEN);
        let longest = forms.iter().map(|f| f.len()).max().unwrap_or(0);
        Self { forms, longest }
    }

    /// Marks every byte of `data` that is part of a form.
    fn mark(&self, data: &[u8], hit: &mut [bool]) {
        for f in &self.forms {
            let finder = Finder::new(f.as_slice());
            let mut from = 0;
            // Overlapping matches too: `find_iter` would skip them.
            while let Some(i) = data.get(from..).and_then(|d| finder.find(d)) {
                let at = from + i;
                if let Some(h) = hit.get_mut(at..at + f.len()) {
                    h.fill(true);
                }
                from = at + 1;
            }
        }
    }

    /// Scrubs something that is all here, such as a header. Returns whether anything was found.
    pub fn scrub(&self, data: &mut [u8]) -> bool {
        let mut hit = vec![false; data.len()];
        self.mark(data, &mut hit);
        mask(data, &hit);
        hit.contains(&true)
    }
}

/// The inside of a JSON string with every character that is not ASCII written as `\u` escapes.
fn ascii_json(inner: &str, upper: bool) -> String {
    let mut out = String::with_capacity(inner.len());
    for c in inner.chars() {
        if c.is_ascii() {
            out.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            out.push_str(&if upper {
                format!("\\u{unit:04X}")
            } else {
                format!("\\u{unit:04x}")
            });
        }
    }
    out
}

fn mask(data: &mut [u8], hit: &[bool]) {
    for (b, h) in data.iter_mut().zip(hit) {
        if *h {
            *b = b'*';
        }
    }
}

fn hex(b: &[u8], upper: bool) -> String {
    b.iter()
        .map(|x| {
            if upper {
                format!("{x:02X}")
            } else {
                format!("{x:02x}")
            }
        })
        .collect()
}

fn percent(b: &[u8], plus: bool, upper: bool) -> String {
    let mut s = String::with_capacity(b.len() * 3);
    for &x in b {
        if x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_' | b'.' | b'~') {
            s.push(char::from(x));
        } else if plus && x == b' ' {
            s.push('+');
        } else if upper {
            s.push_str(&format!("%{x:02X}"));
        } else {
            s.push_str(&format!("%{x:02x}"));
        }
    }
    s
}

/// Scrubs a stream.
#[derive(Debug)]
pub struct Scrubber {
    forms: Forms,
    /// Not sent on yet, unmasked, with what is already known to be part of a form.
    held: Vec<u8>,
    hit: Vec<bool>,
    found: bool,
}

impl Scrubber {
    /// A scrubber for one answer.
    #[must_use]
    pub fn new(forms: Forms) -> Self {
        Self {
            forms,
            held: Vec::new(),
            hit: Vec::new(),
            found: false,
        }
    }

    /// Takes a chunk and returns what is safe to send on, which may be empty.
    pub fn push(&mut self, chunk: &[u8]) -> Bytes {
        self.held.extend_from_slice(chunk);
        self.hit.resize(self.held.len(), false);
        self.forms.mark(&self.held, &mut self.hit);
        // A form that starts before this point is wholly in the buffer, so it has been found.
        let ready = self
            .held
            .len()
            .saturating_sub(self.forms.longest.saturating_sub(1));
        self.release(ready)
    }

    /// The rest, at the end of the stream.
    pub fn finish(&mut self) -> Bytes {
        self.release(self.held.len())
    }

    /// Whether the credential was in the answer.
    #[must_use]
    pub fn found(&self) -> bool {
        self.found
    }

    fn release(&mut self, n: usize) -> Bytes {
        let mut out: Vec<u8> = self.held.drain(..n).collect();
        let hit: Vec<bool> = self.hit.drain(..n).collect();
        self.found |= hit.contains(&true);
        mask(&mut out, &hit);
        out.into()
    }
}

impl Drop for Scrubber {
    fn drop(&mut self) {
        self.held.zeroize();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use kh_core::broker::Attach;
    use kh_core::model::KeyKind;

    const V: &str = "s3cr3t/\"mark&r\" +v?>";

    fn forms(v: &str) -> Forms {
        Forms::new(&crate::attach::credential(&Attach::Bearer, KeyKind::Token, v).unwrap())
    }

    fn run(v: &str, data: &[u8], chunk: usize) -> (Vec<u8>, bool) {
        let mut s = Scrubber::new(forms(v));
        let mut out = Vec::new();
        for c in data.chunks(chunk) {
            out.extend_from_slice(&s.push(c));
        }
        out.extend_from_slice(&s.finish());
        (out, s.found())
    }

    #[test]
    fn finds_every_form_at_every_split() {
        let b = V.as_bytes();
        // Each with the characters that must be masked. JSON's own quotes stay.
        let mut encoded: Vec<(String, usize)> = [
            V.to_owned(),
            hex(b, false),
            hex(b, true),
            percent(b, false, true),
            percent(b, false, false),
            percent(b, true, true),
            serde_json::to_string(V).unwrap(),
            serde_json::to_string(V).unwrap().replace('/', "\\/"),
            V.replace('&', "&amp;")
                .replace('>', "&gt;")
                .replace('"', "&quot;"),
        ]
        .into_iter()
        .map(|e| {
            let quotes = if e.starts_with('"') { 2 } else { 0 };
            let n = e.len() - quotes;
            (e, n)
        })
        .collect();
        for user in ["", "a", "bo", "bot", "x-access-token"] {
            // Every base64 character made of the value's bits alone.
            let before = user.len() + 1;
            let n = (before + V.len()) * 8 / 6 - (before * 8).div_ceil(6);
            encoded.push((STANDARD.encode(format!("{user}:{V}")), n));
            encoded.push((URL_SAFE.encode(format!("{user}:{V}:tail")), n));
        }
        for (e, n) in encoded {
            let data = format!("before {e} after");
            let mut whole = None;
            for chunk in [1, 2, 3, 7, 16, data.len()] {
                let (out, found) = run(V, data.as_bytes(), chunk);
                assert!(found, "{e} in chunks of {chunk}");
                assert_eq!(out.len(), data.len());
                let text = String::from_utf8(out).unwrap();
                assert!(text.starts_with("before ") && text.ends_with(" after"));
                assert_eq!(text.matches('*').count(), n, "{text}");
                assert!(!text.contains(V));
                assert_eq!(whole.get_or_insert(text.clone()), &text);
            }
        }
    }

    #[test]
    fn leaves_everything_else_alone() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        for chunk in [1, 100, 9000] {
            assert_eq!(run(V, &data, chunk), (data.clone(), false));
        }
        assert_eq!(run(V, b"", 1), (vec![], false));
    }

    #[test]
    fn overlapping_and_repeated() {
        let (out, _) = run("abcabcabc", b"xabcabcabcabcx", 3);
        assert_eq!(out, b"x************x");
        let (out, _) = run("abcabcabc", b"abcabcabcabcabcabc", 5);
        assert_eq!(out, vec![b'*'; 18]);
    }

    #[test]
    fn headers() {
        let mut h = format!("Bearer {V}").into_bytes();
        assert!(forms(V).scrub(&mut h));
        assert_eq!(h, format!("Bearer {}", "*".repeat(V.len())).into_bytes());
    }
}
