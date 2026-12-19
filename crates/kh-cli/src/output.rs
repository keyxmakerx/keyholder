//! Writing to the terminal. Text that came from the server or the agent is
//! cleaned before it is shown, so it cannot move the cursor or reorder a line.

use std::io::Write;

/// Replaces control, zero-width, text-direction and other invisible
/// characters with a visible `\u{…}` escape, and cuts the text to `max`
/// characters.
#[must_use]
pub fn clean(text: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, c) in text.chars().enumerate() {
        if n == max {
            out.push('…');
            break;
        }
        if c.is_control() || kh_core::text::forbidden_class(c).is_some() {
            out.push_str(&format!("\\u{{{:04X}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Writes one line to standard output. Never call this with a value.
pub fn line(text: &str) {
    let mut out = std::io::stdout().lock();
    // A closed stdout is not worth failing a command for once it has done its work.
    let _ = writeln!(out, "{text}");
}

/// Writes one line to standard error.
pub fn note(text: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "{text}");
}

/// Writes one line to the given writer, for `kh`'s notes.
pub fn note_to(w: &mut dyn Write, text: &str) {
    let _ = writeln!(w, "{text}").and_then(|()| w.flush());
}

/// Writes a JSON value as one line to standard output. Never call this with
/// anything that holds a value.
pub fn json(value: &serde_json::Value) {
    line(&value.to_string());
}

/// [`clean`], keeping newlines. For pretty-printed JSON.
#[must_use]
pub fn clean_multiline(text: &str) -> String {
    text.lines()
        .map(|l| clean(l, usize::MAX))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_invisible_and_control_characters() {
        assert_eq!(clean("a\u{202E}b\nc", 100), "a\\u{202E}b\\u{000A}c");
        assert_eq!(clean("abcdef", 3), "abc…");
    }
}
