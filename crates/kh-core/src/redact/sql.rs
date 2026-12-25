//! Passwords in SQL, as in `ALTER USER sam PASSWORD 'x'`.

use super::MARK;

/// Words that a statement with a password has before it.
const STATEMENTS: &[&str] = &["alter", "create", "grant", "set", "replace"];

/// The text with the values after `PASSWORD` and `IDENTIFIED BY` replaced, wherever a statement may stand in it: in a
/// shell's quotes, or as an argument of its own.
pub(super) fn passwords(a: &str) -> String {
    let mut out = String::with_capacity(a.len());
    let (mut copied, mut at) = (0, 0);
    let mut in_statement = false;
    // How many words ago `IDENTIFIED` was.
    let mut identified = usize::MAX;
    // `SET PASSWORD FOR sam = 'x'`
    let mut set_for = false;
    while let Some(start) = a[at..].find(is_word).map(|i| at + i) {
        let end = a[start..]
            .find(|c| !is_word(c))
            .map_or(a.len(), |i| start + i);
        at = end;
        let w = &a[start..end];
        let is = |x: &str| w.eq_ignore_ascii_case(x);
        in_statement |= STATEMENTS.iter().any(|s| is(s));
        identified = identified.saturating_add(1);
        if is("identified") {
            identified = 0;
        }
        let by = identified <= 3 && (is("by") || is("as"));
        if !in_statement || !(is("password") || by || set_for) {
            continue;
        }
        let rest = &a[end..];
        let value = if set_for && !is("password") {
            match rest.trim_start_matches(|c: char| c != '=' && !is_word(c)) {
                v if v.starts_with('=') => v[1..].trim_start(),
                _ => continue,
            }
        } else {
            let v = rest.trim_start_matches(|c: char| c.is_whitespace() || "=(".contains(c));
            if v.len() == rest.len() {
                continue;
            }
            let to = v.get(..3).filter(|t| t.eq_ignore_ascii_case("to "));
            to.map_or(v, |t| v[t.len()..].trim_start())
        };
        if is("password") {
            set_for = value
                .get(..4)
                .is_some_and(|t| t.eq_ignore_ascii_case("for "));
        }
        // `E'x'` and `N'x'` are texts too.
        let value = value
            .strip_prefix(['E', 'e', 'N', 'n'])
            .filter(|v| v.starts_with(['\'', '\\']))
            .unwrap_or(value);
        let from = a.len() - value.len();
        let Some(length) = text(value).or_else(|| by.then(|| bare(value)).flatten()) else {
            continue;
        };
        set_for = false;
        out.push_str(&a[copied..from]);
        let quote = &value[..opening(value)];
        out.push_str(&format!("{quote}{MARK}{quote}"));
        copied = from + length;
        at = copied;
    }
    out.push_str(&a[copied..]);
    out
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// The length of the quotes that a text begins with, and of the backslashes that a shell needs for them.
fn opening(value: &str) -> usize {
    if let Some(tag) = value.strip_prefix('$') {
        let end = tag.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        return end
            .filter(|e| tag[*e..].starts_with('$'))
            .map_or(0, |e| e + 2);
    }
    value.len() - value.trim_start_matches(['\'', '"', '\\']).len()
}

/// How long the quoted text is that `value` begins with. One that doesn't end goes to the end.
fn text(value: &str) -> Option<usize> {
    let n = opening(value);
    let quote = &value[..n];
    // Two quotes at once are an empty text.
    if n == 0 || matches!(quote, "''" | "\"\"") || !quote.contains(['\'', '"', '$']) {
        return None;
    }
    let mut at = n;
    while let Some(i) = value[at..].find(quote).map(|i| at + i) {
        let after = i + n;
        // Twice inside a text means the quote itself.
        if value[after..].starts_with(quote) && !quote.starts_with('$') {
            at = after + n;
            continue;
        }
        let slashes = i - value[n..i].trim_end_matches('\\').len() - n;
        if n == 1 && slashes % 2 == 1 {
            at = after;
            continue;
        }
        return Some(after);
    }
    Some(value.len())
}

/// Oracle takes a password without quotes.
fn bare(value: &str) -> Option<usize> {
    let end = value.find(|c: char| c.is_whitespace() || ";,)'\"".contains(c));
    Some(end.unwrap_or(value.len())).filter(|n| *n > 0)
}
