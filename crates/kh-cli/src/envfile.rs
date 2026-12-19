//! Turning a loaned value into environment variables for `kh run`.

use crate::Error;
use crate::secret::Secret;
use kh_core::KeyKind;
use std::collections::BTreeMap;

/// The variable a single-value key goes in when `--env` is not given.
pub const DEFAULT_VAR: &str = "KH_SECRET";

/// Whether a name may be used for a variable that `kh run` sets.
///
/// Names are `[A-Za-z_][A-Za-z0-9_]*`. `kh`'s own settings and variables that
/// change how programs are loaded are refused, so a stored `.env` blob cannot
/// turn into code execution in the child.
#[must_use]
pub fn allowed_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    let denied = crate::config::OWN_VARS.contains(&upper.as_str())
        || upper == "PATH"
        || upper.starts_with("LD_")
        || upper.starts_with("DYLD_");
    !denied
}

/// The variables for a read's fields.
///
/// - an `env` key's `value` is parsed as a `.env` blob;
/// - a key with one field goes in `var`;
/// - a key with several fields, such as a login, goes in `VAR_FIELD` for each
///   field, so `--env DB` gives `DB_USERNAME` and `DB_PASSWORD`.
///
/// # Errors
/// [`Error::Usage`] when a name is not allowed. The message never holds a value.
pub fn variables(
    kind: KeyKind,
    fields: &BTreeMap<String, Secret>,
    var: &str,
) -> Result<Vec<(String, Secret)>, Error> {
    if kind == KeyKind::Env {
        let blob = fields
            .get("value")
            .ok_or_else(|| Error::Transport("the env key came without a value".into()))?;
        return parse_env(blob.expose());
    }
    if fields.len() == 1 {
        let value = fields
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| Secret::new(String::new()));
        return Ok(vec![(var.to_owned(), value)]);
    }
    let mut out = Vec::new();
    for (field, value) in fields {
        let suffix: String = field
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        let name = format!("{var}_{suffix}");
        if !allowed_name(&name) {
            return Err(Error::Usage(format!(
                "cannot make an environment variable name from field '{}'",
                crate::output::clean(field, 40)
            )));
        }
        out.push((name, value.clone()));
    }
    Ok(out)
}

/// Parses a `.env` blob: `NAME=value` lines, `#` comments, an optional
/// `export ` prefix, and matching single or double quotes around the value.
///
/// # Errors
/// [`Error::Usage`] naming the line number of a line that cannot be used.
pub fn parse_env(blob: &str) -> Result<Vec<(String, Secret)>, Error> {
    let mut out = Vec::new();
    for (n, line) in blob.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((name, value)) = line.split_once('=') else {
            return Err(Error::Usage(format!(
                "line {} of the env key is not NAME=value",
                n + 1
            )));
        };
        let name = name.trim();
        if !allowed_name(name) {
            // The name is not echoed: a line that is really a value with an `=`
            // in it, such as padded base64, would otherwise be printed.
            return Err(Error::Usage(format!(
                "line {} of the env key does not start with a variable name kh will set",
                n + 1
            )));
        }
        let value = value.trim();
        let value = ['"', '\'']
            .iter()
            .find_map(|q| value.strip_prefix(*q).and_then(|v| v.strip_suffix(*q)))
            .unwrap_or(value);
        out.push((name.to_owned(), Secret::new(value.to_owned())));
    }
    if out.is_empty() {
        return Err(Error::Usage("the env key holds no variables".into()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(allowed_name("API_TOKEN"));
        assert!(allowed_name("_x1"));
        for bad in [
            "",
            "1A",
            "A-B",
            "PATH",
            "LD_PRELOAD",
            "DYLD_X",
            "KH_TOKEN",
            "kh_url",
            "A B",
        ] {
            assert!(!allowed_name(bad), "{bad}");
        }
    }

    #[test]
    fn parses_env_blobs() {
        let v = parse_env("# c\nexport A=1\nB = \"two words\"\n\nC='x'\n").unwrap();
        let got: Vec<(&str, &str)> = v.iter().map(|(n, s)| (n.as_str(), s.expose())).collect();
        assert_eq!(got, [("A", "1"), ("B", "two words"), ("C", "x")]);
        assert!(parse_env("LD_PRELOAD=/tmp/x.so").is_err());
        assert!(parse_env("nonsense").is_err());
    }

    #[test]
    fn login_fields_get_suffixes() {
        let mut f = BTreeMap::new();
        f.insert("username".to_owned(), Secret::new("u".into()));
        f.insert("password".to_owned(), Secret::new("p".into()));
        let v = variables(KeyKind::Login, &f, "DB").unwrap();
        let names: Vec<&str> = v.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["DB_PASSWORD", "DB_USERNAME"]);
    }
}
