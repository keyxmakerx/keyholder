//! Turning a stored value into the header that carries it, and into the forms to scrub.

use axum::http::{HeaderName, HeaderValue, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use kh_core::broker::Attach;
use kh_core::model::KeyKind;
use zeroize::Zeroizing;

/// The shortest credential the broker sends. A shorter one could not be told apart from ordinary
/// text in an answer.
pub const MIN_LEN: usize = 6;

/// A credential ready to send.
pub struct Credential {
    /// The header's name.
    pub name: HeaderName,
    /// Its value, marked sensitive.
    pub value: HeaderValue,
    /// The secret alone.
    pub secret: Zeroizing<String>,
    /// For basic auth, `user:secret`, which is what gets encoded.
    pub pair: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// Why a stored value cannot be sent. It says nothing about the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unusable(pub &'static str);

/// Builds the header for `value`, a key of `kind`.
///
/// # Errors
///
/// [`Unusable`] for a login that is not one, a value that is too short, or one a header can't hold.
pub fn credential(attach: &Attach, kind: KeyKind, value: &str) -> Result<Credential, Unusable> {
    // A pasted value often ends in a newline.
    let value = value.trim_end_matches(['\r', '\n']);
    let (user, secret) = match (attach, kind) {
        (Attach::Basic { username: None }, KeyKind::Login) => {
            let (u, p) =
                login(value).ok_or(Unusable("the stored login has no username or password"))?;
            (Some(u), p)
        }
        (_, KeyKind::Login) => return Err(Unusable("a login is sent as basic auth only")),
        (Attach::Basic { username: Some(u) }, _) => (
            Some(Zeroizing::new(u.clone())),
            Zeroizing::new(value.to_owned()),
        ),
        (Attach::Basic { username: None }, _) => {
            return Err(Unusable("basic auth needs a username"));
        }
        _ => (None, Zeroizing::new(value.to_owned())),
    };
    if secret.len() < MIN_LEN {
        return Err(Unusable("the stored value is too short to send safely"));
    }
    let mut pair = None;
    let (name, text) = match attach {
        Attach::Bearer => (
            header::AUTHORIZATION,
            Zeroizing::new(format!("Bearer {}", secret.as_str())),
        ),
        Attach::Basic { .. } => {
            let user = user.as_ref().map_or("", |u| u.as_str());
            if user.contains(':') {
                return Err(Unusable("the stored username holds a colon"));
            }
            let both = Zeroizing::new(format!("{user}:{}", secret.as_str()));
            let encoded = Zeroizing::new(STANDARD.encode(both.as_bytes()));
            pair = Some(both);
            (
                header::AUTHORIZATION,
                Zeroizing::new(format!("Basic {}", encoded.as_str())),
            )
        }
        Attach::Header { name, prefix } => (
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Unusable("the credential's header name is not valid"))?,
            Zeroizing::new(format!("{prefix}{}", secret.as_str())),
        ),
    };
    let mut value = HeaderValue::from_str(&text)
        .map_err(|_| Unusable("the stored value holds characters a header cannot"))?;
    value.set_sensitive(true);
    Ok(Credential {
        name,
        value,
        secret,
        pair,
    })
}

pub(crate) fn login(value: &str) -> Option<(Zeroizing<String>, Zeroizing<String>)> {
    let serde_json::Value::Object(mut m) = serde_json::from_str(value).ok()? else {
        return None;
    };
    let mut take = |k| match m.remove(k) {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(Zeroizing::new(s)),
        _ => None,
    };
    Some((take("username")?, take("password")?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn text(a: &Attach, k: KeyKind, v: &str) -> Result<(String, String), Unusable> {
        credential(a, k, v).map(|c| {
            assert!(c.value.is_sensitive());
            (
                c.name.to_string(),
                String::from_utf8(c.value.as_bytes().to_vec()).unwrap(),
            )
        })
    }

    #[test]
    fn headers() {
        let auth = |s: &str| ("authorization".to_owned(), s.to_owned());
        let basic = |u: Option<&str>| Attach::Basic {
            username: u.map(str::to_owned),
        };
        assert_eq!(
            text(&Attach::Bearer, KeyKind::Token, "s3cret-x\n"),
            Ok(auth("Bearer s3cret-x"))
        );
        assert_eq!(
            text(&basic(Some("bot")), KeyKind::Password, "s3cret-x"),
            Ok(auth("Basic Ym90OnMzY3JldC14"))
        );
        let login = r#"{"username":"bot","password":"s3cret-x"}"#;
        assert_eq!(
            text(&basic(None), KeyKind::Login, login),
            Ok(auth("Basic Ym90OnMzY3JldC14"))
        );
        let h = Attach::Header {
            name: "private-token".into(),
            prefix: "v1 ".into(),
        };
        assert_eq!(
            text(&h, KeyKind::ApiKey, "s3cret-x"),
            Ok(("private-token".into(), "v1 s3cret-x".into()))
        );
    }

    #[test]
    fn unusable_values() {
        for (a, k, v) in [
            (Attach::Bearer, KeyKind::Token, "q9w8z"),
            (Attach::Bearer, KeyKind::Token, "has\r\nhost: evil"),
            (
                Attach::Bearer,
                KeyKind::Login,
                r#"{"username":"a","password":"s3cret-x"}"#,
            ),
            (Attach::Basic { username: None }, KeyKind::Token, "s3cret-x"),
            (Attach::Basic { username: None }, KeyKind::Login, "not json"),
            (
                Attach::Basic { username: None },
                KeyKind::Login,
                r#"{"username":"a:b","password":"s3cret-x"}"#,
            ),
        ] {
            let e = text(&a, k, v).unwrap_err();
            assert!(!e.0.contains(v), "{e:?}");
        }
    }
}
