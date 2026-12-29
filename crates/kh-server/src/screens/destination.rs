//! Where a key may be sent: the form that sets it, on three pages (adding a key, saving a new key
//! with an approval, and changing it later), and the warning when a host shares an address with
//! Keyholder or its vault.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use askama::Template;
use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use kh_core::broker::{Access, Attach, Denied, Destination, Host, Invalid, Rule, Target};
use kh_core::id::KeyId;
use kh_core::model::KeyKind;
use kh_store::rows;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Tier, chrome, fmt, person_or_redirect, query};
use crate::auth::routes::require_person;
use crate::web::error::{AppError, AppResult};
use crate::web::session::Session;
use crate::web::{AppState, Chrome, page};

/// How long the server waits for the names of one destination to resolve. A slow name gives no
/// warning; it never holds up the page.
const LOOKUP_WITHIN: Duration = Duration::from_secs(2);

/// A destination as a person writes it: text, one line for each host and each rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DestinationForm {
    /// Hosts, one a line.
    pub hosts: String,
    /// `bearer`, `basic`, `header`, or `login`: basic auth with the username the key holds.
    pub sent_as: String,
    /// The username, for `basic`.
    pub basic_user: String,
    /// The header, for `header`.
    pub header_name: String,
    /// The text before the value, for `header`. Kept as written: a space at its end matters.
    pub header_prefix: String,
    /// What it may do, one rule a line.
    pub allow: String,
    /// What it may not do even so.
    pub deny: String,
    /// The service's own certificate authority, in PEM.
    pub ca_pem: String,
}

/// Whether a key of this kind can be used through the broker.
#[must_use]
pub fn brokerable(kind: KeyKind) -> bool {
    Attach::Bearer.check_kind(kind).is_ok()
        || Attach::Basic { username: None }.check_kind(kind).is_ok()
}

/// "a host is listed twice" as a sentence.
fn sentence(e: Invalid) -> String {
    super::keys::sentence(&e.to_string())
}

impl DestinationForm {
    /// What a new key starts with: reading only, on every path.
    #[must_use]
    pub fn read_only() -> Self {
        Self {
            sent_as: "bearer".into(),
            allow: Access::read_only().may().join("\n"),
            ..Self::default()
        }
    }

    /// The form that reads back as `d`.
    #[must_use]
    pub fn of(d: &Destination) -> Self {
        let mut f = Self {
            hosts: lines(d.hosts()),
            allow: d.access().may().join("\n"),
            deny: d.access().may_not().join("\n"),
            ca_pem: d.ca_pem().unwrap_or_default().to_owned(),
            ..Self::default()
        };
        match d.attach() {
            Attach::Bearer => f.sent_as = "bearer".into(),
            Attach::Basic { username: None } => f.sent_as = "login".into(),
            Attach::Basic { username: Some(u) } => {
                f.sent_as = "basic".into();
                f.basic_user = u.clone();
            }
            Attach::Header { name, prefix } => {
                f.sent_as = "header".into();
                f.header_name = name.clone();
                f.header_prefix = prefix.clone();
            }
        }
        f
    }

    /// The destination this describes. With `kind`, also checks that a key of that kind can be
    /// sent so; without, that is left to the lending core, which knows the key.
    ///
    /// # Errors
    ///
    /// What is wrong with it, as a sentence for the person who wrote it.
    pub fn read(&self, kind: Option<KeyKind>) -> Result<Destination, String> {
        let hosts = self
            .hosts
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|h| !h.is_empty())
            .map(|h| {
                let h = h.to_ascii_lowercase();
                let h = h.strip_prefix("https://").unwrap_or(&h);
                Host::parse(h.strip_suffix('/').unwrap_or(h))
                    .map_err(|e| format!("{h}: {}", sentence(e)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if hosts.is_empty() {
            return Err("Say which hosts the key may be sent to.".into());
        }
        let attach = match self.sent_as.as_str() {
            "login" => Attach::Basic { username: None },
            "bearer" => Attach::Bearer,
            "basic" => Attach::Basic {
                username: Some(self.basic_user.trim().to_owned()),
            },
            "header" => Attach::Header {
                name: self.header_name.trim().to_ascii_lowercase(),
                prefix: self.header_prefix.clone(),
            },
            _ => return Err("Choose how the key is sent.".into()),
        };
        if let Some(kind) = kind {
            attach.check_kind(kind).map_err(sentence)?;
        }
        let ca = self.ca_pem.trim();
        Destination::new(
            hosts,
            attach,
            Access {
                allow: read_rules(&self.allow, Rule::parse_may)?,
                deny: read_rules(&self.deny, Rule::parse_may_not)?,
            },
            (!ca.is_empty()).then(|| ca.to_owned()),
        )
        .map_err(sentence)
    }
}

fn lines<T: ToString>(items: &[T]) -> String {
    let v: Vec<String> = items.iter().map(ToString::to_string).collect();
    v.join("\n")
}

fn read_rules(
    text: &str,
    parse: impl Fn(&str) -> Result<Rule, Invalid>,
) -> Result<Vec<Rule>, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| parse(l).map_err(|e| format!("{l:?}: {}", sentence(e))))
        .collect()
}

/// One warning for each of `hosts` that has an address of one of `own`.
fn shared(hosts: &[(String, BTreeSet<IpAddr>)], own: &[(String, BTreeSet<IpAddr>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (host, addrs) in hosts {
        let mut whose: Vec<&str> = own
            .iter()
            .filter(|(_, a)| !a.is_disjoint(addrs))
            .map(|(who, _)| who.as_str())
            .collect();
        whose.dedup();
        if !whose.is_empty() {
            out.push(format!(
                "{host} is at the same address as {}. That is normal when they share a reverse proxy. If they do not, check the name.",
                whose.join(" and ")
            ));
        }
    }
    out
}

async fn lookup(name: &str) -> BTreeSet<IpAddr> {
    match tokio::net::lookup_host((name, 443)).await {
        Ok(found) => found.map(|a| a.ip().to_canonical()).collect(),
        Err(_) => BTreeSet::new(),
    }
}

/// A warning for each host of `d` that resolves to an address of Keyholder, its broker or its
/// vault, as this server sees it. A name that does not resolve in time gives none: the key is
/// never refused for its address (decision 0002).
pub async fn address_warnings(app: &AppState, d: &Destination) -> Vec<String> {
    let resolve = async {
        let names = d.hosts().iter().map(|h| async {
            let found = lookup(h.name()).await;
            (h.to_string(), found)
        });
        let own = app.cfg.own_hosts().into_iter().map(|(who, h)| async move {
            let found = lookup(&h).await;
            (who.to_owned(), found)
        });
        let (hosts, own) = tokio::join!(
            futures_util::future::join_all(names),
            futures_util::future::join_all(own)
        );
        shared(&hosts, &own)
    };
    tokio::time::timeout(LOOKUP_WITHIN, resolve)
        .await
        .unwrap_or_default()
}

/// What the pages send to have a destination checked before it is signed or saved.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckBody {
    kind: String,
    destination: DestinationForm,
    /// A request to try against it, instead of looking for warnings.
    #[serde(default)]
    attempt: Option<Attempt>,
}

/// A request to try: nothing is sent.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// A method, or `git-fetch` or `git-push` with the repository's address.
    action: String,
    url: String,
}

impl Attempt {
    /// What the broker would do with this request, and by which rule. It is the broker's own
    /// check, on the address exactly as written.
    fn judge(&self, d: &Destination) -> (bool, String) {
        let url = self.url.trim();
        let url = url.strip_prefix("https://").unwrap_or(url);
        let url = url.split_once('#').map_or(url, |(u, _)| u);
        let (url, query) = match url.split_once('?') {
            Some((u, q)) => (u, Some(q)),
            None => (url, None),
        };
        let (host, path) = url
            .find('/')
            .map_or((url, "/"), |slash| url.split_at(slash));
        let host = match Host::parse(host) {
            Ok(h) => h,
            Err(e) => return (false, format!("Refused: {}", sentence(e))),
        };
        // What git asks first. Its later requests have the same action and repository.
        let service = match self.action.as_str() {
            "git-fetch" => Some("service=git-upload-pack"),
            "git-push" => Some("service=git-receive-pack"),
            _ => None,
        };
        let target = match service {
            Some(q) => {
                let refs = format!("{}/info/refs", path.trim_end_matches('/'));
                Target::new("GET", &refs, Some(q))
            }
            None => Target::new(&self.action, path, query),
        };
        let (verdict, rule) = match &target {
            Ok(t) => d.decide(&host, t),
            Err(e) => (Err(*e), None),
        };
        match (verdict, rule) {
            (Ok(()), Some(r)) => (true, format!("Allowed by \u{201c}{r}\u{201d}.")),
            (Err(Denied::Query), Some(r)) => (
                false,
                format!(
                    "Refused: \u{201c}{r}\u{201d} allows the address, but not the part after the ?."
                ),
            ),
            (Err(_), Some(r)) => (false, format!("Refused by \u{201c}{r}\u{201d}.")),
            (Ok(()), None) => (true, "Allowed.".into()),
            (Err(Denied::NotAllowed), None) => (
                false,
                "Refused: nothing under \u{201c}It may\u{201d} allows it.".into(),
            ),
            (Err(e), None) => (false, format!("Refused: {e}.")),
        }
    }
}

/// `POST /keys/destination/check`: whether a destination reads well, and what to warn about.
/// It changes nothing.
pub async fn check(
    State(app): State<AppState>,
    s: Session,
    Json(b): Json<CheckBody>,
) -> AppResult<Response> {
    require_person(&s)?;
    let kind = KeyKind::parse(&b.kind).ok_or_else(|| AppError::bad("Which kind of key?"))?;
    let d = b.destination.read(Some(kind)).map_err(AppError::bad)?;
    if let Some(a) = &b.attempt {
        let (allowed, text) = a.judge(&d);
        return Ok(Json(json!({ "allowed": allowed, "text": text })).into_response());
    }
    if app
        .cfg
        .own_hosts()
        .iter()
        .any(|(_, own)| d.hosts().iter().any(|h| h.name() == own))
    {
        return Err(AppError::bad(
            "A key may not be sent to Keyholder, its broker or its vault.",
        ));
    }
    Ok(Json(json!({ "warnings": address_warnings(&app, &d).await })).into_response())
}

#[derive(Template)]
#[template(path = "key_destination.html")]
struct EditPage {
    c: Chrome,
    id: String,
    name: String,
    kind_value: &'static str,
    kind: &'static str,
    tier: Tier,
    brokerable: bool,
    has_one: bool,
    out_now: bool,
    dest: DestinationForm,
    warnings: Vec<String>,
}

/// `GET /keys/{id}/destination`. The change itself is the `key.destination` step-up.
pub async fn edit_page(
    State(app): State<AppState>,
    s: Session,
    Path(id): Path<String>,
) -> AppResult<Response> {
    if let Err(r) = person_or_redirect(&app, &s).await? {
        return Ok(r);
    }
    let key = KeyId::parse(&id).map_err(|_| AppError::NotFound)?;
    let id = key.to_string();
    let k = query::keys(app.store.pool())
        .await?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or(AppError::NotFound)?;
    let mut conn = app.store.pool().acquire().await?;
    let now = rows::current_destination(&mut conn, key)
        .await?
        .map(|d| d.destination);
    drop(conn);
    let warnings = match &now {
        Some(d) => address_warnings(&app, d).await,
        None => Vec::new(),
    };
    page(&EditPage {
        c: chrome(
            &app,
            format!("Where {} may be sent", k.name),
            "key-destination",
            &s,
        )
        .await?,
        id,
        name: k.name,
        kind_value: k.kind.as_str(),
        kind: fmt::kind(k.kind),
        tier: k.tier.into(),
        brokerable: brokerable(k.kind) && !k.canary,
        has_one: now.is_some(),
        out_now: k.out_now,
        dest: now
            .as_ref()
            .map_or_else(DestinationForm::read_only, DestinationForm::of),
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> DestinationForm {
        DestinationForm {
            hosts: "Forge.example\nhttps://git.example:3000/ , 10.0.0.5".into(),
            allow: "get head /**\n\n git-push /me/app \nGET /find?q".into(),
            deny: "GET /admin/**".into(),
            ..DestinationForm::read_only()
        }
    }

    #[test]
    fn a_form_reads_back_as_it_was_written() {
        let d = form().read(Some(KeyKind::Token)).unwrap();
        let hosts: Vec<String> = d.hosts().iter().map(ToString::to_string).collect();
        assert_eq!(hosts, ["forge.example", "git.example:3000", "10.0.0.5"]);
        assert_eq!(d.access().allow.len(), 3);
        let mut all = vec![(d, KeyKind::Token)];
        let mut f = form();
        f.sent_as = "header".into();
        f.header_name = "X-Api-Key".into();
        f.header_prefix = "token ".into();
        all.push((f.read(Some(KeyKind::ApiKey)).unwrap(), KeyKind::ApiKey));
        f.sent_as = "basic".into();
        f.basic_user = " me ".into();
        f.ca_pem = "\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n".into();
        all.push((f.read(Some(KeyKind::Password)).unwrap(), KeyKind::Password));
        f.sent_as = "login".into();
        all.push((f.read(Some(KeyKind::Login)).unwrap(), KeyKind::Login));
        for (d, kind) in all {
            assert_eq!(DestinationForm::of(&d).read(Some(kind)).unwrap(), d);
        }
    }

    #[test]
    fn a_wrong_form_says_what_is_wrong() {
        let wrong = |change: fn(&mut DestinationForm), says: &str| {
            let mut f = form();
            change(&mut f);
            let e = f.read(Some(KeyKind::Token)).unwrap_err();
            assert!(e.contains(says), "{e}");
        };
        wrong(|f| f.hosts = " ".into(), "which hosts");
        wrong(
            |f| f.hosts = "forge.example/api".into(),
            "forge.example/api",
        );
        wrong(|f| f.hosts = "http://forge.example".into(), "http://forge");
        wrong(|f| f.allow.clear(), "allowed to do");
        wrong(|f| f.allow = "GET /**\nSEND /x".into(), "SEND /x");
        wrong(|f| f.sent_as = "url".into(), "how the key is sent");
        wrong(|f| f.sent_as = "basic".into(), "username");
        wrong(
            |f| {
                f.sent_as = "header".into();
                f.header_name = "Host".into();
            },
            "header",
        );
        assert!(form().read(Some(KeyKind::SshKey)).is_err());
    }

    #[test]
    fn a_request_can_be_tried_against_the_rules() {
        let d = form().read(Some(KeyKind::Token)).unwrap();
        for (action, url, allowed, says) in [
            (
                "GET",
                "https://forge.example/user?page=2",
                false,
                "after the ?",
            ),
            (
                "GET",
                "https://forge.example/find?q=a",
                true,
                "GET /find ?q",
            ),
            ("GET", "forge.example", true, "GET HEAD /**"),
            (
                "GET",
                "https://forge.example/Admin/users",
                false,
                "GET /admin/**",
            ),
            ("POST", "https://forge.example/user", false, "It may"),
            (
                "git-push",
                "https://forge.example/me/app.git",
                true,
                "git-push /me/app",
            ),
            (
                "git-push",
                "https://forge.example/me/other",
                false,
                "It may",
            ),
            ("git-fetch", "https://forge.example/me/app", false, "It may"),
            ("GET", "https://evil.example/user", false, "that host"),
            (
                "GET",
                "https://forge.example/a/../admin/x",
                false,
                "more than one way",
            ),
            ("GET", "http://forge.example/user", false, "Refused"),
        ] {
            let a = Attempt {
                action: action.into(),
                url: url.into(),
            };
            let (ok, text) = a.judge(&d);
            assert_eq!(ok, allowed, "{action} {url}: {text}");
            assert!(text.contains(says), "{action} {url}: {text}");
        }
    }

    #[test]
    fn a_shared_address_is_a_warning_with_a_name() {
        let at = |n: &str, ips: &[&str]| {
            let ips = ips.iter().map(|i| i.parse().unwrap()).collect();
            (n.to_owned(), ips)
        };
        let own = [
            at("Keyholder", &["192.168.1.5", "fd00::5"]),
            at("the vault", &["192.168.1.6"]),
        ];
        let hosts = [
            at("forge.example", &["192.168.1.5"]),
            at("elsewhere.example", &["192.168.1.9"]),
            at("unknown.example", &[]),
        ];
        let w = shared(&hosts, &own);
        assert_eq!(w.len(), 1);
        assert!(w[0].starts_with("forge.example is at the same address as Keyholder."));
    }
}
