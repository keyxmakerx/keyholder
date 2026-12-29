//! The layout and drift checks (spec 4.1 step 3 and 4.7).
//!
//! Reads the vault's mounts, policies, the loan role, the audit devices, the audited headers and the
//! identity store, and lists every difference from [`Layout`]. Runs on the observer token
//! (`kh-observe`), never on the lending token. Nothing in a report is secret, so it can go into
//! events and alerts as it is.

use std::collections::{BTreeMap, BTreeSet};

use reqwest::Method;
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::client::VaultClient;
use crate::error::VaultError;
use crate::layout::{
    AuditDevice, KEYHOLDER_POLICY, KV_MAX_VERSIONS, KV_MOUNT, LOAN_ROLE, Layout, OBSERVE_POLICY,
    SELF_POLICY, USE_HEADER, loan_role, normalize_policy,
};

/// Most entities one check reads. Past this the report says so instead of reading on.
const MAX_ENTITIES: usize = 5000;

/// One difference between the vault and the expected layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drift {
    /// What is checked, such as `policy kh-loan-read`.
    pub what: String,
    /// What is wrong.
    pub detail: String,
}

/// The result of a check. Empty means the layout matches.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftReport {
    /// Every difference found.
    pub drift: Vec<Drift>,
}

impl DriftReport {
    /// Whether the vault matches the layout.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.drift.is_empty()
    }

    fn add(&mut self, what: impl Into<String>, detail: impl Into<String>) {
        self.drift.push(Drift {
            what: what.into(),
            detail: detail.into(),
        });
    }
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
}

#[derive(Deserialize)]
struct AuthMount {
    #[serde(rename = "type")]
    kind: String,
    accessor: String,
}

#[derive(Deserialize)]
struct Mount {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    options: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct PolicyText {
    policy: String,
}

#[derive(Deserialize)]
struct KvConfig {
    #[serde(default)]
    max_versions: u64,
}

#[derive(Deserialize)]
struct EntityList {
    #[serde(default)]
    key_info: BTreeMap<String, EntityInfo>,
}

#[derive(Deserialize)]
struct EntityInfo {
    #[serde(default)]
    aliases: Vec<EntityAlias>,
}

#[derive(Deserialize)]
struct EntityAlias {
    #[serde(default)]
    mount_accessor: String,
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct Entity {
    #[serde(default)]
    policies: Option<Vec<String>>,
    #[serde(default)]
    group_ids: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct AuditEntry {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    options: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct HeaderSetting {
    #[serde(default)]
    hmac: bool,
}

#[derive(Deserialize)]
struct Headers {
    #[serde(default)]
    headers: BTreeMap<String, HeaderSetting>,
}

impl VaultClient {
    /// The accessor of the `token/` auth mount, which the loan policy template needs.
    ///
    /// # Errors
    /// Any vault or transport error, or no token auth mount.
    pub async fn token_auth_accessor(&self) -> Result<String, VaultError> {
        let auths: Data<BTreeMap<String, AuthMount>> =
            self.call_json(Method::GET, "sys/auth", None).await?;
        match auths.data.get("token/") {
            Some(m) if m.kind == "token" => Ok(m.accessor.clone()),
            _ => Err(VaultError::Response {
                path: "sys/auth".into(),
                what: "no token auth mount",
            }),
        }
    }

    /// Compares the vault with the expected layout. A read that fails is itself reported as
    /// drift, so a check never passes because it could not look.
    pub async fn check_layout(&self, expected: &Layout) -> DriftReport {
        let mut report = DriftReport::default();

        if let Err(e) = self.check_server(expected.allow_weak_vault).await {
            report.add("server version", e.to_string());
        }

        match self.token_auth_accessor().await {
            Ok(a) if a == expected.token_auth_accessor => {}
            Ok(a) => report.add(
                "token auth mount",
                format!("accessor is {a}, expected {}", expected.token_auth_accessor),
            ),
            Err(e) => report.add("token auth mount", e.to_string()),
        }

        let config_path = format!("{KV_MOUNT}/config");
        match self
            .call_json::<Data<KvConfig>>(Method::GET, &config_path, None)
            .await
        {
            Ok(c) if c.data.max_versions == KV_MAX_VERSIONS => {}
            Ok(c) => report.add(
                format!("mount {KV_MOUNT}/"),
                format!(
                    "keeps {} versions, expected {KV_MAX_VERSIONS}",
                    c.data.max_versions
                ),
            ),
            Err(e) => report.add(format!("mount {KV_MOUNT}/ config"), e.to_string()),
        }

        let mount_path = format!("sys/mounts/{KV_MOUNT}");
        match self
            .call_json::<Value>(Method::GET, &mount_path, None)
            .await
        {
            Ok(v) => {
                let m = v.get("data").cloned().unwrap_or(v);
                match serde_json::from_value::<Mount>(m) {
                    Ok(m)
                        if m.kind == "kv"
                            && m.options
                                .as_ref()
                                .and_then(|o| o.get("version"))
                                .map(String::as_str)
                                == Some("2") => {}
                    Ok(_) => report.add(format!("mount {KV_MOUNT}/"), "is not KV version 2"),
                    Err(_) => report.add(format!("mount {KV_MOUNT}/"), "unreadable answer"),
                }
            }
            Err(e) => report.add(format!("mount {KV_MOUNT}/"), e.to_string()),
        }

        for (name, text) in expected.policies() {
            let path = format!("sys/policies/acl/{name}");
            match self
                .call_json::<Data<PolicyText>>(Method::GET, &path, None)
                .await
            {
                Ok(p) if normalize_policy(&p.data.policy) == normalize_policy(&text) => {}
                Ok(_) => report.add(
                    format!("policy {name}"),
                    "text differs from the expected policy",
                ),
                Err(e) if e.status() == Some(404) => {
                    report.add(format!("policy {name}"), "missing")
                }
                Err(e) => report.add(format!("policy {name}"), e.to_string()),
            }
        }

        let role_path = format!("auth/token/roles/{LOAN_ROLE}");
        match self
            .call_json::<Data<Map<String, Value>>>(Method::GET, &role_path, None)
            .await
        {
            Ok(r) => compare_role(&loan_role(), &r.data, &mut report),
            Err(e) => report.add(format!("role {LOAN_ROLE}"), e.to_string()),
        }

        match self
            .call_json::<Data<BTreeMap<String, AuditEntry>>>(Method::GET, "sys/audit", None)
            .await
        {
            Ok(a) => compare_audit(&expected.audit_devices, &a.data, &mut report),
            Err(e) => report.add("audit devices", e.to_string()),
        }

        match self
            .call_json::<Data<Headers>>(Method::GET, "sys/config/auditing/request-headers", None)
            .await
        {
            Ok(h) => match h.data.headers.get(&USE_HEADER.to_ascii_lowercase()) {
                Some(s) if !s.hmac => {}
                Some(_) => report.add(
                    format!("audited header {USE_HEADER}"),
                    "is HMAC'd; it must be plain",
                ),
                None => report.add(format!("audited header {USE_HEADER}"), "missing"),
            },
            Err(e) => report.add("audited headers", e.to_string()),
        }

        self.check_entities(&expected.token_auth_accessor, &mut report)
            .await;

        match self.lookup_self().await {
            Ok(t) => {
                if !same_policies(&t.policies, &[OBSERVE_POLICY]) {
                    report.add(
                        "observer token",
                        format!(
                            "policies are {:?}, expected [\"{OBSERVE_POLICY}\"]",
                            t.policies
                        ),
                    );
                }
            }
            Err(e) => report.add("observer token", e.to_string()),
        }

        report
    }
}

impl VaultClient {
    /// Flags every entity with a token-mount alias in the key namespace (`k_…`) that has policies
    /// or groups: those would be inherited by every loan of that key.
    async fn check_entities(&self, token_accessor: &str, report: &mut DriftReport) {
        let list = match self
            .call_json::<Data<EntityList>>(
                Method::from_bytes(b"LIST").unwrap_or(Method::GET),
                "identity/entity/id",
                None,
            )
            .await
        {
            Ok(l) => l.data.key_info,
            Err(e) if e.status() == Some(404) => return, // no entities yet
            Err(e) => {
                report.add("identity entities", e.to_string());
                return;
            }
        };
        let keyed: Vec<&String> = list
            .iter()
            .filter(|(_, info)| is_key_entity(info, token_accessor))
            .map(|(id, _)| id)
            .collect();
        for id in &keyed {
            for problem in alias_problems(&list[*id], token_accessor) {
                report.add(format!("entity {}", printable(id)), problem);
            }
        }
        if keyed.len() > MAX_ENTITIES {
            report.add(
                "identity entities",
                format!(
                    "{} key entities; only the first {MAX_ENTITIES} were checked",
                    keyed.len()
                ),
            );
        }
        for id in keyed.into_iter().take(MAX_ENTITIES) {
            if id.is_empty() || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
                report.add(
                    "identity entities",
                    "an entity id has unexpected characters",
                );
                continue;
            }
            let path = format!("identity/entity/id/{id}");
            match self
                .call_json::<Data<Entity>>(Method::GET, &path, None)
                .await
            {
                Ok(e) => {
                    let policies = e.data.policies.unwrap_or_default();
                    let groups = e.data.group_ids.unwrap_or_default();
                    if !policies.is_empty() || !groups.is_empty() {
                        report.add(
                            format!("entity {id}"),
                            format!("a key's entity has policies {policies:?} or groups {groups:?}; every loan of that key inherits them"),
                        );
                    }
                }
                Err(e) => report.add(format!("entity {id}"), e.to_string()),
            }
        }
    }
}

/// Whether an entity belongs to a key: it has a token-mount alias in the key namespace. Alias names
/// are matched case-insensitively by the vault, so the prefix test is too.
fn is_key_entity(info: &EntityInfo, token_accessor: &str) -> bool {
    info.aliases.iter().any(|a| {
        a.mount_accessor == token_accessor && a.name.to_ascii_lowercase().starts_with("k_")
    })
}

/// What is wrong with a key entity's aliases. A key entity must have exactly one alias, on the
/// token mount, whose name is a canonical key id, so the loan policy template resolves to exactly
/// `kv/data/kh/<that key id>`. Keyholder's own token cannot read the identity store, so this is the
/// only place the alias name behind a loan's entity is confirmed.
fn alias_problems(info: &EntityInfo, token_accessor: &str) -> Vec<String> {
    let mut out = Vec::new();
    if info.aliases.len() != 1 {
        out.push(format!(
            "a key's entity has {} aliases; it must have exactly one",
            info.aliases.len()
        ));
    }
    for a in &info.aliases {
        if a.mount_accessor != token_accessor {
            out.push("a key's entity has an alias on another auth mount".to_owned());
        } else if kh_core::id::KeyId::parse(&a.name)
            .map(|k| k.to_string())
            .ok()
            .as_deref()
            != Some(a.name.as_str())
        {
            out.push(format!(
                "alias {:?} is not a canonical key id, so its loans would not resolve to one key path",
                printable(&a.name)
            ));
        }
    }
    out
}

/// A name from the vault, cut to 64 characters with control characters dropped, for a report.
fn printable(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// Whether two policy lists hold the same names, ignoring order.
pub(crate) fn same_policies(got: &[String], want: &[&str]) -> bool {
    let got: BTreeSet<&str> = got.iter().map(String::as_str).collect();
    let want: BTreeSet<&str> = want.iter().copied().collect();
    got == want
}

/// The policies Keyholder's lending token must have, and nothing else.
pub const LENDING_POLICIES: [&str; 2] = [KEYHOLDER_POLICY, SELF_POLICY];

fn compare_role(want: &Map<String, Value>, got: &Map<String, Value>, report: &mut DriftReport) {
    let as_set = |v: &Value| -> Option<BTreeSet<String>> {
        match v {
            Value::Null => Some(BTreeSet::new()),
            Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_owned)).collect(),
            _ => None,
        }
    };
    for (field, w) in want {
        let g = got.get(field).unwrap_or(&Value::Null);
        let same = match (w, g) {
            (Value::Array(_), _) => as_set(w) == as_set(g),
            _ => w == g,
        };
        if !same {
            report.add(
                format!("role {LOAN_ROLE}"),
                format!("{field} is {g}, expected {w}"),
            );
        }
    }
}

fn compare_audit(
    want: &[AuditDevice],
    got: &BTreeMap<String, AuditEntry>,
    report: &mut DriftReport,
) {
    if want.is_empty() {
        report.add(
            "audit devices",
            "the layout declares none; at least one is required",
        );
    }
    for d in want {
        match got.get(&d.path) {
            Some(e) if e.kind == d.kind => {
                for detail in option_problems(d, e.options.as_ref()) {
                    report.add(format!("audit device {}", d.path), detail);
                }
            }
            Some(e) => report.add(
                format!("audit device {}", d.path),
                format!("is {}, expected {}", e.kind, d.kind),
            ),
            None => report.add(format!("audit device {}", d.path), "missing"),
        }
    }
    for (path, e) in got {
        if !want.iter().any(|d| &d.path == path) {
            report.add(
                format!("audit device {path}"),
                format!("unexpected {} device", e.kind),
            );
        }
    }
}

/// What is wrong with a device's options: a wanted one that is missing or different, such as a `file_path` that
/// leads the log away, or one that isn't known to be harmless, such as `log_raw`, which writes values in plain text,
/// or a filter that leaves entries out.
fn option_problems(want: &AuditDevice, got: Option<&BTreeMap<String, Value>>) -> Vec<String> {
    // The vault gives every option as text, whatever was written in its configuration.
    let text = |v: &Value| v.as_str().map_or_else(|| v.to_string(), str::to_owned);
    let got: BTreeMap<&str, String> = got
        .into_iter()
        .flatten()
        .map(|(k, v)| (k.as_str(), text(v)))
        .collect();
    let mut out = Vec::new();
    for (name, value) in &want.options {
        match got.get(name.as_str()) {
            Some(g) if g == value => {}
            Some(g) => out.push(format!("{name} is {:?}, expected {value:?}", printable(g))),
            None => out.push(format!("has no {name}, expected {value:?}")),
        }
    }
    for (name, value) in got {
        if !want.options.contains_key(name) && !harmless(name, &value) {
            out.push(format!(
                "has an option that isn't expected: {} is {:?}",
                printable(name),
                printable(&value)
            ));
        }
    }
    out
}

/// Options that take nothing out of the log and put no value in it. An accessor in plain text names a token but can't
/// use it, and the audit match needs it so.
fn harmless(name: &str, value: &str) -> bool {
    match name {
        "mode" | "hmac_accessor" => true,
        "log_raw" | "elide_list_responses" => matches!(value, "false" | "0"),
        "format" => value == "json",
        "prefix" => value.is_empty(),
        _ => false,
    }
}

/// One scheduled drift check.
#[derive(Debug, Clone)]
pub struct DriftRun {
    /// When the check finished.
    pub at: std::time::SystemTime,
    /// What it found.
    pub report: DriftReport,
    /// Whether the findings differ from the previous run (the first run counts as changed when it
    /// is not clean). Alert when this is true and the report is not clean; record "drift cleared"
    /// when it is true and the report is clean.
    pub changed: bool,
}

/// Runs the layout check every `every` (hourly in production) with the observer client, and sends
/// each result. Stops when the receiver is dropped.
#[must_use]
pub fn schedule_drift(
    observer: std::sync::Arc<VaultClient>,
    expected: Layout,
    every: std::time::Duration,
) -> tokio::sync::mpsc::Receiver<DriftRun> {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        let mut last: Option<DriftReport> = None;
        loop {
            let report = observer.check_layout(&expected).await;
            let changed = match &last {
                Some(prev) => prev != &report,
                None => !report.is_clean(),
            };
            last = Some(report.clone());
            let run = DriftRun {
                at: std::time::SystemTime::now(),
                report,
                changed,
            };
            if tx.send(run).await.is_err() {
                return;
            }
            tokio::select! {
                () = tokio::time::sleep(every) => {}
                () = tx.closed() => return,
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn role_comparison() {
        let want = loan_role();
        let mut got = want.clone();
        got.insert("disallowed_policies".into(), json!(["root", "default"]));
        got.insert("allowed_policies_glob".into(), Value::Null);
        got.insert("token_bound_cidrs".into(), json!([]));
        let mut r = DriftReport::default();
        compare_role(&want, &got, &mut r);
        assert!(r.is_clean(), "{r:?}");

        got.insert("allowed_entity_aliases".into(), json!(["*"]));
        got.insert("orphan".into(), json!(false));
        got.remove("token_explicit_max_ttl");
        compare_role(&want, &got, &mut r);
        assert_eq!(r.drift.len(), 3, "{r:?}");
    }

    #[test]
    fn key_entity_aliases_must_be_one_canonical_key_id() {
        let alias = |acc: &str, name: &str| EntityAlias {
            mount_accessor: acc.into(),
            name: name.into(),
        };
        let good = EntityInfo {
            aliases: vec![alias("tok", "k_01jfq2z8x3m4n5p6q7r8s9t0vw")],
        };
        assert!(is_key_entity(&good, "tok"));
        assert!(alias_problems(&good, "tok").is_empty());
        for bad in [
            "k_*",
            "K_01JFQ2Z8X3M4N5P6Q7R8S9T0VW",
            "k_a/x",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vw/..",
        ] {
            let e = EntityInfo {
                aliases: vec![alias("tok", bad)],
            };
            assert!(is_key_entity(&e, "tok"), "{bad}");
            assert_eq!(alias_problems(&e, "tok").len(), 1, "{bad}");
        }
        let two = EntityInfo {
            aliases: vec![
                alias("tok", "k_01jfq2z8x3m4n5p6q7r8s9t0vw"),
                alias("userpass", "alice"),
            ],
        };
        assert_eq!(alias_problems(&two, "tok").len(), 2);
        let person = EntityInfo {
            aliases: vec![alias("userpass", "k_alice")],
        };
        assert!(!is_key_entity(&person, "tok"));
    }

    #[test]
    fn audit_comparison() {
        let entry = |v: Value| serde_json::from_value::<AuditEntry>(v).unwrap();
        // As a vault with deploy/openbao/config.hcl answers.
        let whole = || -> BTreeMap<String, AuditEntry> {
            [
                (
                    "file/".to_owned(),
                    entry(json!({
                        "type": "file", "path": "file/", "description": "Local audit log", "local": false,
                        "options": { "file_path": "/openbao/logs/audit.log", "mode": "0640", "hmac_accessor": "false" },
                    })),
                ),
                (
                    "stdout/".to_owned(),
                    entry(json!({ "type": "file", "options": { "file_path": "stdout" } })),
                ),
            ]
            .into()
        };
        let compare = |want: &[AuditDevice], got: &BTreeMap<String, AuditEntry>| {
            let mut r = DriftReport::default();
            compare_audit(want, got, &mut r);
            r.drift
        };
        let want = Layout::default_audit_devices();
        assert_eq!(compare(&want, &whole()), []);
        assert_eq!(
            compare(&Layout::audit_devices_with("/x"), &whole()).len(),
            1
        );

        let mut got = whole();
        got.remove("stdout/");
        got.insert("evil/".into(), entry(json!({ "type": "socket" })));
        assert_eq!(compare(&want, &got).len(), 2);
        assert!(!compare(&[], &BTreeMap::new()).is_empty());

        for (options, says) in [
            (
                json!({ "file_path": "/dev/null" }),
                "file_path is \"/dev/null\"",
            ),
            (json!({ "file_path": "discard" }), "file_path is"),
            (json!({}), "has no file_path"),
            (Value::Null, "has no file_path"),
            (
                json!({ "file_path": "/openbao/logs/audit.log", "log_raw": "true" }),
                "log_raw",
            ),
            (
                json!({ "file_path": "/openbao/logs/audit.log", "log_raw": true }),
                "log_raw",
            ),
            (
                json!({ "file_path": "/openbao/logs/audit.log", "filter": "mount_type != kv" }),
                "filter",
            ),
            (
                json!({ "file_path": "/openbao/logs/audit.log", "elide_list_responses": "true" }),
                "elide",
            ),
            (
                json!({ "file_path": "/openbao/logs/audit.log", "prefix": "x" }),
                "prefix",
            ),
        ] {
            let mut got = whole();
            got.insert(
                "file/".into(),
                entry(json!({ "type": "file", "options": options })),
            );
            let drift = compare(&want, &got);
            assert_eq!(drift.len(), 1, "{options}: {drift:?}");
            assert_eq!(drift[0].what, "audit device file/");
            assert!(drift[0].detail.contains(says), "{options}: {drift:?}");
        }
        let mut got = whole();
        got.insert(
            "file/".into(),
            entry(json!({ "type": "file", "options": {
                "file_path": "/openbao/logs/audit.log", "mode": "0600", "log_raw": "false", "format": "json",
            } })),
        );
        assert_eq!(compare(&want, &got), []);
    }
}
