//! The vault layout Keyholder expects: one KV v2 mount keeping one version per key, five policies,
//! one token role, the audited request header and the audit devices. The owner's setup script creates it with an admin token
//! that Keyholder never sees; Keyholder only reads it back and compares (see [`crate::drift`]).
//!
//! The policy texts and the role are the files in `deploy/openbao/`, compiled in, so the setup
//! script and the drift check can never disagree.

use std::collections::BTreeMap;

use serde_json::Value;

/// The KV v2 mount.
pub const KV_MOUNT: &str = "kv";
/// The prefix under the mount that holds every lendable key. Nothing that must not be lent may
/// live under it.
pub const KEY_PREFIX: &str = "kh";
/// The token role loans are minted through.
pub const LOAN_ROLE: &str = "kh-loan";
/// The one policy a loan token carries.
pub const LOAN_POLICY: &str = "kh-loan-read";
/// The lending token's main policy.
pub const KEYHOLDER_POLICY: &str = "keyholder";
/// The lending token's second policy: its own health and renewal, and sealing.
pub const SELF_POLICY: &str = "kh-self";
/// The observer token's only policy: read-only access for the layout and drift checks.
pub const OBSERVE_POLICY: &str = "kh-observe";
/// The snapshot token's only policy: Raft snapshots and its own renewal.
pub const SNAPSHOT_POLICY: &str = "kh-snapshot";
/// Versions the KV mount keeps per key, so no loan can read a value from before a rotation.
pub const KV_MAX_VERSIONS: u64 = 1;
/// Request header that carries a use id into the audit log, unhashed.
pub const USE_HEADER: &str = "X-Keyholder-Use";

const ACCESSOR_PLACEHOLDER: &str = "@TOKEN_AUTH_ACCESSOR@";
const LOAN_POLICY_TEMPLATE: &str =
    include_str!("../../../deploy/openbao/policies/kh-loan-read.hcl");
const KEYHOLDER_POLICY_TEXT: &str = include_str!("../../../deploy/openbao/policies/keyholder.hcl");
const SELF_POLICY_TEXT: &str = include_str!("../../../deploy/openbao/policies/kh-self.hcl");
const SNAPSHOT_POLICY_TEXT: &str = include_str!("../../../deploy/openbao/policies/kh-snapshot.hcl");
const OBSERVE_POLICY_TEXT: &str = include_str!("../../../deploy/openbao/policies/kh-observe.hcl");
const LOAN_ROLE_JSON: &str = include_str!("../../../deploy/openbao/roles/kh-loan.json");

/// One audit device, as declared in the vault's server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDevice {
    /// Its path, such as `file/`.
    pub path: String,
    /// Its type, such as `file`, `socket` or `syslog`.
    pub kind: String,
    /// Options it must have, exactly so. The drift check also reports any other option that isn't harmless.
    pub options: BTreeMap<String, String>,
}

/// Where the vault writes its audit file, as `deploy/openbao/config.hcl` has it. This is the vault's own view of
/// the path, not Keyholder's.
pub const DEFAULT_AUDIT_FILE: &str = "/openbao/logs/audit.log";

/// The layout for one vault.
#[derive(Debug, Clone)]
pub struct Layout {
    /// Accessor of the `token/` auth mount, which the loan policy template names.
    pub token_auth_accessor: String,
    /// The audit devices the server configuration declares. At least one is required.
    pub audit_devices: Vec<AuditDevice>,
    /// Accept a server below version 2 (HashiCorp Vault 1.x). Off by default: on those, the strict
    /// key id check is the only guard against a glob alias (decision 0001).
    pub allow_weak_vault: bool,
}

impl Layout {
    /// The audit devices `deploy/openbao/config.hcl` declares.
    #[must_use]
    pub fn default_audit_devices() -> Vec<AuditDevice> {
        Self::audit_devices_with(DEFAULT_AUDIT_FILE)
    }

    /// The same two devices, for a vault that keeps its audit file somewhere else.
    #[must_use]
    pub fn audit_devices_with(audit_file: &str) -> Vec<AuditDevice> {
        [("file/", audit_file), ("stdout/", "stdout")]
            .map(|(path, to)| AuditDevice {
                path: path.into(),
                kind: "file".into(),
                options: [("file_path".into(), to.into())].into(),
            })
            .into()
    }

    /// The expected text of each policy, by name.
    #[must_use]
    pub fn policies(&self) -> [(&'static str, String); 5] {
        [
            (LOAN_POLICY, loan_policy(&self.token_auth_accessor)),
            (KEYHOLDER_POLICY, KEYHOLDER_POLICY_TEXT.to_owned()),
            (SELF_POLICY, SELF_POLICY_TEXT.to_owned()),
            (OBSERVE_POLICY, OBSERVE_POLICY_TEXT.to_owned()),
            (SNAPSHOT_POLICY, SNAPSHOT_POLICY_TEXT.to_owned()),
        ]
    }
}

/// The loan policy with the token auth accessor filled in.
#[must_use]
pub fn loan_policy(token_auth_accessor: &str) -> String {
    LOAN_POLICY_TEMPLATE.replace(ACCESSOR_PLACEHOLDER, token_auth_accessor)
}

/// The expected fields of the loan role, as the role read returns them.
///
/// # Panics
/// Never at run time: the compiled-in file is checked by a unit test.
#[must_use]
#[allow(clippy::expect_used)]
pub fn loan_role() -> serde_json::Map<String, Value> {
    serde_json::from_str(LOAN_ROLE_JSON).expect("deploy/openbao/roles/kh-loan.json is valid JSON")
}

/// A policy text reduced to what the vault acts on: comments, blank lines and indentation are
/// dropped and runs of spaces collapsed. Two texts that normalise the same are the same policy.
#[must_use]
pub fn normalize_policy(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_in_files_are_sane() {
        let role = loan_role();
        assert_eq!(role["allowed_policies"], serde_json::json!([LOAN_POLICY]));
        assert_eq!(role["orphan"], Value::Bool(true));
        assert_eq!(role["renewable"], Value::Bool(false));
        let p = loan_policy("auth_token_abc");
        assert!(p.contains("kv/data/kh/{{identity.entity.aliases.auth_token_abc.name}}"));
        assert!(normalize_policy(&p).contains("denied_parameters = { \"version\" = [] }"));
        assert!(!p.contains('@'));
        assert!(!normalize_policy(KEYHOLDER_POLICY_TEXT).contains("sys/policies"));
        assert!(!normalize_policy(KEYHOLDER_POLICY_TEXT).contains("\"read\""));
    }

    #[test]
    fn observe_policy_cannot_write_or_read_values() {
        let p = normalize_policy(OBSERVE_POLICY_TEXT);
        assert!(!p.contains("kv/data"));
        for line in p.lines() {
            let renew = line.starts_with("path \"auth/token/renew-self\"");
            assert!(renew || !line.contains("\"update\""), "{line}");
            assert!(!line.contains("sys/seal"), "{line}");
            assert!(
                !line.contains("create") && !line.contains("delete"),
                "{line}"
            );
        }
    }

    #[test]
    fn normalisation_ignores_layout_only() {
        let a = "# c\npath \"x\"  {\n   capabilities = [\"read\"]\n}\n\n";
        let b = "path \"x\" {\ncapabilities = [\"read\"]\n}";
        assert_eq!(normalize_policy(a), normalize_policy(b));
        assert_ne!(
            normalize_policy(a),
            normalize_policy("path \"x/*\" {\ncapabilities = [\"read\"]\n}")
        );
    }
}
