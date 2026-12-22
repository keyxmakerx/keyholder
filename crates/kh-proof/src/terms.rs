//! The terms a passkey signs, and the challenge derived from them.

use sha2::{Digest, Sha256};

/// The exact terms of one step-up, in a fixed order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub action: &'static str,
    pub fields: Vec<(&'static str, String)>,
}

impl Terms {
    pub fn new(action: &'static str) -> Self {
        Self {
            action,
            fields: Vec::new(),
        }
    }

    pub fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.fields.push((key, value.into()));
        self
    }

    /// The canonical text: a JSON array of `[key, value]` pairs, action first.
    pub fn text(&self) -> String {
        let mut pairs: Vec<[&str; 2]> = vec![["action", self.action]];
        pairs.extend(self.fields.iter().map(|(k, v)| [*k, v.as_str()]));
        serde_json::to_string(&pairs).unwrap_or_default()
    }

    pub fn hash(&self) -> [u8; 32] {
        terms_hash(&self.text())
    }
}

pub fn terms_hash(text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"keyholder.terms.v1\0");
    h.update(text.as_bytes());
    h.finalize().into()
}

pub fn challenge(terms_hash: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"keyholder.step_up.v1\0");
    h.update(terms_hash);
    h.update(nonce);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_are_canonical_and_ordered() {
        let a = Terms::new("passkey.remove")
            .with("passkey", "pk_1")
            .with("nickname", "Phone");
        assert_eq!(
            a.text(),
            r#"[["action","passkey.remove"],["passkey","pk_1"],["nickname","Phone"]]"#
        );
        let b = Terms::new("passkey.remove")
            .with("passkey", "pk_2")
            .with("nickname", "Phone");
        assert_ne!(a.hash(), b.hash());
        // A value cannot smuggle in another field: JSON escaping keeps it one string.
        let c = Terms::new("passkey.remove").with("passkey", r#"pk_1"],["nickname","Phone"#);
        assert_ne!(a.text(), c.text());
    }

    #[test]
    fn challenge_depends_on_terms_and_nonce() {
        let t1 = Terms::new("passkey.add").with("nickname", "A").hash();
        let t2 = Terms::new("passkey.add").with("nickname", "B").hash();
        let n1 = [1u8; 32];
        let n2 = [2u8; 32];
        assert_ne!(challenge(&t1, &n1), challenge(&t2, &n1));
        assert_ne!(challenge(&t1, &n1), challenge(&t1, &n2));
        assert_eq!(challenge(&t1, &n1), challenge(&t1, &n1));
    }

    /// Computed independently with Python's hashlib. Changing the encoding breaks every stored proof and
    /// every installed helper.
    #[test]
    fn encoding_is_pinned() {
        let th = Terms::new("passkey.remove").with("passkey", "pk_1").hash();
        assert_eq!(
            hex(&th),
            "e7ca3c26d4c0336aa20054a21ca88e1f9e421d0ba5acbd169e4556cb74db436f"
        );
        assert_eq!(
            hex(&challenge(&th, &[7; 32])),
            "55b674e4af7f12d5629994efabc86b3baff69a20b0cb3d302d8a3f6deac5ec3f"
        );
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
