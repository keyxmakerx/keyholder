//! Keyholder's note of how far its own event log goes, kept in the vault.
//!
//! The note is the *name* of an entry under `kv/data/kh/mark/`, not its value: Keyholder's token can list names there
//! and can't read a value (decision 0001), so this needs no new right and no change to the vault's layout. A loan token
//! can't reach the entry either, since the loan policy resolves to one key id. Nothing in the note is secret.

use reqwest::Method;
use serde::Deserialize;

use crate::client::{VaultClient, ok};
use crate::error::VaultError;
use crate::layout::{KEY_PREFIX, KV_MOUNT};

/// The folder under the key prefix. Key ids start with `k_`, so none can be called this.
const FOLDER: &str = "mark";
/// Written for "no recovery code".
const NO_CODE: &str = "none";

/// How far an event log went.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Mark {
    /// The run of notes. A person who puts an older copy back starts the next one.
    pub epoch: i64,
    /// The newest event.
    pub seq: i64,
    /// Its hash, as 64 lower-case hex digits.
    pub hash: String,
    /// The id of the recovery code that was valid then.
    pub code: Option<String>,
}

impl Mark {
    fn name(&self) -> String {
        let code = self.code.as_deref().unwrap_or(NO_CODE);
        format!("{}-{}-{}-{code}", self.epoch, self.seq, self.hash)
    }

    /// Reads a name back. Only exactly what [`Mark::name`] writes is taken.
    fn parse(name: &str) -> Option<Self> {
        let mut parts = name.split('-');
        let (epoch, seq, hash, code) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        let m = Self {
            epoch: epoch.parse().ok().filter(|n| *n >= 0)?,
            seq: seq.parse().ok().filter(|n| *n >= 1)?,
            hash: hash.to_owned(),
            code: (code != NO_CODE).then(|| code.to_owned()),
        };
        (m.is_sound() && m.name() == name).then_some(m)
    }

    fn is_sound(&self) -> bool {
        let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
        self.hash.len() == 64
            && self.hash.bytes().all(hex)
            && self.code.as_deref().is_none_or(|c| {
                c != NO_CODE
                    && (1..=64).contains(&c.len())
                    && c.bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            })
    }
}

#[derive(Deserialize)]
struct Listing {
    data: Keys,
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<String>,
}

fn listing_path() -> String {
    format!("{KV_MOUNT}/metadata/{KEY_PREFIX}/{FOLDER}/")
}

impl VaultClient {
    /// The names in the folder, oldest first.
    async fn marks(&self) -> Result<Vec<Mark>, VaultError> {
        let path = listing_path();
        let list = Method::from_bytes(b"LIST").unwrap_or(Method::GET);
        let answer = self.call(list, &path, None).await?;
        if answer.status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let answer = ok(answer, &path)?;
        let bad = |what| VaultError::Response {
            path: path.clone(),
            what,
        };
        let names: Listing = serde_json::from_slice(&answer.body)
            .map_err(|_| bad("body is not the expected JSON"))?;
        // A name that makes no sense is not passed over: it may stand for a newer note.
        let mut marks = names
            .data
            .keys
            .iter()
            .map(|n| Mark::parse(n))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| bad("an entry there is not Keyholder's"))?;
        marks.sort();
        Ok(marks)
    }

    /// The newest note, if there is one.
    ///
    /// # Errors
    /// Any vault or transport error, or an entry in the folder that Keyholder did not write.
    pub async fn newest_mark(&self) -> Result<Option<Mark>, VaultError> {
        Ok(self.marks().await?.pop())
    }

    /// Leaves a note, then deletes the others. If it stops in between, the newest one still counts.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn leave_mark(&self, mark: &Mark) -> Result<(), VaultError> {
        if !mark.is_sound() {
            return Err(VaultError::InvalidId("mark"));
        }
        let name = mark.name();
        let path = format!("{KV_MOUNT}/data/{KEY_PREFIX}/{FOLDER}/{name}");
        let body = br#"{"data":{"note":"the name of this entry is the note"}}"#;
        ok(self.call(Method::POST, &path, Some(body)).await?, &path)?;
        for old in self.marks().await?.iter().filter(|m| *m != mark) {
            let path = format!("{}{}", listing_path(), old.name());
            ok(self.call(Method::DELETE, &path, None).await?, &path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn mark(epoch: i64, seq: i64, code: Option<&str>) -> Mark {
        Mark {
            epoch,
            seq,
            hash: "0a".repeat(32),
            code: code.map(str::to_owned),
        }
    }

    #[test]
    fn names_round_trip_and_nothing_else_is_taken() {
        for m in [
            mark(0, 1, None),
            mark(3, 12_345, Some("rc_01jfq2z8x3m4n5p6q7r8s9t0vw")),
        ] {
            assert_eq!(Mark::parse(&m.name()), Some(m));
        }
        let hash = "0a".repeat(32);
        for bad in [
            String::new(),
            "k_01jfq2z8x3m4n5p6q7r8s9t0vw".into(),
            format!("0-0-{hash}-none"),
            format!("0-01-{hash}-none"),
            format!("+0-1-{hash}-none"),
            format!("0-1-{}-none", hash.to_uppercase()),
            format!("0-1-{hash}"),
            format!("0-1-{hash}-"),
            format!("0-1-{hash}-none-x"),
            format!("0-1-{hash}-a/b"),
        ] {
            assert_eq!(Mark::parse(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_later_run_is_newer_than_a_longer_log() {
        assert!(mark(1, 5, None) > mark(0, 900, None));
        assert!(mark(1, 10, None) > mark(1, 9, None));
    }
}
