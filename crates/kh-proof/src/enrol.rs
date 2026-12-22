//! How a machine's helper and Keyholder meet for the first time (decision 0003, "Enrolment").
//!
//! The owner reads a one-time code from Keyholder and types it at the machine. The code is never sent. Both sides
//! use it as an HMAC key: the helper proves it knows the code, Keyholder's answer proves the same, and both work
//! out the machine's token from it, so the token isn't sent either. Someone on the network who doesn't know the
//! code can't swap the passkeys in the answer. Each use of the code is under its own label.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use kh_core::id::{HostId, PersonId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rs_core::proto::Credential;
use zeroize::Zeroizing;

/// What every machine token starts with.
pub const HOST_TOKEN_PREFIX: &str = "khh_";
/// The most bytes an answer may have.
pub const MAX_ANSWER_BYTES: usize = 256 * 1024;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HELLO: &[u8] = b"keyholder.enrol.hello.v1\0";
const ANSWER: &[u8] = b"keyholder.enrol.answer.v1\0";
const TOKEN: &[u8] = b"keyholder.enrol.token.v1\0";

/// A one-time enrolment code: 80 random bits, shown as four groups of four.
#[derive(Clone)]
pub struct Code(Zeroizing<String>);

impl std::fmt::Debug for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code([redacted])")
    }
}

impl Code {
    /// The code for these random bytes.
    #[must_use]
    pub fn new(random: [u8; 10]) -> Self {
        let mut n = random.iter().fold(0u128, |n, b| (n << 8) | u128::from(*b));
        let mut out = [0u8; 16];
        for c in out.iter_mut().rev() {
            *c = ALPHABET[usize::try_from(n & 31).unwrap_or(0)];
            n >>= 5;
        }
        Self(Zeroizing::new(out.iter().map(|b| char::from(*b)).collect()))
    }

    /// Reads a code as a person types it: any case, with or without dashes and spaces, and with `O`, `I` and `L`
    /// taken for the digits they look like.
    #[must_use]
    pub fn parse(typed: &str) -> Option<Self> {
        let mut out = Zeroizing::new(String::with_capacity(16));
        for c in typed.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            if out.len() == 16 || !u8::try_from(c).is_ok_and(|b| ALPHABET.contains(&b)) {
                return None;
            }
            out.push(c);
        }
        (out.len() == 16).then_some(Self(out))
    }

    /// The code as it is shown.
    #[must_use]
    pub fn shown(&self) -> Zeroizing<String> {
        let c = self.0.as_str();
        Zeroizing::new(format!(
            "{}-{}-{}-{}",
            &c[..4],
            &c[4..8],
            &c[8..12],
            &c[12..]
        ))
    }

    fn mac(&self, label: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
        // HMAC takes a key of any length, so this can't fail.
        #[allow(clippy::expect_used)]
        let mut m = Hmac::<Sha256>::new_from_slice(self.0.as_bytes()).expect("any key length");
        m.update(label);
        for p in parts {
            m.update(p);
        }
        m
    }

    /// The helper's proof that it knows the code, over its own random number.
    #[must_use]
    pub fn hello(&self, helper_random: &[u8; 32]) -> [u8; 32] {
        self.mac(HELLO, &[helper_random])
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether `proof` is the helper's, in constant time.
    #[must_use]
    pub fn check_hello(&self, helper_random: &[u8; 32], proof: &[u8]) -> bool {
        self.mac(HELLO, &[helper_random])
            .verify_slice(proof)
            .is_ok()
    }

    /// Keyholder's proof over its answer. It covers the helper's random number, so an old answer can't be replayed.
    #[must_use]
    pub fn sign_answer(&self, helper_random: &[u8; 32], answer: &str) -> [u8; 32] {
        self.mac(ANSWER, &[helper_random, answer.as_bytes()])
            .finalize()
            .into_bytes()
            .into()
    }

    /// Whether Keyholder wrote this answer to this helper. Check it before reading the answer.
    #[must_use]
    pub fn check_answer(&self, helper_random: &[u8; 32], answer: &str, proof: &[u8]) -> bool {
        self.mac(ANSWER, &[helper_random, answer.as_bytes()])
            .verify_slice(proof)
            .is_ok()
    }

    /// The machine's token. Each side works it out for itself.
    #[must_use]
    pub fn host_token(
        &self,
        helper_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Zeroizing<String> {
        let raw: Zeroizing<[u8; 32]> = Zeroizing::new(
            self.mac(TOKEN, &[helper_random, server_random])
                .finalize()
                .into_bytes()
                .into(),
        );
        let b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(raw.as_slice()));
        Zeroizing::new(format!("{HOST_TOKEN_PREFIX}{}", b64.as_str()))
    }
}

/// A passkey a helper trusts. It is a public key and nothing secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// Keyholder's id for it.
    pub id: String,
    /// The owner it belongs to.
    pub person: PersonId,
    /// What the owner calls it.
    pub nickname: String,
    /// The public key.
    pub credential: Credential,
}

impl TrustedKey {
    /// What the owner compares between the web app and the machine.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.credential)
    }
}

/// SHA-256 over a passkey's id and public key, in groups of four hex digits.
#[must_use]
pub fn fingerprint(c: &Credential) -> String {
    let mut h = Sha256::new();
    h.update(b"keyholder.passkey.v1\0");
    let id: &[u8] = c.cred_id.as_ref();
    h.update((id.len() as u64).to_be_bytes());
    h.update(id);
    h.update(serde_json::to_vec(&c.cred).unwrap_or_default());
    let hex: Vec<String> = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    hex.chunks(2)
        .map(<[String]>::concat)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Everything the helper learns when it enrols.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    /// This machine.
    pub host: HostId,
    /// What the owner calls it.
    pub name: String,
    /// The origin that passkeys sign for.
    pub origin: String,
    /// The passkey domain.
    pub rp_id: String,
    /// The owners' passkeys.
    pub passkeys: Vec<TrustedKey>,
    /// Keyholder's random number, in hex.
    pub server_random: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn codes_read_back_as_people_type_them() {
        let c = Code::new([0xff; 10]);
        assert_eq!(c.shown().as_str(), "ZZZZ-ZZZZ-ZZZZ-ZZZZ");
        assert_eq!(
            Code::new([0, 0, 0, 0, 0, 0, 0, 0, 0, 1]).shown().as_str(),
            "0000-0000-0000-0001"
        );
        let c = Code::parse(" abcd-efgh jkmn-01Oi").unwrap();
        assert_eq!(c.shown().as_str(), "ABCD-EFGH-JKMN-0101");
        for bad in [
            "",
            "ABCD-EFGH-JKMN-010",
            "ABCD-EFGH-JKMN-01010",
            "ABCD-EFGH-JKMN-010U",
        ] {
            assert!(Code::parse(bad).is_none(), "{bad:?}");
        }
        assert_eq!(format!("{c:?}"), "Code([redacted])");
    }

    #[test]
    fn each_proof_is_good_for_one_thing_only() {
        let c = Code::new([7; 10]);
        let other = Code::new([8; 10]);
        let (h, s) = ([1u8; 32], [2u8; 32]);
        let hello = c.hello(&h);
        assert!(c.check_hello(&h, &hello));
        assert!(!c.check_hello(&s, &hello));
        assert!(!other.check_hello(&h, &hello));
        assert!(!c.check_hello(&h, &hello[..16]));
        let proof = c.sign_answer(&h, "{}");
        assert!(c.check_answer(&h, "{}", &proof));
        assert!(!c.check_answer(&h, "{ }", &proof));
        assert!(!c.check_answer(&s, "{}", &proof));
        assert!(!c.check_answer(&h, "", &hello));
        let token = c.host_token(&h, &s);
        assert!(token.starts_with("khh_") && token.len() == 47);
        assert_ne!(token, c.host_token(&s, &h));
        assert_ne!(token, other.host_token(&h, &s));
    }
}
