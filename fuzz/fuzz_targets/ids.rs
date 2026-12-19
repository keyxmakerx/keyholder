//! Ids: parsing never panics, accepted ids are canonical and round-trip,
//! and an accepted key id is safe as an OpenBao entity alias.
#![no_main]

use kh_core::id::{KeyId, Ulid};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: (&str, u64, [u8; 10])| {
    let (s, ms, rnd) = input;
    if let Ok(id) = KeyId::parse(s) {
        assert_eq!(id.to_string(), s, "only the canonical form is accepted");
        assert_eq!(s.len(), KeyId::LEN);
        assert!(
            s.bytes()
                .all(|b| b == b'_' || b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert!(!s.contains('*') && !s.contains('/'));
        assert_eq!(s.to_ascii_lowercase(), s);
    }
    if let Ok(u) = Ulid::decode(s) {
        assert_eq!(u.to_string(), s);
    }
    if let Some(id) = KeyId::from_parts(ms, rnd) {
        let text = id.to_string();
        assert_eq!(KeyId::parse(&text), Ok(id));
        assert_eq!(id.ulid().unix_ms(), ms);
        // Upper case is never accepted, because aliases are case-insensitive.
        let upper = format!("k_{}", text[2..].to_ascii_uppercase());
        if upper != text {
            assert!(KeyId::parse(&upper).is_err());
        }
    }
});
