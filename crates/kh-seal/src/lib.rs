//! Seals the value of a delivery to the one-time key of the machine's helper (decision 0007).
//!
//! The broker seals and `kh-hostd` opens. It is HPKE's base mode (RFC 9180) with one suite only: X25519, HKDF-SHA256 and
//! ChaCha20-Poly1305. The machine, the delivery and the document that the owner signed are bound in, so what is sealed
//! for one delivery opens for no other.
//!
//! Base mode says who can read, not who wrote: anyone who knows the public key can seal something to it.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable as _, Kem, OpModeR, OpModeS, Serializable as _};
use kh_core::id::{DeliveryId, HostId};
use std::fmt;
use zeroize::Zeroizing;

type Suite = X25519HkdfSha256;

/// The most bytes a value may have.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;
/// Values are filled up to a multiple of this, so that what is sealed doesn't show how long the value is.
const BLOCK: usize = 1024;
/// The bytes of the encapsulated key, in front of the rest.
const KEY_BYTES: usize = 32;
/// The bytes of the value's length, in front of the value.
const LENGTH_BYTES: usize = 4;
/// The bytes of the tag, at the end.
const TAG_BYTES: usize = 16;
/// The most bytes that something sealed may have.
pub const MAX_SEALED_BYTES: usize = KEY_BYTES + MAX_VALUE_BYTES + BLOCK + TAG_BYTES;

/// What a sealed value is for.
#[derive(Debug, Clone, Copy)]
pub struct Purpose<'a> {
    /// The machine.
    pub host: HostId,
    /// The delivery.
    pub delivery: DeliveryId,
    /// The document that the owner signed, byte for byte.
    pub document: &'a str,
}

impl Purpose<'_> {
    /// The ids have a fixed length and no NUL, and the document comes last, so this reads in one way only.
    fn info(&self) -> Vec<u8> {
        let mut out = b"keyholder.delivery.v1\0".to_vec();
        for part in [self.host.to_string(), self.delivery.to_string()] {
            out.extend_from_slice(part.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(self.document.as_bytes());
        out
    }
}

/// Why a value can't be sealed or opened. It never says more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The value is empty or too long.
    Size,
    /// The public key can't be used.
    Key,
    /// It wasn't sealed to this key for this purpose, or was changed.
    Open,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Size => "the value is empty or too long to deliver",
            Self::Key => "the machine's one-time key can't be used",
            Self::Open => "the sealed value was not made for this delivery",
        })
    }
}

impl std::error::Error for SealError {}

/// Seals `value` to `public`. What comes out may be seen by anyone.
///
/// # Errors
///
/// [`SealError::Size`] or [`SealError::Key`].
pub fn seal(public: &[u8; 32], purpose: Purpose<'_>, value: &[u8]) -> Result<Vec<u8>, SealError> {
    if !(1..=MAX_VALUE_BYTES).contains(&value.len()) {
        return Err(SealError::Size);
    }
    let public = <Suite as Kem>::PublicKey::from_bytes(public).map_err(|_| SealError::Key)?;
    let length = u32::try_from(value.len()).map_err(|_| SealError::Size)?;
    let filled = (LENGTH_BYTES + value.len()).next_multiple_of(BLOCK);
    // Its whole size at once, so that growing it leaves no copy of the value behind.
    let mut plain = Zeroizing::new(vec![0; filled]);
    plain[..LENGTH_BYTES].copy_from_slice(&length.to_be_bytes());
    plain[LENGTH_BYTES..LENGTH_BYTES + value.len()].copy_from_slice(value);
    let (key, sealed) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
        &OpModeS::Base,
        &public,
        &purpose.info(),
        &plain,
        b"",
    )
    // A public key of low order ends here.
    .map_err(|_| SealError::Key)?;
    let mut out = key.to_bytes().to_vec();
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The helper's key for one delivery. It is only ever in memory, opens once, and is wiped when dropped.
pub struct OneTimeKey {
    private: <Suite as Kem>::PrivateKey,
    public: [u8; 32],
}

impl fmt::Debug for OneTimeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OneTimeKey(redacted)")
    }
}

impl OneTimeKey {
    /// A new key from the system's randomness.
    ///
    /// # Panics
    ///
    /// If the system has no randomness to give.
    #[must_use]
    pub fn generate() -> Self {
        let (private, public) = Suite::gen_keypair();
        Self {
            private,
            public: public.to_bytes().into(),
        }
    }

    /// The public key, which goes into the document that the owner signs.
    #[must_use]
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Opens what was sealed to this key. The key is gone afterwards, whether it worked or not.
    ///
    /// # Errors
    ///
    /// [`SealError::Open`].
    pub fn open(
        self,
        purpose: Purpose<'_>,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        if sealed.len() > MAX_SEALED_BYTES {
            return Err(SealError::Open);
        }
        let (key, sealed) = sealed.split_at_checked(KEY_BYTES).ok_or(SealError::Open)?;
        let key = <Suite as Kem>::EncappedKey::from_bytes(key).map_err(|_| SealError::Open)?;
        let plain = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Base,
            &self.private,
            &key,
            &purpose.info(),
            sealed,
            b"",
        )
        .map(Zeroizing::new)
        .map_err(|_| SealError::Open)?;
        let (length, rest) = plain
            .split_first_chunk::<LENGTH_BYTES>()
            .ok_or(SealError::Open)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| SealError::Open)?;
        let value = rest
            .get(..length)
            .filter(|v| (1..=MAX_VALUE_BYTES).contains(&v.len()))
            .ok_or(SealError::Open)?;
        Ok(Zeroizing::new(value.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    fn purpose(document: &str) -> Purpose<'_> {
        Purpose {
            host: HostId::from_parts(1, [1; 10]).unwrap(),
            delivery: DeliveryId::from_parts(1, [2; 10]).unwrap(),
            document,
        }
    }

    #[test]
    fn a_value_comes_back_whole() {
        for value in [&b"x"[..], &[0; 1020], &[7; 1021], &[9; MAX_VALUE_BYTES]] {
            let key = OneTimeKey::generate();
            let sealed = seal(key.public(), purpose("doc"), value).unwrap();
            assert!(sealed.len() <= MAX_SEALED_BYTES);
            assert_eq!(*key.open(purpose("doc"), &sealed).unwrap(), value);
        }
    }

    #[test]
    fn what_is_sealed_hides_the_length() {
        let key = OneTimeKey::generate();
        let len = |n| {
            seal(key.public(), purpose("doc"), &vec![1; n])
                .unwrap()
                .len()
        };
        assert_eq!(len(1), len(1020));
        assert_ne!(len(1020), len(1021));
    }

    #[test]
    fn it_opens_for_its_own_delivery_only() {
        let other_host = Purpose {
            host: HostId::from_parts(1, [9; 10]).unwrap(),
            ..purpose("doc")
        };
        let other_delivery = Purpose {
            delivery: DeliveryId::from_parts(1, [9; 10]).unwrap(),
            ..purpose("doc")
        };
        for wrong in [other_host, other_delivery, purpose("doc "), purpose("")] {
            let key = OneTimeKey::generate();
            let sealed = seal(key.public(), purpose("doc"), b"value").unwrap();
            assert_eq!(key.open(wrong, &sealed), Err(SealError::Open));
        }
        let sealed = seal(OneTimeKey::generate().public(), purpose("doc"), b"value").unwrap();
        let other = OneTimeKey::generate();
        assert_eq!(other.open(purpose("doc"), &sealed), Err(SealError::Open));
    }

    #[test]
    fn anything_changed_or_cut_is_refused() {
        let (mut at, mut tried) = (0, 0);
        loop {
            let key = OneTimeKey::generate();
            let mut sealed = seal(key.public(), purpose("doc"), b"value").unwrap();
            if at >= sealed.len() {
                break;
            }
            sealed[at] ^= 1;
            assert_eq!(
                key.open(purpose("doc"), &sealed),
                Err(SealError::Open),
                "{at}"
            );
            at += 7;
            tried += 1;
        }
        assert!(tried > 100);
        for keep in [0, 31, 32, 47, 48, 1000] {
            let key = OneTimeKey::generate();
            let sealed = seal(key.public(), purpose("doc"), b"value").unwrap();
            assert_eq!(
                key.open(purpose("doc"), &sealed[..keep]),
                Err(SealError::Open)
            );
        }
        let long = vec![0; MAX_SEALED_BYTES + 1];
        assert_eq!(
            OneTimeKey::generate().open(purpose("doc"), &long),
            Err(SealError::Open)
        );
    }

    #[test]
    fn a_length_that_lies_is_refused() {
        // Anyone can seal to the key, so what comes out isn't trusted either.
        for length in [0_u32, 5, u32::MAX] {
            let key = OneTimeKey::generate();
            let public = <Suite as Kem>::PublicKey::from_bytes(key.public()).unwrap();
            let mut plain = length.to_be_bytes().to_vec();
            plain.extend_from_slice(b"four");
            let (enc, ct) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Suite>(
                &OpModeS::Base,
                &public,
                &purpose("doc").info(),
                &plain,
                b"",
            )
            .unwrap();
            let sealed = [&enc.to_bytes()[..], &ct].concat();
            assert_eq!(key.open(purpose("doc"), &sealed), Err(SealError::Open));
        }
    }

    #[test]
    fn bad_keys_and_sizes_are_refused() {
        let key = OneTimeKey::generate();
        assert_eq!(
            seal(key.public(), purpose("doc"), b""),
            Err(SealError::Size)
        );
        let long = vec![1; MAX_VALUE_BYTES + 1];
        assert_eq!(
            seal(key.public(), purpose("doc"), &long),
            Err(SealError::Size)
        );
        // Points of low order, for which anyone knows the shared secret.
        let mut one = [0; 32];
        one[0] = 1;
        for low in [[0; 32], one] {
            assert_eq!(seal(&low, purpose("doc"), b"value"), Err(SealError::Key));
        }
    }

    #[test]
    fn nothing_prints_the_key() {
        let key = OneTimeKey::generate();
        assert_eq!(format!("{key:?}"), "OneTimeKey(redacted)");
    }

    /// Gives back the bytes it was made with, and nothing after them.
    struct Fixed(Option<[u8; 32]>);

    impl hpke::rand_core::TryRng for Fixed {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
            out.copy_from_slice(&self.0.take().unwrap());
            Ok(())
        }
    }

    impl hpke::rand_core::TryCryptoRng for Fixed {}

    /// RFC 9180, appendix A.2.1: base mode with exactly this suite, the first three messages.
    #[test]
    fn the_suite_gives_what_the_rfc_says() {
        let info = hex!("4f6465206f6e2061204772656369616e2055726e");
        let plain = hex!("4265617574792069732074727574682c20747275746820626561757479");
        let messages = [
            (
                &b"Count-0"[..],
                hex!(
                    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
                ),
            ),
            (
                &b"Count-1"[..],
                hex!(
                    "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c"
                ),
            ),
            (
                &b"Count-2"[..],
                hex!(
                    "71146bd6795ccc9c49ce25dda112a48f202ad220559502cef1f34271e0cb4b02b4f10ecac6f48c32f878fae86b"
                ),
            ),
        ];
        let (private, public) = Suite::derive_keypair(&hex!(
            "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df"
        ));
        // The RFC lists the key before it is clamped, and this library writes it clamped (section 7.1.2). It is the same
        // key: X25519 always clears that bit itself.
        let mut listed = hex!("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        listed[31] &= 0x7f;
        assert_eq!(private.to_bytes()[..], listed);
        assert_eq!(
            public.to_bytes()[..],
            hex!("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
        );
        let mut rng = Fixed(Some(hex!(
            "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"
        )));
        let (key, mut to) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeS::Base,
            &public,
            &info,
            &mut rng,
        )
        .unwrap();
        assert_eq!(
            key.to_bytes()[..],
            hex!("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
        );
        let mut from = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Suite>(
            &OpModeR::Base,
            &private,
            &key,
            &info,
        )
        .unwrap();
        for (aad, sealed) in messages {
            assert_eq!(to.seal(&plain, aad).unwrap(), sealed);
            assert_eq!(from.open(&sealed, aad).unwrap(), plain);
        }
    }
}
