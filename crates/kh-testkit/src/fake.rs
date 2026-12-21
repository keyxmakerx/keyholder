//! An in-memory vault for servers under test.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use kh_core::id::{KeyId, LoanId, UseId};
use kh_lend::{Backend, Expose, FailureKind, MintTerms, Minted, VaultFailure, VaultState};

#[derive(Debug, Default)]
struct State {
    values: BTreeMap<String, String>,
    /// accessor -> (key, uses left, revoked)
    tokens: BTreeMap<String, (String, u32, bool)>,
    files: BTreeMap<String, String>,
    revoked: Vec<String>,
    reads: u32,
}

/// An in-memory vault: values by key, loan tokens with their uses, revocation and sealing.
/// Clones share the same state, so a test can keep one to look inside.
#[derive(Debug, Clone, Default)]
pub struct FakeVault {
    s: Arc<Mutex<State>>,
    sealed: Arc<AtomicBool>,
    unreachable: Arc<AtomicBool>,
    lose_mint: Arc<AtomicBool>,
    next: Arc<AtomicU32>,
}

/// A value read from the fake vault.
#[derive(Debug)]
pub struct FakeValue(String);

impl Expose for FakeValue {
    fn expose(&self) -> &str {
        &self.0
    }
}

fn down(what: &str) -> VaultFailure {
    VaultFailure::new(FailureKind::Unreachable, what)
}

impl FakeVault {
    /// Puts a value in, as an operator writing to the vault would.
    pub fn put(&self, key: KeyId, value: &str) {
        self.s
            .lock()
            .unwrap()
            .values
            .insert(key.to_string(), value.to_owned());
    }

    /// The value stored for `key`.
    #[must_use]
    pub fn value(&self, key: &str) -> Option<String> {
        self.s.lock().unwrap().values.get(key).cloned()
    }

    /// Accessors revoked so far.
    #[must_use]
    pub fn revoked(&self) -> Vec<String> {
        self.s.lock().unwrap().revoked.clone()
    }

    /// Loses the answer to the next mint: the vault makes the token, and Keyholder never hears of it.
    pub fn lose_next_mint(&self) {
        self.lose_mint.store(true, Ordering::SeqCst);
    }

    /// Reads made with loan tokens.
    #[must_use]
    pub fn reads(&self) -> u32 {
        self.s.lock().unwrap().reads
    }

    /// Whether the vault is sealed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.sealed.load(Ordering::SeqCst)
    }

    /// Unseals the vault, as its operator would after a shut-down.
    pub fn unseal(&self) {
        self.sealed.store(false, Ordering::SeqCst);
    }

    /// Makes the vault unreachable, or reachable again.
    pub fn set_unreachable(&self, v: bool) {
        self.unreachable.store(v, Ordering::SeqCst);
    }
}

impl Backend for FakeVault {
    type Wrapped = String;
    type Token = String;
    type Value = FakeValue;

    fn state(&self) -> VaultState {
        if self.unreachable.load(Ordering::SeqCst) {
            VaultState::Unreachable
        } else if self.is_sealed() {
            VaultState::Sealed
        } else {
            VaultState::Ready
        }
    }

    async fn write_value(&self, key: KeyId, value: &str) -> Result<(), VaultFailure> {
        if self.state() != VaultState::Ready {
            return Err(down("vault not ready"));
        }
        self.put(key, value);
        Ok(())
    }

    async fn mint(&self, t: MintTerms) -> Result<Minted<String>, VaultFailure> {
        if self.state() != VaultState::Ready {
            return Err(down("vault not ready"));
        }
        let accessor = format!("fake-acc-{}", self.next.fetch_add(1, Ordering::SeqCst));
        self.s
            .lock()
            .unwrap()
            .tokens
            .insert(accessor.clone(), (t.key.to_string(), t.uses, false));
        if self.lose_mint.swap(false, Ordering::SeqCst) {
            return Err(down("the answer was lost"));
        }
        Ok(Minted {
            wrapped: format!("wrap-{accessor}"),
            accessor,
        })
    }

    async fn unwrap_checked(
        &self,
        _t: MintTerms,
        accessor: &str,
        wrapped: String,
    ) -> Result<String, VaultFailure> {
        if wrapped != format!("wrap-{accessor}") {
            return Err(VaultFailure::new(
                FailureKind::Mismatch { revoked: false },
                "wrapped token does not match",
            ));
        }
        Ok(format!("tok-{accessor}"))
    }

    async fn read(&self, token: &String, key: KeyId, _u: UseId) -> Result<FakeValue, VaultFailure> {
        if self.state() != VaultState::Ready {
            return Err(down("vault not ready"));
        }
        let mut s = self.s.lock().unwrap();
        s.reads += 1;
        let accessor = token.strip_prefix("tok-").unwrap_or_default().to_owned();
        let refused = || VaultFailure::new(FailureKind::Refused, "permission denied");
        let entry = s.tokens.get_mut(&accessor).ok_or_else(refused)?;
        if entry.2 || entry.1 == 0 {
            return Err(refused());
        }
        // Every request spends a use, whatever the answer.
        entry.1 -= 1;
        if entry.0 != key.to_string() {
            return Err(refused());
        }
        let v = s
            .values
            .get(&key.to_string())
            .cloned()
            .ok_or_else(refused)?;
        Ok(FakeValue(v))
    }

    async fn revoke(&self, accessor: &str) -> Result<(), VaultFailure> {
        if self.unreachable.load(Ordering::SeqCst) {
            return Err(down("vault unreachable"));
        }
        let mut s = self.s.lock().unwrap();
        if let Some(t) = s.tokens.get_mut(accessor) {
            t.2 = true;
        }
        s.revoked.push(accessor.to_owned());
        Ok(())
    }

    async fn seal(&self) -> Result<(), VaultFailure> {
        self.sealed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn store_token(&self, loan: LoanId, _a: &str, token: &String) -> Result<(), VaultFailure> {
        self.s
            .lock()
            .unwrap()
            .files
            .insert(loan.to_string(), token.clone());
        Ok(())
    }

    fn load_token(&self, loan: LoanId, _a: &str) -> Result<String, VaultFailure> {
        self.s
            .lock()
            .unwrap()
            .files
            .get(&loan.to_string())
            .cloned()
            .ok_or_else(|| VaultFailure::new(FailureKind::TokenFile, "no token file"))
    }

    fn delete_token(&self, loan: LoanId) -> Result<(), VaultFailure> {
        self.s.lock().unwrap().files.remove(&loan.to_string());
        Ok(())
    }
}
