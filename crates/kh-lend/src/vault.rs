//! [`Backend`] over the real vault client and token files.

use kh_core::id::{KeyId, LoanId, UseId};
use kh_vault::health::SealState;
use kh_vault::tokenfile::TokenFiles;
use kh_vault::{
    Accessor, LoanTerms, LoanToken, Revoked, SecretValue, VaultClient, VaultError, WrappedLoan,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

use crate::backend::{Backend, Expose, FailureKind, MintTerms, Minted, VaultFailure, VaultState};

/// The vault client, its token files and the seal watcher's latest state.
#[derive(Debug)]
pub struct VaultBackend {
    client: Arc<VaultClient>,
    files: TokenFiles,
    seal: watch::Receiver<SealState>,
}

impl VaultBackend {
    /// A backend over `client` and `files`, with `seal` from [`kh_vault::health::watch_seal`].
    #[must_use]
    pub fn new(
        client: Arc<VaultClient>,
        files: TokenFiles,
        seal: watch::Receiver<SealState>,
    ) -> Self {
        Self {
            client,
            files,
            seal,
        }
    }
}

impl Expose for SecretValue {
    fn expose(&self) -> &str {
        SecretValue::expose(self)
    }
}

fn failure(e: &VaultError) -> VaultFailure {
    let kind = match e {
        VaultError::Sealed => FailureKind::Sealed,
        VaultError::Transport { .. } => FailureKind::Unreachable,
        VaultError::IssuedTokenMismatch { revoked, .. } => {
            FailureKind::Mismatch { revoked: *revoked }
        }
        VaultError::TokenFile(_) | VaultError::Io(_) => FailureKind::TokenFile,
        _ => FailureKind::Refused,
    };
    // VaultError messages never carry a token, a value or a read's response body.
    VaultFailure::new(kind, e.to_string())
}

fn accessor(a: &str) -> Result<Accessor, VaultFailure> {
    Accessor::parse(a).map_err(|e| failure(&e))
}

fn loan_terms(t: MintTerms) -> LoanTerms {
    LoanTerms {
        key: t.key,
        loan: t.loan,
        uses: t.uses,
        ttl: Duration::from_secs(u64::from(t.ttl_secs)),
    }
}

impl Backend for VaultBackend {
    type Wrapped = WrappedLoan;
    type Token = LoanToken;
    type Value = SecretValue;

    fn state(&self) -> VaultState {
        match *self.seal.borrow() {
            SealState::Unsealed => VaultState::Ready,
            SealState::Sealed => VaultState::Sealed,
            SealState::Uninitialized | SealState::Unreachable => VaultState::Unreachable,
        }
    }

    async fn write_value(&self, key: KeyId, value: &str) -> Result<(), VaultFailure> {
        let v = SecretValue::new(value.to_owned());
        self.client
            .write_key(&key, &v)
            .await
            .map_err(|e| failure(&e))
    }

    async fn mint(&self, t: MintTerms) -> Result<Minted<WrappedLoan>, VaultFailure> {
        let w = self
            .client
            .mint_loan(&loan_terms(t))
            .await
            .map_err(|e| failure(&e))?;
        Ok(Minted {
            accessor: w.accessor.as_str().to_owned(),
            wrapped: w,
        })
    }

    async fn unwrap_checked(
        &self,
        t: MintTerms,
        accessor_str: &str,
        wrapped: WrappedLoan,
    ) -> Result<LoanToken, VaultFailure> {
        if wrapped.accessor.as_str() != accessor_str {
            return Err(VaultFailure::new(
                FailureKind::Mismatch { revoked: false },
                "the wrapped token is for another accessor",
            ));
        }
        let issued = self
            .client
            .unwrap_loan(&loan_terms(t), wrapped)
            .await
            .map_err(|e| failure(&e))?;
        Ok(issued.token)
    }

    async fn read(
        &self,
        token: &LoanToken,
        key: KeyId,
        use_id: UseId,
    ) -> Result<SecretValue, VaultFailure> {
        self.client
            .read_with_loan(token, &key, use_id)
            .await
            .map_err(|e| failure(&e))
    }

    async fn revoke(&self, a: &str) -> Result<(), VaultFailure> {
        match self.client.revoke_accessor(&accessor(a)?).await {
            Ok(Revoked::Now | Revoked::AlreadyGone) => Ok(()),
            Err(e) => Err(failure(&e)),
        }
    }

    async fn seal(&self) -> Result<(), VaultFailure> {
        self.client.seal().await.map_err(|e| failure(&e))
    }

    fn store_token(&self, loan: LoanId, a: &str, token: &LoanToken) -> Result<(), VaultFailure> {
        self.files
            .write(loan, &accessor(a)?, token)
            .map_err(|e| failure(&e))
    }

    fn load_token(&self, loan: LoanId, a: &str) -> Result<LoanToken, VaultFailure> {
        self.files
            .read(loan, &accessor(a)?)
            .map_err(|e| failure(&e))
    }

    fn delete_token(&self, loan: LoanId) -> Result<(), VaultFailure> {
        self.files.delete(loan).map_err(|e| failure(&e))
    }
}
