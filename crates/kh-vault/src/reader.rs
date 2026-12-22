//! Reading with loan tokens only, for the broker, which has no vault token of its own.

use std::path::Path;
use std::time::Duration;

use kh_core::id::{KeyId, UseId};
use url::Url;

use crate::client::{api_base, http_client, tls_config};
use crate::config::validate_addr;
use crate::error::VaultError;
use crate::loan::read_key;
use crate::secret::{LoanToken, SecretValue};

/// A connection to the vault that carries no token of its own.
#[derive(Debug, Clone)]
pub struct LoanReader {
    client: reqwest::Client,
    base: Url,
}

impl LoanReader {
    /// A reader for the vault at `addr`, trusting only `ca_file`.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the address is not HTTPS with a CA file (or HTTP to loopback), or
    /// the CA file cannot be read.
    pub fn new(addr: &Url, ca_file: Option<&Path>, timeout: Duration) -> Result<Self, VaultError> {
        validate_addr(addr, ca_file.is_some())?;
        Ok(Self {
            client: http_client(&tls_config(ca_file)?, timeout, false)?,
            base: api_base(addr)?,
        })
    }

    /// Reads `key` with a loan token. This sends exactly one request, which spends exactly one of
    /// the loan's uses, whatever the answer. The use must already be recorded.
    ///
    /// # Errors
    /// Any vault or transport error. A transport error may or may not have spent a use.
    pub async fn read(
        &self,
        token: &LoanToken,
        key: &KeyId,
        use_id: UseId,
    ) -> Result<SecretValue, VaultError> {
        read_key(&self.client, &self.base, token, key, use_id).await
    }
}
