//! Keys and loans: writing a key, minting a loan token, checking it, reading with it, taking it back.
//!
//! Decision 0001 in short: a loan token is minted through the `kh-loan` role with
//! `entity_alias = <key id>`, so the one templated policy resolves to that key's path. One use is
//! exactly one request with the loan token; Keyholder verifies a minted token with
//! `lookup-accessor` under its own token, which spends none of the loan's uses.

use std::collections::BTreeMap;
use std::time::Duration;

use reqwest::{Method, header::HeaderMap, header::HeaderValue};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::client::{VaultClient, ok, send};
use crate::error::VaultError;
use crate::layout::{KEY_PREFIX, KV_MOUNT, LOAN_POLICY, LOAN_ROLE, USE_HEADER};
use crate::secret::{LoanToken, SecretValue, WrappingToken};
use kh_core::id::{KeyId, LoanId, UseId};

/// Most uses one loan may have.
pub const MAX_USES: u32 = 1000;
/// Shortest loan.
pub const MIN_TTL: Duration = Duration::from_secs(60);
/// Longest loan; the role's `token_explicit_max_ttl` is the same.
pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a wrapped loan token waits to be unwrapped.
const WRAP_TTL_SECS: u64 = 60;

/// A token accessor. It can look up and revoke a token but not use it, so it may be stored.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Accessor(String);

impl Accessor {
    /// Parses an accessor: 1 to 128 ASCII letters, digits or `.`.
    ///
    /// # Errors
    /// [`VaultError::InvalidId`] for anything else.
    pub fn parse(s: &str) -> Result<Self, VaultError> {
        let ok = (1..=128).contains(&s.len())
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.');
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(VaultError::InvalidId("accessor"))
        }
    }

    /// The accessor as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a person approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoanTerms {
    /// The one key the loan reads.
    pub key: KeyId,
    /// The loan's id in Keyholder's database.
    pub loan: LoanId,
    /// Number of reads, which is the token's `num_uses`.
    pub uses: u32,
    /// How long the loan lasts, in whole seconds.
    pub ttl: Duration,
}

impl LoanTerms {
    /// Checks the terms are in range.
    ///
    /// # Errors
    /// [`VaultError::Config`] if the uses or TTL are out of range.
    pub fn validate(&self) -> Result<(), VaultError> {
        if self.uses == 0 || self.uses > MAX_USES {
            return Err(VaultError::Config(format!("uses must be 1 to {MAX_USES}")));
        }
        if self.ttl < MIN_TTL || self.ttl > MAX_TTL || self.ttl.subsec_nanos() != 0 {
            return Err(VaultError::Config(
                "ttl must be whole seconds from 1 minute to 24 hours".into(),
            ));
        }
        Ok(())
    }
}

/// A minted loan token that is still wrapped. Store `accessor` with the loan before unwrapping,
/// so a crash between the two leaves something that can be revoked.
#[derive(Debug)]
pub struct WrappedLoan {
    /// The loan token's accessor.
    pub accessor: Accessor,
    /// The single-use wrapping token.
    pub wrapping: WrappingToken,
}

/// A loan token that matched its approval.
#[derive(Debug)]
pub struct IssuedLoan {
    /// The token's accessor.
    pub accessor: Accessor,
    /// The token. Encrypt it into a token file at once; never log it.
    pub token: LoanToken,
}

/// What the vault reports about a token, looked up by accessor.
#[derive(Debug, Clone, Deserialize)]
pub struct TokenInfo {
    /// Token policies.
    #[serde(default)]
    pub policies: Vec<String>,
    /// Uses left; 0 means unlimited.
    #[serde(default)]
    pub num_uses: i64,
    /// Whether the token has no parent.
    #[serde(default)]
    pub orphan: bool,
    /// Whether the token can be renewed.
    #[serde(default)]
    pub renewable: bool,
    /// The TTL the token was created with, in seconds.
    #[serde(default)]
    pub creation_ttl: i64,
    /// Seconds left.
    #[serde(default)]
    pub ttl: i64,
    /// The path that created it.
    #[serde(default)]
    pub path: String,
    /// The role that created it.
    #[serde(default)]
    pub role: String,
    /// Token metadata.
    #[serde(default)]
    pub meta: Option<BTreeMap<String, String>>,
    /// `service` or `batch`.
    #[serde(default, rename = "type")]
    pub kind: String,
    /// The entity the token's alias belongs to.
    #[serde(default)]
    pub entity_id: String,
}

/// The auth block of a token creation or unwrap answer.
#[derive(Debug, Deserialize)]
struct AuthBlock {
    // Deserialised straight into zeroizing memory and moved, never cloned.
    client_token: Zeroizing<String>,
    accessor: String,
    #[serde(default)]
    policies: Vec<String>,
    #[serde(default)]
    token_policies: Vec<String>,
    #[serde(default)]
    identity_policies: Option<Vec<String>>,
    #[serde(default)]
    metadata: Option<BTreeMap<String, String>>,
    #[serde(default)]
    orphan: bool,
    #[serde(default)]
    renewable: bool,
    #[serde(default)]
    lease_duration: i64,
    #[serde(default)]
    entity_id: String,
}

#[derive(Deserialize)]
struct AuthAnswer {
    auth: Option<AuthBlock>,
}

#[derive(Deserialize)]
struct WrapInfo {
    token: Zeroizing<String>,
    #[serde(default)]
    wrapped_accessor: String,
    #[serde(default)]
    creation_path: String,
}

#[derive(Deserialize)]
struct WrapAnswer {
    wrap_info: Option<WrapInfo>,
}

#[derive(Deserialize)]
struct Warnings {
    #[serde(default)]
    warnings: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct DataAnswer<T> {
    data: T,
}

#[derive(Deserialize)]
struct KvData {
    data: KvValue,
}

#[derive(Deserialize)]
struct KvValue {
    value: Zeroizing<String>,
}

/// The result of a take-back at the vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoked {
    /// The token was revoked now.
    Now,
    /// The vault no longer knew the accessor: the token had expired, been spent or been revoked.
    AlreadyGone,
}

fn key_data_path(key: &KeyId) -> String {
    format!("{KV_MOUNT}/data/{KEY_PREFIX}/{key}")
}

fn key_metadata_path(key: &KeyId) -> String {
    format!("{KV_MOUNT}/metadata/{KEY_PREFIX}/{key}")
}

/// Whether a vault error means "this accessor is unknown".
fn is_unknown_accessor(err: &VaultError) -> bool {
    matches!(err, VaultError::Status { status: 400 | 403 | 404, errors, .. }
        if errors.iter().any(|e| e.contains("invalid accessor") || e.contains("not found")))
}

impl VaultClient {
    /// Writes a key's value, creating a new version.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn write_key(&self, key: &KeyId, value: &SecretValue) -> Result<(), VaultError> {
        let path = key_data_path(key);
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({ "data": { "value": value.expose() } }))
                .map_err(|_| VaultError::Config("cannot encode the value".into()))?,
        );
        ok(self.call(Method::POST, &path, Some(&body)).await?, &path)?;
        Ok(())
    }

    /// Deletes a key and every version of it.
    ///
    /// # Errors
    /// Any vault or transport error.
    pub async fn delete_key(&self, key: &KeyId) -> Result<(), VaultError> {
        let path = key_metadata_path(key);
        ok(self.call(Method::DELETE, &path, None).await?, &path)?;
        Ok(())
    }

    /// Mints a loan token through the loan role, wrapped. The token's accessor is returned so it
    /// can be stored before the token itself is unwrapped.
    ///
    /// # Errors
    /// [`VaultError::Config`] for out-of-range terms; any vault or transport error.
    pub async fn mint_loan(&self, terms: &LoanTerms) -> Result<WrappedLoan, VaultError> {
        terms.validate()?;
        let path = format!("auth/token/create/{LOAN_ROLE}");
        let ttl = format!("{}s", terms.ttl.as_secs());
        let body = serde_json::to_vec(&json!({
            "entity_alias": terms.key.to_string(),
            "policies": [LOAN_POLICY],
            "no_default_policy": true,
            "renewable": false,
            "num_uses": terms.uses,
            "ttl": ttl,
            "explicit_max_ttl": ttl,
            "type": "service",
            "meta": { "loan": terms.loan.to_string() },
        }))
        .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        let mut headers = HeaderMap::new();
        headers.insert("X-Vault-Wrap-TTL", HeaderValue::from(WRAP_TTL_SECS));
        let token = self.token_str();
        let answer = send(
            &self.http,
            Method::POST,
            self.url(&path)?,
            &path,
            Some(token),
            Some(&body),
            headers,
        )
        .await?;
        let answer = ok(answer, &path)?;
        let parsed: WrapAnswer =
            serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
                path: path.clone(),
                what: "body is not JSON",
            })?;
        let wrap = parsed.wrap_info.ok_or(VaultError::Response {
            path: path.clone(),
            what: "no wrap_info",
        })?;
        if wrap.creation_path != path {
            return Err(VaultError::Response {
                path,
                what: "wrapped answer came from another path",
            });
        }
        Ok(WrappedLoan {
            accessor: Accessor::parse(&wrap.wrapped_accessor)?,
            wrapping: WrappingToken::from_zeroizing(wrap.token),
        })
    }

    /// Unwraps a minted loan token and checks it matches the terms: one policy, not renewable, an
    /// orphan, the approved uses and TTL, and the loan id in its metadata. Any difference revokes
    /// it by accessor and returns [`VaultError::IssuedTokenMismatch`].
    ///
    /// # Errors
    /// [`VaultError::IssuedTokenMismatch`], or any vault or transport error. After a transport
    /// error the caller must revoke `accessor` (keep it on the revocation queue).
    pub async fn unwrap_loan(
        &self,
        terms: &LoanTerms,
        wrapped: WrappedLoan,
    ) -> Result<IssuedLoan, VaultError> {
        let path = "sys/wrapping/unwrap";
        let answer = send(
            &self.http,
            Method::POST,
            self.url(path)?,
            path,
            Some(wrapped.wrapping.expose()),
            None,
            HeaderMap::new(),
        )
        .await?;
        let answer = ok(answer, path)?;
        let parsed: AuthAnswer =
            serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
                path: path.into(),
                what: "body is not JSON",
            })?;
        let mut auth = parsed.auth.ok_or(VaultError::Response {
            path: path.into(),
            what: "no auth block",
        })?;
        let token = LoanToken::from_zeroizing(std::mem::take(&mut auth.client_token));

        let checked = match check_auth(terms, &wrapped.accessor, &auth) {
            Err(field) => Err(field),
            Ok(()) => match self.lookup_accessor(&wrapped.accessor).await {
                Ok(Some(info)) => check_lookup(terms, &auth.entity_id, &info),
                Ok(None) => Err("accessor unknown after minting"),
                Err(e) => {
                    // Cannot confirm the token; do not hand it out.
                    let revoked = self.revoke_accessor(&wrapped.accessor).await.is_ok();
                    drop(token);
                    return Err(if revoked {
                        VaultError::IssuedTokenMismatch {
                            field: "lookup failed",
                            revoked,
                        }
                    } else {
                        e
                    });
                }
            },
        };
        drop(auth);
        match checked {
            Ok(()) => Ok(IssuedLoan {
                accessor: wrapped.accessor,
                token,
            }),
            Err(field) => {
                drop(token);
                let revoked = self.revoke_accessor(&wrapped.accessor).await.is_ok();
                Err(VaultError::IssuedTokenMismatch { field, revoked })
            }
        }
    }

    /// Reads a key with a loan token. This sends exactly one request, which spends exactly one of
    /// the loan's uses, whatever the answer. Record the use before calling.
    ///
    /// # Errors
    /// Any vault or transport error. A transport error may or may not have spent a use.
    pub async fn read_with_loan(
        &self,
        token: &LoanToken,
        key: &KeyId,
        use_id: UseId,
    ) -> Result<SecretValue, VaultError> {
        read_key(&self.once, &self.url("")?, token, key, use_id).await
    }

    /// Looks a token up by accessor with Keyholder's token. Spends none of the token's uses.
    /// Returns `None` if the vault does not know the accessor.
    ///
    /// # Errors
    /// Any other vault or transport error.
    pub async fn lookup_accessor(
        &self,
        accessor: &Accessor,
    ) -> Result<Option<TokenInfo>, VaultError> {
        let path = "auth/token/lookup-accessor";
        let body = serde_json::to_vec(&json!({ "accessor": accessor.as_str() }))
            .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        match self
            .call_json::<DataAnswer<TokenInfo>>(Method::POST, path, Some(&body))
            .await
        {
            Ok(a) => Ok(Some(a.data)),
            Err(e) if is_unknown_accessor(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Revokes a token by accessor. An accessor the vault no longer knows counts as revoked.
    ///
    /// # Errors
    /// Any other vault or transport error; the caller keeps the accessor queued and retries.
    pub async fn revoke_accessor(&self, accessor: &Accessor) -> Result<Revoked, VaultError> {
        let path = "auth/token/revoke-accessor";
        let body = serde_json::to_vec(&json!({ "accessor": accessor.as_str() }))
            .map_err(|_| VaultError::Config("cannot encode the request".into()))?;
        match self
            .call(Method::POST, path, Some(&body))
            .await
            .and_then(|a| ok(a, path))
        {
            Ok(a) => {
                // OpenBao and Vault answer 200 with a warning for an unknown accessor.
                let gone = serde_json::from_slice::<Warnings>(&a.body)
                    .ok()
                    .and_then(|w| w.warnings)
                    .is_some_and(|w| w.iter().any(|m| m.contains("No token found")));
                Ok(if gone {
                    Revoked::AlreadyGone
                } else {
                    Revoked::Now
                })
            }
            Err(e) if is_unknown_accessor(&e) => Ok(Revoked::AlreadyGone),
            Err(e) => Err(e),
        }
    }
}

fn check_auth(
    terms: &LoanTerms,
    accessor: &Accessor,
    auth: &AuthBlock,
) -> Result<(), &'static str> {
    let one_policy = |p: &[String]| p.len() == 1 && p[0] == LOAN_POLICY;
    if auth.accessor != accessor.as_str() {
        return Err("accessor");
    }
    if !one_policy(&auth.policies) || !one_policy(&auth.token_policies) {
        return Err("policies");
    }
    if auth
        .identity_policies
        .as_ref()
        .is_some_and(|p| !p.is_empty())
    {
        return Err("identity policies");
    }
    if !auth.orphan {
        return Err("orphan");
    }
    if auth.renewable {
        return Err("renewable");
    }
    if auth
        .metadata
        .as_ref()
        .and_then(|m| m.get("loan"))
        .map(String::as_str)
        != Some(terms.loan.to_string().as_str())
    {
        return Err("loan metadata");
    }
    let ttl = i64::try_from(terms.ttl.as_secs()).map_err(|_| "ttl")?;
    if auth.lease_duration <= 0 || auth.lease_duration > ttl {
        return Err("ttl");
    }
    if auth.entity_id.is_empty() {
        return Err("entity");
    }
    Ok(())
}

fn check_lookup(terms: &LoanTerms, entity_id: &str, info: &TokenInfo) -> Result<(), &'static str> {
    if info.policies.len() != 1 || info.policies[0] != LOAN_POLICY {
        return Err("policies");
    }
    if info.num_uses != i64::from(terms.uses) {
        return Err("uses");
    }
    if !info.orphan {
        return Err("orphan");
    }
    if info.renewable {
        return Err("renewable");
    }
    let ttl = i64::try_from(terms.ttl.as_secs()).map_err(|_| "ttl")?;
    // The vault counts from the whole second in which it began, so a token made as a second turns gets one less.
    if !(ttl - 1..=ttl).contains(&info.creation_ttl) || info.ttl <= 0 || info.ttl > ttl {
        return Err("ttl");
    }
    if info.path != format!("auth/token/create/{LOAN_ROLE}") || info.role != LOAN_ROLE {
        return Err("role");
    }
    if info.kind != "service" {
        return Err("type");
    }
    if info
        .meta
        .as_ref()
        .and_then(|m| m.get("loan"))
        .map(String::as_str)
        != Some(terms.loan.to_string().as_str())
    {
        return Err("loan metadata");
    }
    if info.entity_id.is_empty() || info.entity_id != entity_id {
        return Err("entity");
    }
    Ok(())
}

/// One read of `key` with a loan token: exactly one request.
pub(crate) async fn read_key(
    client: &reqwest::Client,
    base: &url::Url,
    token: &LoanToken,
    key: &KeyId,
    use_id: UseId,
) -> Result<SecretValue, VaultError> {
    let path = key_data_path(key);
    let mut headers = HeaderMap::new();
    let use_value =
        HeaderValue::from_str(&use_id.to_string()).map_err(|_| VaultError::InvalidId("use"))?;
    headers.insert(USE_HEADER, use_value);
    let answer = send(
        client,
        Method::GET,
        base.join(&path)
            .map_err(|_| VaultError::Config(format!("bad API path {path}")))?,
        &path,
        Some(token.expose()),
        None,
        headers,
    )
    .await?;
    let answer = ok(answer, &path)?;
    let parsed: DataAnswer<KvData> =
        serde_json::from_slice(&answer.body).map_err(|_| VaultError::Response {
            path: path.clone(),
            what: "no value in the key",
        })?;
    Ok(SecretValue::from_zeroizing(parsed.data.data.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOAN: &str = "l_01jfq2z8x3m4n5p6q7r8s9t0vw";

    fn terms() -> LoanTerms {
        LoanTerms {
            key: KeyId::parse("k_01jfq2z8x3m4n5p6q7r8s9t0vw").unwrap_or_else(|_| unreachable!()),
            loan: LoanId::parse(LOAN).unwrap_or_else(|_| unreachable!()),
            uses: 3,
            ttl: Duration::from_secs(600),
        }
    }

    fn info() -> TokenInfo {
        TokenInfo {
            policies: vec![LOAN_POLICY.into()],
            num_uses: 3,
            orphan: true,
            renewable: false,
            creation_ttl: 600,
            ttl: 598,
            path: "auth/token/create/kh-loan".into(),
            role: "kh-loan".into(),
            meta: Some([("loan".to_owned(), LOAN.to_owned())].into()),
            kind: "service".into(),
            entity_id: "e1".into(),
        }
    }

    #[test]
    fn lookup_check_catches_every_field() {
        let t = terms();
        assert_eq!(check_lookup(&t, "e1", &info()), Ok(()));
        type Change = Box<dyn Fn(&mut TokenInfo)>;
        let cases: Vec<(&str, Change)> = vec![
            ("policies", Box::new(|i| i.policies.push("default".into()))),
            ("uses", Box::new(|i| i.num_uses = 0)),
            ("uses", Box::new(|i| i.num_uses = 4)),
            ("orphan", Box::new(|i| i.orphan = false)),
            ("renewable", Box::new(|i| i.renewable = true)),
            ("ttl", Box::new(|i| i.creation_ttl = 601)),
            ("ttl", Box::new(|i| i.creation_ttl = 598)),
            ("ttl", Box::new(|i| i.ttl = 0)),
            ("role", Box::new(|i| i.role = "other".into())),
            ("type", Box::new(|i| i.kind = "batch".into())),
            ("loan metadata", Box::new(|i| i.meta = None)),
            ("entity", Box::new(|i| i.entity_id = "e2".into())),
        ];
        for (want, change) in cases {
            let mut i = info();
            change(&mut i);
            assert_eq!(check_lookup(&t, "e1", &i), Err(want));
        }
        let mut i = info();
        i.creation_ttl = 599;
        assert_eq!(check_lookup(&t, "e1", &i), Ok(()));
    }

    /// The alias rule is load-bearing for vault scope (decision 0001), so pin it here even though
    /// kh-core owns the parser.
    #[test]
    fn key_ids_are_strict() {
        let ok = KeyId::parse("k_01jfq2z8x3m4n5p6q7r8s9t0vw").map(|k| k.to_string());
        assert_eq!(ok.ok().as_deref(), Some("k_01jfq2z8x3m4n5p6q7r8s9t0vw"));
        for bad in [
            "",
            "k_",
            "k_*",
            "k_a",
            "K_01jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_01JFQ2Z8X3M4N5P6Q7R8S9T0VW",
            "k_01Jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_81jfq2z8x3m4n5p6q7r8s9t0vw",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vi",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vwx",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v/",
            "k_01jfq2z8x3m4n5p6q7r8s9t0v*",
            "k_01jfq2z8x3m4n5p6q7r8s9t0vw\n",
            "../k_01jfq2z8x3m4n5p6q7r8s9t0v",
        ] {
            assert!(KeyId::parse(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn terms_are_bounded() {
        let mut t = terms();
        assert!(t.validate().is_ok());
        t.uses = 0;
        assert!(t.validate().is_err());
        t.uses = MAX_USES + 1;
        assert!(t.validate().is_err());
        t = terms();
        t.ttl = Duration::from_secs(59);
        assert!(t.validate().is_err());
        t.ttl = MAX_TTL + Duration::from_secs(1);
        assert!(t.validate().is_err());
        t.ttl = Duration::from_millis(60_500);
        assert!(t.validate().is_err());
    }

    #[test]
    fn accessors_are_plain() {
        assert!(Accessor::parse("neNZ34lhJGtzbEHfmtnUqAKL").is_ok());
        assert!(Accessor::parse("a b").is_err());
        assert!(Accessor::parse("").is_err());
        assert!(Accessor::parse("a\"}").is_err());
    }
}
