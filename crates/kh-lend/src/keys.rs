//! Putting values into the vault outside an approval: adding a key from the Keys screen, and
//! replacing a key's value after it was rotated at its service.
//!
//! Both hold the write transaction while the vault writes, so a value is never recorded as
//! written when it was not, and nothing can be lent between the checks and the write. A
//! failed write rolls the transaction back: an added key leaves no row, and a replaced value
//! changes nothing. Values never enter the database, an event or a log.

use kh_core::broker::Destination;
use kh_core::event::Actor;
use kh_core::id::{FolderId, KeyId, PersonId};
use kh_core::model::{ExposureTier, KeyKind};
use kh_core::text::{AiText, TextField};
use kh_store::WriteTx;
use kh_store::rows::{self, NewKey};
use sqlx::Row;
use sqlx::sqlite::SqliteConnection;
use zeroize::Zeroizing;

use crate::approve::{
    ProofId, add_destination, check_destination, check_proof, destination_fields,
};
use crate::error::LendError;
use crate::{Backend, Lender, event, find_key, ulid};

/// The step-up action that replaces a key's value.
pub const REPLACE_ACTION: &str = "key.replace_value";

/// The step-up action that sets where a key may be sent.
pub const DESTINATION_ACTION: &str = "key.destination";

/// A key a person adds from the Keys screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddKey {
    /// Its name, which agents ask for it by.
    pub name: String,
    /// Its folder.
    pub folder: Option<FolderId>,
    /// Its kind.
    pub kind: KeyKind,
    /// Its tier. A Brokered key needs a destination. An Exposed one is kept in the vault but no
    /// agent can use it. Minted keys need issuers, which do not exist yet.
    pub tier: ExposureTier,
    /// Where it may be sent, for a brokered key.
    pub destination: Option<Destination>,
    /// Whether it gives admin access.
    pub admin: bool,
    /// A decoy (canary): it is never lent, and an identity that asks for it is paused and loses
    /// everything it has. Its value should be random, so nothing is lost if someone reads it.
    pub decoy: bool,
    /// What it can do, in the person's words.
    pub description: String,
    /// `entered` or `generated`, for the event. The value itself is passed separately.
    pub generated: bool,
}

/// Checks a value's shape for its kind: a login is a JSON object with a non-empty `username`
/// and `password`; anything else is a non-empty string.
fn check_value(kind: KeyKind, value: &str) -> Result<(), LendError> {
    if value.is_empty() {
        return Err(LendError::BadInput("the value is empty"));
    }
    if value.len() > 64 * 1024 {
        return Err(LendError::BadInput("the value is over 64 KiB"));
    }
    if kind == KeyKind::Login {
        let v: serde_json::Value = serde_json::from_str(value)
            .map_err(|_| LendError::BadInput("a login needs a username and a password"))?;
        let ok = |f: &str| {
            v.get(f)
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.is_empty())
        };
        if !ok("username") || !ok("password") {
            return Err(LendError::BadInput(
                "a login needs a username and a password",
            ));
        }
    }
    Ok(())
}

/// The key's facts a replacement is signed over, read on `conn`. Refused for a deleted key or
/// one that is out on a loan.
pub(crate) async fn replace_fields(
    conn: &mut SqliteConnection,
    key: KeyId,
) -> Result<Vec<(&'static str, String)>, LendError> {
    let row = sqlx::query(
        "SELECT k.name, k.tier, k.rotated_at, f.name AS folder,
                (SELECT count(*) FROM loans l WHERE l.key_id = k.id AND l.state <> 'ended') AS out
         FROM keys k LEFT JOIN folders f ON f.id = k.folder_id
         WHERE k.id = ? AND k.deleted_at IS NULL",
    )
    .bind(key.to_string())
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(LendError::NotFound)?;
    if row.try_get::<i64, _>("out")? > 0 {
        return Err(LendError::BadInput(
            "this key is out on a loan; take it back before replacing its value",
        ));
    }
    Ok(vec![
        ("key", key.to_string()),
        ("key_name", row.try_get("name")?),
        (
            "folder",
            row.try_get::<Option<String>, _>("folder")?
                .unwrap_or_else(|| "none".into()),
        ),
        ("tier", row.try_get("tier")?),
        (
            "rotated_at",
            row.try_get::<Option<i64>, _>("rotated_at")?
                .map_or_else(|| "never".into(), |t| t.to_string()),
        ),
    ])
}

impl<B: Backend> Lender<B> {
    /// Adds a key with its value. Needs no step-up: nothing is lent without an approval.
    ///
    /// # Errors
    ///
    /// [`LendError::BadInput`] for a name, tier or value that is not allowed, or a name in use;
    /// [`LendError::InvalidText`] for a name agents could not type; [`LendError::Vault`] if the
    /// value could not be written, in which case no key is left.
    pub async fn add_key(
        &self,
        by: PersonId,
        k: AddKey,
        value: Zeroizing<String>,
    ) -> Result<KeyId, LendError> {
        AiText::new(TextField::KeyRef, &k.name)?;
        if KeyId::parse(&k.name).is_ok() {
            return Err(LendError::BadInput("a key name cannot look like a key id"));
        }
        if k.description.chars().count() > 1000 {
            return Err(LendError::BadInput(
                "the description is over 1000 characters",
            ));
        }
        if k.tier == ExposureTier::Minted {
            return Err(LendError::BadInput("a Minted key needs an issuer"));
        }
        if k.decoy && k.tier != ExposureTier::Exposed {
            return Err(LendError::BadInput("a decoy key is never sent anywhere"));
        }
        check_destination(
            &self.config().own_hosts,
            k.kind,
            k.tier,
            k.destination.as_ref(),
        )?;
        check_value(k.kind, &value)?;
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM keys WHERE name = ?)")
            .bind(&k.name)
            .fetch_one(tx.conn())
            .await?;
        if taken {
            return Err(LendError::BadInput("a key with that name already exists"));
        }
        if let Some(f) = k.folder {
            let found: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM folders WHERE id = ?)")
                    .bind(f.to_string())
                    .fetch_one(tx.conn())
                    .await?;
            if !found {
                return Err(LendError::BadInput("no such folder"));
            }
        }
        let id = KeyId::from_ulid(ulid(now));
        rows::insert_key(
            tx.conn(),
            &NewKey {
                id,
                name: &k.name,
                folder: k.folder,
                kind: k.kind,
                tier: k.tier,
                description: &k.description,
                admin: k.admin,
                canary: k.decoy,
            },
            now,
        )
        .await?;
        tx.append_event(
            event("key.created", Actor::Person(by))
                .subject(id)
                .with("name", k.name.as_str())
                .with("kind", k.kind.as_str())
                .with("tier", k.tier.as_str())
                .with("admin", k.admin)
                .with("decoy", k.decoy)
                .with(
                    "value_source",
                    if k.generated { "generated" } else { "entered" },
                ),
        )
        .await?;
        if let Some(d) = &k.destination {
            add_destination(&mut tx, id, d, by, None, now).await?;
        }
        // The row is only committed once the vault holds the value; dropping `tx` rolls it back.
        let written = self.backend().write_value(id, value.as_str()).await;
        drop(value);
        written.map_err(LendError::Vault)?;
        tx.commit().await?;
        Ok(id)
    }

    /// The fields a passkey signs to replace `key`'s value, built from the records on `conn`.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::BadInput`] while the key is out on a loan.
    pub async fn replace_value_fields(
        &self,
        conn: &mut SqliteConnection,
        key: KeyId,
    ) -> Result<Vec<(&'static str, String)>, LendError> {
        replace_fields(conn, key).await
    }

    /// Replaces `key`'s value in the vault, after the step-up's finish has stored `proof`. The
    /// proof must be by `by`, for this key, over the fields as they are now. On success the key
    /// counts as rotated now and unread since.
    ///
    /// # Errors
    ///
    /// [`LendError::TermsChanged`] for a proof that does not match the records now (a second use
    /// of the same proof among them); as [`Lender::replace_value_fields`]; [`LendError::BadInput`]
    /// for a value of the wrong shape; [`LendError::Vault`] if the write failed, in which case
    /// nothing changed.
    pub async fn replace_value(
        &self,
        key: KeyId,
        by: PersonId,
        proof: &ProofId,
        value: Zeroizing<String>,
    ) -> Result<(), LendError> {
        let now = self.now();
        let mut tx = self.store().begin_write().await?;
        let fields = replace_fields(tx.conn(), key).await?;
        check_proof(
            tx.conn(),
            proof,
            REPLACE_ACTION,
            &key.to_string(),
            by,
            &fields,
        )
        .await?;
        let kind: String = sqlx::query_scalar("SELECT kind FROM keys WHERE id = ?")
            .bind(key.to_string())
            .fetch_one(tx.conn())
            .await?;
        let kind = KeyKind::parse(&kind)
            .ok_or(LendError::Store(kh_store::StoreError::Corrupt("key kind")))?;
        check_value(kind, &value)?;
        sqlx::query("UPDATE keys SET rotated_at = ?, used_since_rotation = 0 WHERE id = ?")
            .bind(now)
            .bind(key.to_string())
            .execute(tx.conn())
            .await?;
        tx.append_event(
            event("key.value_replaced", Actor::Person(by))
                .subject(key)
                .with("step_up", proof.as_str()),
        )
        .await?;
        let written = self.backend().write_value(key, value.as_str()).await;
        drop(value);
        written.map_err(LendError::Vault)?;
        tx.commit().await?;
        Ok(())
    }

    /// The fields a passkey signs to set where `key` may be sent, built from the records on
    /// `conn`.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::Destination`] if the key cannot be sent that way.
    pub async fn destination_fields(
        &self,
        conn: &mut SqliteConnection,
        key: KeyId,
        to: &Destination,
    ) -> Result<Vec<(&'static str, String)>, LendError> {
        let k = find_key(conn, &key.to_string())
            .await?
            .ok_or(LendError::NotFound)?;
        check_destination(
            &self.config().own_hosts,
            k.facts.kind,
            ExposureTier::Brokered,
            Some(to),
        )?;
        let was = rows::current_destination(conn, key).await?;
        let mut out = vec![
            ("key", key.to_string()),
            ("key_name", k.name),
            ("tier", k.facts.tier.as_str().to_owned()),
            (
                "was",
                was.map_or_else(|| "none".to_owned(), |d| crate::hex(&d.sha256)),
            ),
        ];
        out.extend(destination_fields(to)?);
        Ok(out)
    }

    /// Sets where `key` may be sent, inside the step-up's finish transaction. An Exposed key
    /// becomes Brokered. Loans already out keep the version they were approved for.
    ///
    /// # Errors
    ///
    /// [`LendError::TermsChanged`] unless `proof` is a stored step-up by `by` whose terms are the
    /// fields rebuilt now; and as [`Lender::destination_fields`].
    pub async fn set_destination_in(
        &self,
        tx: &mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &Destination,
        proof: &ProofId,
    ) -> Result<(), LendError> {
        let fields = self.destination_fields(tx.conn(), key, to).await?;
        check_proof(
            tx.conn(),
            proof,
            DESTINATION_ACTION,
            &key.to_string(),
            by,
            &fields,
        )
        .await?;
        sqlx::query("UPDATE keys SET tier = 'brokered' WHERE id = ? AND tier <> 'brokered'")
            .bind(key.to_string())
            .execute(tx.conn())
            .await?;
        add_destination(tx, key, to, by, Some(proof), self.now()).await?;
        Ok(())
    }
}
