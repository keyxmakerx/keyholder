//! Putting values into the vault outside an approval: adding a key from the Keys screen, and
//! replacing a key's value after it was rotated at its service.
//!
//! Both hold the write transaction while the vault writes, so a value is never recorded as
//! written when it was not, and nothing can be lent between the checks and the write. A
//! failed write rolls the transaction back: an added key leaves no row, and a replaced value
//! changes nothing. Values never enter the database, an event or a log.

use kh_core::broker::Destination;
use kh_core::ceiling::Ceiling;
use kh_core::event::Actor;
use kh_core::id::{FolderId, KeyId, LoanId, PersonId};
use kh_core::model::{ExposureTier, KeyKind, LoanEnd};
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
use crate::takeback::end_in;
use crate::{Backend, Lender, event, find_key, ulid};

/// The step-up action that replaces a key's value.
pub const REPLACE_ACTION: &str = "key.replace_value";

/// The step-up action that sets where a key may be sent.
pub const DESTINATION_ACTION: &str = "key.destination";

/// The step-up action that moves a key to another folder.
pub const MOVE_ACTION: &str = "key.move";

/// Where a key is put.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyFolder {
    /// In no folder.
    None,
    /// In a folder that exists.
    In(FolderId),
    /// In a new folder with this name.
    New(String),
}

/// A key a person adds from the Keys screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddKey {
    /// Its name, which agents ask for it by.
    pub name: String,
    /// Its folder.
    pub folder: KeyFolder,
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

/// Checks the name of a new folder.
async fn check_folder_name(conn: &mut SqliteConnection, name: &str) -> Result<(), LendError> {
    AiText::new(TextField::KeyRef, name)
        .map_err(|_| LendError::BadInput("a folder name is 1 to 120 plain characters"))?;
    if name.trim() != name || name.is_empty() {
        return Err(LendError::BadInput(
            "a folder name can't start or end with a space",
        ));
    }
    // What the pages and the signed terms say for a key in no folder.
    if ["none", "no folder"].contains(&name.to_lowercase().as_str()) {
        return Err(LendError::BadInput("give the folder another name"));
    }
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM folders")
        .fetch_all(conn)
        .await?;
    if names
        .iter()
        .any(|n| n.to_lowercase() == name.to_lowercase())
    {
        return Err(LendError::BadInput(
            "a folder with that name already exists",
        ));
    }
    Ok(())
}

/// The folder's name, if it exists.
async fn folder_name(conn: &mut SqliteConnection, id: FolderId) -> Result<String, LendError> {
    sqlx::query_scalar("SELECT name FROM folders WHERE id = ?")
        .bind(id.to_string())
        .fetch_optional(conn)
        .await?
        .ok_or(LendError::BadInput("no such folder"))
}

/// The folder to put a key in, made first if it is a new one.
async fn folder_in(
    tx: &mut WriteTx,
    to: &KeyFolder,
    by: PersonId,
    now: i64,
) -> Result<Option<FolderId>, LendError> {
    match to {
        KeyFolder::None => Ok(None),
        KeyFolder::In(id) => folder_name(tx.conn(), *id).await.map(|_| Some(*id)),
        KeyFolder::New(name) => {
            check_folder_name(tx.conn(), name).await?;
            let id = FolderId::from_ulid(ulid(now));
            rows::insert_folder(tx.conn(), id, name, now).await?;
            tx.append_event(
                event("folder.created", Actor::Person(by))
                    .subject(id)
                    .with("name", name.as_str()),
            )
            .await?;
            Ok(Some(id))
        }
    }
}

/// What a move does to the AIs.
#[derive(Default)]
struct Shift {
    /// The names of those that may ask for the key only after it.
    gain: Vec<String>,
    /// The names of those that may ask for it only before.
    lose: Vec<String>,
    /// The open loans of the key to an AI that may not ask for it after.
    ends: Vec<(LoanId, String)>,
}

async fn shift(
    conn: &mut SqliteConnection,
    key: KeyId,
    from: Option<FolderId>,
    to: Option<FolderId>,
) -> Result<Shift, LendError> {
    let rows = sqlx::query("SELECT id, name, ceiling FROM identities WHERE id <> ? ORDER BY name")
        .bind(kh_store::DELIVERIES_IDENTITY)
        .fetch_all(&mut *conn)
        .await?;
    let mut out = Shift::default();
    for r in rows {
        let ceiling: Ceiling = serde_json::from_str(&r.try_get::<String, _>("ceiling")?)
            .map_err(|_| LendError::Store(kh_store::StoreError::Corrupt("ceiling")))?;
        let may = |folder| ceiling.scope.allows(key, folder);
        let name: String = r.try_get("name")?;
        if may(to) {
            if !may(from) {
                out.gain.push(name);
            }
            continue;
        }
        let loans: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM loans WHERE key_id = ? AND identity_id = ? AND state <> 'ended' ORDER BY id",
        )
        .bind(key.to_string())
        .bind(r.try_get::<String, _>("id")?)
        .fetch_all(&mut *conn)
        .await?;
        for l in loans {
            let id = LoanId::parse(&l)
                .map_err(|_| LendError::Store(kh_store::StoreError::Corrupt("loan id")))?;
            out.ends.push((id, name.clone()));
        }
        if may(from) {
            out.lose.push(name);
        }
    }
    Ok(out)
}

/// Names as one signed field.
fn listed(names: &[String]) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.join(", ")
    }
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
        let folder = folder_in(&mut tx, &k.folder, by, now).await?;
        let id = KeyId::from_ulid(ulid(now));
        rows::insert_key(
            tx.conn(),
            &NewKey {
                id,
                name: &k.name,
                folder,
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

    /// The fields a passkey signs to move `key` to another folder, built from the records on
    /// `conn`. They name the AIs that may ask for the key only after the move or only before it,
    /// and the loans that it ends.
    ///
    /// # Errors
    ///
    /// [`LendError::NotFound`]; [`LendError::BadInput`] if there is no such folder, the key is
    /// in it already, or the name of a new one is not allowed.
    pub async fn move_fields(
        &self,
        conn: &mut SqliteConnection,
        key: KeyId,
        to: &KeyFolder,
    ) -> Result<Vec<(&'static str, String)>, LendError> {
        self.move_terms(conn, key, to).await.map(|(f, _)| f)
    }

    /// [`Lender::move_fields`], and the loans that the move ends.
    async fn move_terms(
        &self,
        conn: &mut SqliteConnection,
        key: KeyId,
        to: &KeyFolder,
    ) -> Result<(Vec<(&'static str, String)>, Vec<LoanId>), LendError> {
        let k = find_key(conn, &key.to_string())
            .await?
            .ok_or(LendError::NotFound)?;
        let none = || "none".to_owned();
        let (was, was_id) = match k.facts.folder {
            Some(f) => (folder_name(conn, f).await?, f.to_string()),
            None => (none(), none()),
        };
        let (folder, id, f) = match to {
            KeyFolder::None => (none(), none(), None),
            KeyFolder::In(f) => (folder_name(conn, *f).await?, f.to_string(), Some(*f)),
            KeyFolder::New(name) => {
                check_folder_name(conn, name).await?;
                (name.clone(), "new".to_owned(), None)
            }
        };
        if id == was_id {
            return Err(LendError::BadInput("the key is there already"));
        }
        let s = shift(conn, key, k.facts.folder, f).await?;
        let ends: Vec<String> = s
            .ends
            .iter()
            .map(|(l, who)| format!("{l} of {who}"))
            .collect();
        let fields = vec![
            ("key", key.to_string()),
            ("key_name", k.name),
            ("from_folder", was),
            ("from_folder_id", was_id),
            ("to_folder", folder),
            ("to_folder_id", id),
            ("who_gains_it", listed(&s.gain)),
            ("who_loses_it", listed(&s.lose)),
            ("loans_that_end", listed(&ends)),
        ];
        Ok((fields, s.ends.into_iter().map(|(l, _)| l).collect()))
    }

    /// Moves `key` to another folder, inside the step-up's finish transaction, and ends the loans
    /// of the AIs that may not ask for it there. Returns those. Call [`Lender::moved`] with them
    /// after the commit.
    ///
    /// # Errors
    ///
    /// [`LendError::TermsChanged`] unless `proof` is a stored step-up by `by` whose terms are the
    /// fields rebuilt now; and as [`Lender::move_fields`].
    pub async fn move_key_in(
        &self,
        tx: &mut WriteTx,
        key: KeyId,
        by: PersonId,
        to: &KeyFolder,
        proof: &ProofId,
    ) -> Result<Vec<LoanId>, LendError> {
        let (fields, ends) = self.move_terms(tx.conn(), key, to).await?;
        check_proof(tx.conn(), proof, MOVE_ACTION, &key.to_string(), by, &fields).await?;
        let now = self.now();
        let folder = folder_in(tx, to, by, now).await?;
        sqlx::query("UPDATE keys SET folder_id = ? WHERE id = ?")
            .bind(folder.map(|f| f.to_string()))
            .bind(key.to_string())
            .execute(tx.conn())
            .await?;
        let id = folder.map_or_else(|| "none".to_owned(), |f| f.to_string());
        let mut ev = event("key.moved", Actor::Person(by)).subject(key);
        for (k, v) in fields.iter().filter(|(k, _)| k.contains("folder")) {
            ev = ev.with(k, if *k == "to_folder_id" { &id } else { v }.as_str());
        }
        tx.append_event(ev.with("step_up", proof.as_str())).await?;
        for l in &ends {
            end_in(tx, *l, LoanEnd::TakenBack, Actor::Person(by), now).await?;
        }
        Ok(ends)
    }

    /// After a move that ended `loans`: deletes their token files and revokes them. What fails
    /// stays queued.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn moved(&self, loans: &[LoanId]) -> Result<(), LendError> {
        for l in loans {
            let _ = self.backend().delete_token(*l);
        }
        if !loans.is_empty() {
            self.inner.decided.notify_waiters();
            self.drain_revocations().await?;
        }
        Ok(())
    }
}
