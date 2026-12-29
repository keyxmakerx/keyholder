//! A stand-in for the passkey step-up in tests: stores a proof row shaped like the ones
//! `kh-server`'s step-up writes, for terms built from the records.

#![allow(dead_code, clippy::unwrap_used)]

use kh_core::broker::{Access, Action, Attach, Destination, Host, PathPattern, Rule};
use kh_core::id::{PersonId, RequestId};
use kh_core::model::KeyKind;
use kh_lend::{APPROVE_ACTION, ApprovalInput, Backend, Lender, ProofId};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(1);

/// The step-up proofs table as the login migrations create it, without its foreign key, for
/// tests that run without those migrations.
pub async fn proofs_table(store: &kh_store::Store) {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS step_up_proofs (
            id TEXT PRIMARY KEY NOT NULL, person_id TEXT NOT NULL, passkey_id TEXT NOT NULL,
            credential_json TEXT NOT NULL, action TEXT NOT NULL, subject TEXT,
            terms_text TEXT NOT NULL, terms_hash BLOB NOT NULL, nonce BLOB NOT NULL,
            assertion_json TEXT NOT NULL, assertion_hash BLOB NOT NULL,
            user_verified INTEGER NOT NULL, uv_required INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)",
    )
    .execute(store.pool())
    .await
    .unwrap();
}

/// Stores a proof for `fields` as given, which may differ from the records.
pub async fn store_proof(
    store: &kh_store::Store,
    request: RequestId,
    person: PersonId,
    fields: &[(&str, String)],
) -> ProofId {
    store_proof_with_hash(store, request, person, fields, None).await
}

/// As [`store_proof`], with `hash` stored in place of the text's real hash.
pub async fn store_proof_with_hash(
    store: &kh_store::Store,
    request: RequestId,
    person: PersonId,
    fields: &[(&str, String)],
    hash: Option<[u8; 32]>,
) -> ProofId {
    store_proof_as(
        store,
        APPROVE_ACTION,
        &request.to_string(),
        person,
        fields,
        hash,
    )
    .await
}

/// A proof for any `action` on `subject`, with `hash` stored in place of the real one if given.
pub async fn store_proof_as(
    store: &kh_store::Store,
    action: &str,
    subject: &str,
    person: PersonId,
    fields: &[(&str, String)],
    hash: Option<[u8; 32]>,
) -> ProofId {
    proofs_table(store).await;
    let mut pairs: Vec<[String; 2]> = vec![
        ["action".into(), action.into()],
        ["person".into(), person.to_string()],
        ["person_name".into(), "Owner".into()],
    ];
    pairs.extend(fields.iter().map(|(k, v)| [(*k).to_owned(), v.clone()]));
    let text = serde_json::to_string(&pairs).unwrap();
    let mut h = Sha256::new();
    h.update(b"keyholder.terms.v1\0");
    h.update(text.as_bytes());
    let hash: [u8; 32] = hash.unwrap_or_else(|| h.finalize().into());
    // With the login migrations, a proof names a person who exists.
    let has_people: bool = sqlx::query_scalar(
        "SELECT count(*) > 0 FROM sqlite_master WHERE type = 'table' AND name = 'persons'",
    )
    .fetch_one(store.pool())
    .await
    .unwrap();
    if has_people {
        sqlx::query(
            "INSERT OR IGNORE INTO persons (id, display_name, role, webauthn_handle, created_at)
             VALUES (?, 'Owner', 'owner', randomblob(32), 'now')",
        )
        .bind(person.to_string())
        .execute(store.pool())
        .await
        .unwrap();
    }
    let id = format!("proof-{}", N.fetch_add(1, Ordering::SeqCst));
    sqlx::query(
        "INSERT INTO step_up_proofs (id, person_id, passkey_id, credential_json, action, subject,
             terms_text, terms_hash, nonce, assertion_json, assertion_hash, user_verified, created_at)
         VALUES (?, ?, 'pk', '{}', ?, ?, ?, ?, zeroblob(32), '{}', zeroblob(32), 1, 'now')",
    )
    .bind(&id)
    .bind(person.to_string())
    .bind(action)
    .bind(subject)
    .bind(&text)
    .bind(&hash[..])
    .execute(store.pool())
    .await
    .unwrap();
    ProofId::new(id).unwrap()
}

/// A proof for the terms as the records give them now.
pub async fn proof<B: Backend>(
    lender: &Lender<B>,
    request: RequestId,
    person: PersonId,
    input: &ApprovalInput,
) -> ProofId {
    let mut conn = lender.store().pool().acquire().await.unwrap();
    let fields = lender
        .approval_fields(&mut conn, request, input)
        .await
        .unwrap();
    drop(conn);
    store_proof(lender.store(), request, person, &fields).await
}

/// The forge, for reading everything but `/admin`, and pushing to one repository.
pub fn destination(kind: KeyKind) -> Destination {
    let rule = |actions: &[Action], path: &str| Rule {
        actions: actions.iter().copied().collect(),
        path: PathPattern::parse(path).unwrap(),
        query: None,
    };
    let attach = if kind == KeyKind::Login {
        Attach::Basic { username: None }
    } else {
        Attach::Bearer
    };
    Destination::new(
        vec![Host::parse("forge.example").unwrap()],
        attach,
        Access {
            allow: vec![
                rule(&[Action::Get, Action::Head], "/**"),
                rule(&[Action::GitPush], "/me/app"),
            ],
            deny: vec![rule(&[Action::Get], "/admin/**")],
        },
        None,
    )
    .unwrap()
}
