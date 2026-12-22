//! The broker and the audit match together, against a real vault's own audit file: what the broker reads for an
//! agent matches, and one read more with a loan's token halts lending.
//!
//! Needs the vault `tests/vault-probe/run.sh` starts: `KH_TEST_VAULT_ADDR`, `KH_TEST_VAULT_TOKEN_FILE`,
//! `KH_TEST_VAULT_AUDIT_FILE`, and `KH_TEST_VAULT_CA` for https. Without them it skips, unless `KH_REQUIRE_VAULT`
//! is set.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod world;

use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::any;
use kh_core::desk::{Answer, Ask, Begin, Secret};
use kh_lend::{AuditReport, Halt};
use kh_server::audit::AuditMatch;
use kh_vault::LoanToken;
use world::World;

/// Steps until the match reports findings, or `entries` mints and reads have matched. Any other entry fails.
async fn until(m: &mut AuditMatch, w: &World, entries: i64) -> Vec<String> {
    let begun = Instant::now();
    loop {
        let report = m.step().await.unwrap().unwrap_or_default();
        assert_eq!(report.gap, None);
        let (matched, all): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER (WHERE state = 'matched'), count(*) FROM audit_entries",
        )
        .fetch_one(w.store.pool())
        .await
        .unwrap();
        if !report.findings.is_empty() || matched >= entries {
            assert!(all <= entries, "{all} entries, not {entries}");
            return report.findings;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(20),
            "{matched} of {entries} entries matched"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The status and body an agent gets through the broker.
async fn go(w: &World, loan: &str, path: &str) -> (u16, String) {
    let r = reqwest::Client::new()
        .get(format!(
            "http://{}/broker/{loan}/{}{path}",
            w.broker, w.service
        ))
        .bearer_auth(&w.token)
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_brokers_reads_match_and_one_more_halts() {
    let Ok(log) = std::env::var("KH_TEST_VAULT_AUDIT_FILE") else {
        assert!(
            std::env::var("KH_REQUIRE_VAULT").is_err(),
            "KH_REQUIRE_VAULT is set but KH_TEST_VAULT_AUDIT_FILE is not"
        );
        eprintln!("skipped: KH_TEST_VAULT_AUDIT_FILE is not set");
        return;
    };
    let service = Router::new().fallback(any(|| async { "hello" }));
    let mut w = world::world(service).await;
    let mut m = AuditMatch::new(
        log.into(),
        w.lending.clone(),
        w.store.clone(),
        kh_server::alerts::http_client().unwrap(),
        None,
    );
    let first = m.step().await.unwrap().unwrap();
    assert_eq!(first, AuditReport::default());

    let loan = w
        .lend(
            "forge/audited",
            "token",
            "bearer",
            "GET HEAD /**",
            "audited-value-61c0",
        )
        .await;
    // One after another, and several at once.
    assert_eq!(go(&w, &loan, "/one").await, (200, "hello".into()));
    let (a, b, c) = tokio::join!(
        go(&w, &loan, "/two"),
        go(&w, &loan, "/three"),
        go(&w, &loan, "/four")
    );
    assert_eq!((a.0, b.0, c.0), (200, 200, 200));
    // Refused by a rule, so the vault is not asked.
    assert_eq!(go(&w, &loan, "/admin/users").await.0, 403);
    // The mint and four reads.
    assert_eq!(until(&mut m, &w, 5).await, Vec::<String>::new());
    assert_eq!(w.lending.halted().await.unwrap(), None);

    // Whoever broke into the broker begins a request as it does, and keeps the token it is given.
    let host = w.service.clone();
    let begin = Ask::Begin(Begin {
        token: Secret::new(w.token.clone()),
        loan: loan.clone(),
        host,
        method: "GET".into(),
        path: "/five".into(),
        query: None,
        peer: [127, 0, 0, 1].into(),
        forwarded: Vec::new(),
    });
    let grant = match w.desk.ask(&begin).await.unwrap() {
        Answer::Go(g) => *g,
        other => panic!("{other:?}"),
    };
    let token = LoanToken::from_zeroizing(grant.loan_token.into_inner());
    let read = || w.reader.read(&token, &grant.key, grant.use_id);
    read().await.unwrap();
    assert_eq!(until(&mut m, &w, 6).await, Vec::<String>::new());
    assert_eq!(w.lending.halted().await.unwrap(), None);

    // The vault allows a second read, but no use was recorded for it.
    read().await.unwrap();
    let found = until(&mut m, &w, 7).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found[0].contains("forge/audited") && found[0].contains("CI bot"),
        "{found:?}"
    );
    assert_eq!(w.lending.halted().await.unwrap(), Some(Halt::AuditMismatch));
    read().await.unwrap_err();
    let (status, body) = go(&w, &loan, "/six").await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("lending_halted"), "{body}");
}
