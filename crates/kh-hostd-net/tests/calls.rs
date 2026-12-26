//! The two halves of the helper against a real Keyholder, over TLS.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{tls_front, world};
use kh_core::activity::{Batch, Ran, Recording};
use kh_core::id::RootRunId;
use kh_hostd::netproc::{NetProcess, Source};
use kh_hostd::service::Net;
use kh_hostd::trust::Trust;
use kh_hostd::wire::{Call, Connect, Reply};
use kh_proof::enrol::{Answer, Code};
use kh_testkit::machine::rules;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The network process, as an account without root even when the tests have it.
fn process(origin: &str, ca: &[String], token: &str) -> Arc<NetProcess> {
    let root = rustix::process::geteuid().is_root();
    Arc::new(NetProcess::new(
        env!("CARGO_BIN_EXE_kh-hostd-net").into(),
        root.then_some((65534, 65534)),
        Source::Given(Connect {
            origin: origin.to_owned(),
            ca: ca.to_vec(),
            token: token.to_owned(),
        }),
    ))
}

async fn call(p: &Arc<NetProcess>, c: Call) -> Reply {
    let p = p.clone();
    tokio::task::spawn_blocking(move || p.call(c))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_machine_enrols_and_takes_its_policy_over_tls() {
    let mut w = world().await;
    let (_, r) = w
        .owner
        .step_up("host.enrol", None, json!({ "name": "web" }), None)
        .await
        .unwrap();
    let code = r.ok_json().unwrap()["code"].as_str().unwrap().to_owned();
    let code = Code::parse(&code).unwrap();

    let ca = [w.ca.clone()];
    let first = process(&w.origin, &ca, "");
    let found = call(&first, Call::Find).await;
    assert!(
        matches!(
            &found,
            Reply::Found {
                ca: None,
                here: true
            }
        ),
        "{found:?}"
    );
    let random = [5; 32];
    let hello = |proof: [u8; 32]| Call::Enrol {
        random: hex(&random),
        proof: hex(&proof),
    };
    let wrong = call(&first, hello([0; 32])).await;
    assert!(
        matches!(&wrong, Reply::No { code } if code == "unauthorized"),
        "{wrong:?}"
    );
    let Reply::Enrolled { answer, proof } = call(&first, hello(code.hello(&random))).await else {
        panic!("not enrolled");
    };
    assert!(code.check_answer(&random, &answer, &unhex(&proof)));
    let answer: Answer = serde_json::from_str(&answer).unwrap();
    assert_eq!(answer.origin, w.origin);
    let server: [u8; 32] = unhex(&answer.server_random).try_into().unwrap();
    let token = code.host_token(&random, &server);

    let host = answer.host;
    let mut trust = Trust::new(answer).unwrap();
    let input = json!({ "machines": { host.to_string(): rules(w.bot, false) } });
    let (_, r) = w
        .owner
        .step_up("root.policy", None, input, None)
        .await
        .unwrap();
    r.ok_json().unwrap();
    let net = process(&w.origin, &ca, &token);
    let Reply::Policy {
        policy,
        passkeys,
        trusts,
        broker,
    } = call(&net, Call::Policy).await
    else {
        panic!("no policy");
    };
    let p = policy.unwrap();
    assert!(trust.take_policy(&p.proof, p.section.as_deref()).unwrap());
    assert!(trust.pending().unwrap().accounts.contains_key("agent"));
    assert!(!trust.keep_passkeys(&passkeys) && trusts.is_empty());
    assert_eq!(broker, None);
    let status = Call::Status {
        accepted_serial: 0,
        low_disk: false,
        recording: Some(Recording::On),
        lost_at: None,
    };
    assert!(matches!(call(&net, status).await, Reply::Done));
    let batch = |number| Call::Activity {
        batch: Batch {
            number,
            from: 1,
            to: 1,
            ran: vec![Ran::new(
                1,
                "agent",
                "/bin/ls",
                &["ls".to_owned()],
                false,
                false,
            )],
            more: 0,
            files: Vec::new(),
            more_files: 0,
            floods: Vec::new(),
            record_sha256: "00".repeat(32),
        },
    };
    assert!(matches!(call(&net, batch(1)).await, Reply::Done));
    let r = call(&net, batch(3)).await;
    assert!(
        matches!(&r, Reply::No { code } if code == "batch_out_of_order"),
        "{r:?}"
    );
    let id = RootRunId::from_parts(1, [1; 10]).unwrap();
    for c in [Call::Wait { id }, Call::Start { id }, Call::Cancel { id }] {
        let r = call(&net, c).await;
        assert!(
            matches!(&r, Reply::No { code } if code == "not_found"),
            "{r:?}"
        );
    }
    let r = call(&process(&w.origin, &ca, "khh_wrong"), Call::Policy).await;
    assert!(
        matches!(&r, Reply::No { code } if code == "unauthorized"),
        "{r:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_pinned_ca_counts_and_failures_come_back_fast() {
    // Nothing answers behind this front, but TLS works.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let (origin, ca) = tls_front(closed.local_addr().unwrap()).await;
    let (_, other) = tls_front(closed.local_addr().unwrap()).await;
    let begun = Instant::now();
    let one = [ca.clone()];
    for p in [
        process(&origin, &[other], "khh_x"),
        // No CA given, and this one is in no list.
        process(&origin, &[], ""),
        // A token without a pinned CA, plain HTTP, a path, and not a certificate.
        process(&origin, &[], "khh_x"),
        process(&origin.replace("https", "http"), &one, ""),
        process(&format!("{origin}/x"), &one, ""),
        process(&origin, &["AAAA".to_owned()], ""),
        // Nobody there.
        process("https://localhost:9", &one, ""),
    ] {
        assert!(matches!(call(&p, Call::Policy).await, Reply::Unreachable));
        // And again, after the process may have ended.
        assert!(matches!(call(&p, Call::Policy).await, Reply::Unreachable));
    }
    assert!(begun.elapsed() < Duration::from_secs(4));
    // Connected, but no answer.
    let begun = Instant::now();
    let p = process(&origin, &one, "khh_x");
    assert!(matches!(call(&p, Call::Policy).await, Reply::Unreachable));
    let took = begun.elapsed();
    assert!(
        took > Duration::from_secs(4) && took < Duration::from_secs(8),
        "{took:?}"
    );
}
