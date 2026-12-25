//! What a hacked Keyholder can and can't make the helper believe.

#![allow(clippy::unwrap_used)]

mod common;

use common::{Key, ORIGIN, UID, approval, host, root, safe_dir};
use kh_core::id::{IdentityId, RootRunId, SshVisitId};
use kh_core::root::run::{RUN_VERSION, plan_task};
use kh_core::root::ssh::VISIT_VERSION;
use kh_core::root::{ProgramFact, RunDoc, Section, SshRule, VisitDoc};
use kh_hostd::records::Approval;
use kh_hostd::trust::{Trust, TrustError};
use kh_proof::enrol::{Answer, TrustedKey};
use serde_json::json;

fn section(serial: u64, one_off: bool, timeout: u32) -> Section {
    let v = json!({
        "host": host(1), "serial": serial,
        "accounts": { "agent": {
            "identity": IdentityId::from_parts(1, [1; 10]).unwrap(), "tasks": ["restart"], "one_off": one_off } },
        "tasks": { "restart": {
            "title": "Restart", "program": "/usr/bin/systemctl", "args": ["restart", "nginx"],
            "inputs": {}, "timeout_secs": timeout } },
        "alarms": [],
    });
    serde_json::from_value(v).unwrap()
}

fn enrolled(key: &Key) -> Trust {
    Trust::new(Answer {
        host: host(1),
        name: "web-1".to_owned(),
        origin: ORIGIN.to_owned(),
        rp_id: "keyholder.example".to_owned(),
        passkeys: vec![key.known.clone()],
        server_random: String::new(),
    })
    .unwrap()
}

/// A machine that accepted a policy and has the agent's account.
fn ready(key: &mut Key) -> Trust {
    let mut t = enrolled(key);
    t.add_account("agent", UID);
    let s = section(1, false, 60);
    assert!(t.take_policy(&key.policy(&[&s]), Some(&s.text())).unwrap());
    let mark = t.pending_mark();
    t.accept_policy(&mark).unwrap();
    t
}

fn doc(t: &Trust) -> RunDoc {
    let id = RootRunId::from_parts(1, [3; 10]).unwrap();
    let s = t.section();
    let p = plan_task(&s, id, "agent", "restart", &[].into(), &[]).unwrap();
    RunDoc {
        v: RUN_VERSION,
        id,
        host: host(1),
        nonce: "ab".repeat(32),
        account: "agent".to_owned(),
        uid: UID,
        identity: p.identity,
        serial: s.serial,
        task: "restart".to_owned(),
        inputs: [].into(),
        program: ProgramFact {
            asked: p.program.clone(),
            path: p.program,
            sha256: "cd".repeat(32),
            interpreter: None,
        },
        args: p.args,
        dir: p.dir,
        env: p.env,
        files: [].into(),
        timeout_secs: p.timeout_secs,
    }
}

#[test]
fn only_the_owners_signature_over_this_very_run_starts_it() {
    let mut key = Key::new("pk_1");
    let mut other = Key::new("pk_2");
    let t = ready(&mut key);
    let d = doc(&t);
    let good = key.approve(&d);
    t.check_run(&d, &good).unwrap();

    // A signature for one run is good for no other.
    let mut next = d.clone();
    next.nonce = "ac".repeat(32);
    assert!(matches!(
        t.check_run(&next, &good),
        Err(TrustError::Proof(_))
    ));
    let mut hashed = d.clone();
    hashed.program.sha256 = "ce".repeat(32);
    assert!(t.check_run(&hashed, &good).is_err());
    // Another action's signature over the same run.
    let s = key.terms("root.policy").with("run", d.text()).text();
    assert!(t.check_run(&d, &approval(key.sign(&s))).is_err());
    // A key that isn't trusted, under its own name and under a trusted one.
    let mut a = other.approve(&d);
    assert!(matches!(t.check_run(&d, &a), Err(TrustError::UnknownKey)));
    a.passkey = "pk_1".to_owned();
    assert!(matches!(t.check_run(&d, &a), Err(TrustError::Proof(_))));
    // A different account behind the same name, and one never added.
    let mut uid = d.clone();
    uid.uid = 1002;
    let signed = key.approve(&uid);
    assert!(matches!(
        t.check_run(&uid, &signed),
        Err(TrustError::Account(_))
    ));
    let mut gone = t.clone();
    assert!(gone.remove_account("agent"));
    assert!(gone.check_run(&d, &good).is_err());
    for (n, x) in [("zz", good.assertion.as_str()), (good.nonce.as_str(), "{}")] {
        let bad = Approval {
            passkey: "pk_1".to_owned(),
            nonce: n.to_owned(),
            assertion: x.to_owned(),
        };
        assert!(t.check_run(&d, &bad).is_err());
    }
}

#[test]
fn only_the_owners_signature_over_this_very_visit_lets_the_ai_in() {
    let mut key = Key::new("pk_1");
    let mut t = enrolled(&key);
    t.add_account("agent", UID);
    let mut s = section(1, false, 60);
    let rule = SshRule {
        key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGjfC5B3eTTgI015cQlZU2FXKHk9/jJxMFy/WSwk06Tq"
            .to_owned(),
        max_minutes: 60,
        from: [].into(),
    };
    let print = rule.key().unwrap().fingerprint();
    s.accounts.get_mut("agent").unwrap().ssh = Some(rule);
    let doc = VisitDoc {
        v: VISIT_VERSION,
        id: SshVisitId::from_parts(1, [3; 10]).unwrap(),
        host: host(1),
        nonce: "ab".repeat(32),
        account: "agent".to_owned(),
        uid: UID,
        identity: IdentityId::from_parts(1, [1; 10]).unwrap(),
        serial: 1,
        key: print,
        from: [].into(),
        minutes: 30,
    };
    t.take_policy(&key.policy(&[&s]), Some(&s.text())).unwrap();
    let mut sign = |action: &'static str, doc: &VisitDoc, minutes: &str| {
        let t = key.terms(action).with("visit", doc.text());
        approval(key.sign(&t.with("minutes", minutes).text()))
    };
    let good = sign("ssh.approve", &doc, "30");
    // The entry waits for the console first.
    t.check_visit(&doc, 30, &good).unwrap_err();
    let mark = t.pending_mark();
    t.accept_policy(&mark).unwrap();
    t.check_visit(&doc, 30, &good).unwrap();
    t.check_visit(&doc, 5, &sign("ssh.approve", &doc, "5"))
        .unwrap();

    let refused = |r: Result<(), TrustError>| r.unwrap_err();
    // Other minutes than were signed, or more than were asked for.
    refused(t.check_visit(&doc, 29, &good));
    refused(t.check_visit(&doc, 31, &sign("ssh.approve", &doc, "31")));
    // A tap for something else.
    refused(t.check_visit(&doc, 30, &sign("grant.approve", &doc, "30")));
    // A signature for another visit, and a visit for another key or uid.
    let mut other = doc.clone();
    other.nonce = "cd".repeat(32);
    refused(t.check_visit(&other, 30, &good));
    other.key = "SHA256:other".to_owned();
    refused(t.check_visit(&other, 30, &sign("ssh.approve", &other, "30")));
    let mut other = doc.clone();
    other.uid += 1;
    refused(t.check_visit(&other, 30, &sign("ssh.approve", &other, "30")));
}

#[test]
fn a_signed_policy_only_narrows_until_the_console_accepts_it() {
    let mut key = Key::new("pk_1");
    let mut t = enrolled(&key);
    t.add_account("agent", UID);
    // Even the first one waits.
    let one = section(1, false, 60);
    t.take_policy(&key.policy(&[&one]), Some(&one.text()))
        .unwrap();
    assert!(t.section().accounts.is_empty());
    assert_eq!(t.accepted_serial(), 0);
    t.accept_policy(&t.pending_mark()).unwrap();
    assert_eq!((t.section(), t.accepted_serial()), (one, 1));

    // One-off commands wait. The shorter time doesn't.
    let two = section(2, true, 30);
    t.take_policy(&key.policy(&[&two]), Some(&two.text()))
        .unwrap();
    assert!(!t.section().accounts["agent"].one_off);
    assert_eq!(t.section().tasks["restart"].timeout_secs, 30);
    assert_eq!(t.accepted_serial(), 1);
    // The console accepts only what it showed.
    let shown = t.pending_mark();
    let mut three = section(3, true, 30);
    three.accounts.get_mut("agent").unwrap().tasks.clear();
    t.take_policy(&key.policy(&[&three]), Some(&three.text()))
        .unwrap();
    assert!(matches!(t.accept_policy(&shown), Err(TrustError::Changed)));
    assert!(t.section().accounts["agent"].tasks.is_empty());
    // Taking the policy away needs nobody.
    let other = Section {
        serial: 4,
        ..Section::empty(host(2))
    };
    assert!(t.take_policy(&key.policy(&[&other]), None).unwrap());
    assert!(t.section().accounts.is_empty() && t.pending().is_none());
    assert_eq!(t.accepted_serial(), 4);
    assert!(t.accept_policy(&t.pending_mark()).is_err());
}

#[test]
fn old_or_changed_policies_are_refused() {
    let mut key = Key::new("pk_1");
    let mut t = ready(&mut key);
    let before = t.section();
    let (two, wide) = (section(2, false, 60), section(2, true, 60));
    let signed = key.policy(&[&two]);
    // Another text than the signed one, none, or one from another machine's place.
    for s in [Some(wide.text()), None] {
        assert!(matches!(
            t.take_policy(&signed, s.as_deref()),
            Err(TrustError::Section)
        ));
    }
    let twice = key.policy(&[&two, &wide]);
    assert!(t.take_policy(&twice, Some(&wide.text())).is_err());
    // Changed terms, and terms signed for something else.
    let mut s = signed.clone();
    s.terms = s.terms.replace("\"2\"", "\"3\"");
    assert!(matches!(
        t.take_policy(&s, Some(&two.text())),
        Err(TrustError::Proof(_))
    ));
    let text = key.terms("root.approve").with("serial", "9").text();
    assert!(matches!(
        t.take_policy(&key.sign(&text), None),
        Err(TrustError::Form)
    ));
    assert_eq!(t.section(), before);
    // Going back.
    t.take_policy(&signed, Some(&two.text())).unwrap();
    let one = section(1, false, 60);
    assert!(matches!(
        t.take_policy(&key.policy(&[&one]), Some(&one.text())),
        Err(TrustError::Old)
    ));
    // The same serial again changes nothing, even with other rules in it.
    assert!(
        !t.take_policy(&key.policy(&[&wide]), Some(&wide.text()))
            .unwrap()
    );
    assert!(t.pending().is_none());
    // After a drop the same policy doesn't come back by itself.
    t.drop_policy();
    assert!(!t.take_policy(&signed, Some(&two.text())).unwrap());
    assert!(t.section().accounts.is_empty());
}

#[test]
fn a_new_passkey_needs_a_trusted_one_and_the_console() {
    let mut key = Key::new("pk_1");
    let mut new = Key::new("pk_2");
    let mut t = ready(&mut key);
    let terms = |by: &Key, k: &TrustedKey| {
        by.terms("host.trust")
            .with("passkey", k.id.clone())
            .with("belongs_to", k.person.to_string())
            .with("fingerprint", k.fingerprint())
            .text()
    };
    // Vouched for by itself, or by a signature for another key.
    let own = new.sign(&terms(&new, &new.known));
    assert!(t.take_passkey(new.known.clone(), &own).is_err());
    let evil = Key::new("pk_2");
    let good = key.sign(&terms(&key, &new.known));
    assert!(t.take_passkey(evil.known.clone(), &good).is_err());
    assert!(t.take_passkey(new.known.clone(), &good).unwrap());
    assert!(!t.take_passkey(new.known.clone(), &good).unwrap());

    let d = doc(&t);
    let a = new.approve(&d);
    assert!(matches!(t.check_run(&d, &a), Err(TrustError::UnknownKey)));
    assert!(t.accept_passkey("other", "pk_2").is_err());
    t.accept_passkey(&t.pending_mark(), "pk_2").unwrap();
    t.check_run(&d, &a).unwrap();
    // Removing one needs nothing, and Keyholder can't add one that way.
    assert!(t.keep_passkeys(&["pk_2".to_owned(), "pk_9".to_owned()]));
    assert_eq!(t.keys().len(), 1);
    let by_old = key.approve(&d);
    assert!(t.check_run(&d, &by_old).is_err());
    // It all survives being written down.
    let kept: Trust = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
    kept.check_run(&d, &a).unwrap();
    // The owner hears it when Keyholder takes the last one away, and what to do about it.
    assert_eq!(t.no_key_left(), None);
    t.keep_passkeys(&[]);
    assert!(t.no_key_left().unwrap().contains("kh-hostd enrol"));
}

#[test]
fn a_signed_order_counts_once_also_after_a_restart() {
    use kh_hostd::trust::TrustFile;
    if !root() {
        return;
    }
    let dir = safe_dir();
    // Each one is as after a start of the helper.
    let helper = || TrustFile::new(dir.path().join("trust.json"));
    let now = 1_000_000;
    let nonce = "ab".repeat(32);
    assert!(helper().first_use(&nonce, now).unwrap());
    assert!(!helper().first_use(&nonce, now).unwrap());
    // The same bytes, written in another way.
    assert!(
        !helper()
            .first_use(&nonce.to_uppercase(), now + 1200)
            .unwrap()
    );
    assert!(helper().first_use(&"cd".repeat(32), now + 1200).unwrap());
    // It is forgotten once the signature is too old anyway.
    let kept = || std::fs::read_to_string(dir.path().join("orders.json")).unwrap();
    assert!(kept().contains(&nonce));
    assert!(helper().first_use(&"ef".repeat(32), now + 4000).unwrap());
    assert!(!kept().contains(&nonce));
}

#[test]
fn an_order_counts_for_one_machine_one_loss_and_a_short_time() {
    use kh_core::id::FolderLoanId;
    use kh_hostd::trust::Look;
    let mut key = Key::new("pk_1");
    let t = ready(&mut key);
    let loan = FolderLoanId::from_parts(1, [1; 10]).unwrap();
    let (here, now) = (t.host().to_string(), 1_000_000);
    let show = |k: &mut Key, machine: &str, at: u64| {
        let terms = k
            .terms("activity.show")
            .with("machine", machine)
            .with("loan", loan.to_string())
            .with("asked_at", at.to_string())
            .text();
        k.sign(&terms)
    };
    let s = show(&mut key, &here, now - 60);
    assert_eq!(
        t.take_order("activity.show", &s, now).unwrap(),
        Look::Changes(loan)
    );
    // The same signature for something else, changed, later, or on another machine.
    t.take_order("activity.gap_seen", &s, now).unwrap_err();
    t.take_order("root.policy", &s, now).unwrap_err();
    let mut other = s.clone();
    other.terms = other.terms.replace("999940", "999941");
    t.take_order("activity.show", &other, now).unwrap_err();
    assert!(matches!(
        t.take_order("activity.show", &s, now + 600),
        Err(TrustError::Late)
    ));
    let there = show(&mut key, &host(9).to_string(), now);
    t.take_order("activity.show", &there, now).unwrap_err();
    let stranger = show(&mut Key::new("pk_1"), &here, now);
    t.take_order("activity.show", &stranger, now).unwrap_err();

    let terms = key
        .terms("activity.gap_seen")
        .with("machine", here)
        .with("lost_at", "7");
    let s = key.sign(&terms.text());
    assert_eq!(
        t.take_order("activity.gap_seen", &s, now).unwrap(),
        Look::Seen(7)
    );
    // Something more in the terms isn't passed over.
    let s = key.sign(&terms.with("also", "this").text());
    t.take_order("activity.gap_seen", &s, now).unwrap_err();
}
