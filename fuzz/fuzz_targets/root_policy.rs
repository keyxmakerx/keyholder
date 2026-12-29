#![no_main]
//! The parsers and rules that `kh-hostd` runs as root on text Keyholder or an agent can influence.

use kh_core::id::RootRunId;
use kh_core::root::{DeliveryDoc, RunDoc, Section, SshKey, VisitDoc, run};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str, Vec<String>)| {
    let (a, b, args) = data;
    if let Ok(d) = RunDoc::parse(a) {
        assert_eq!(d.text(), a);
    }
    if let Ok(d) = VisitDoc::parse(a) {
        assert_eq!(d.text(), a);
    }
    if let Ok(d) = DeliveryDoc::parse(a) {
        assert_eq!(d.text(), a);
    }
    if let Some(k) = SshKey::parse(a) {
        assert_eq!(SshKey::parse(&k.to_string()), Some(k));
    }
    let Some(id) = RootRunId::from_parts(1, [0; 10]) else {
        return;
    };
    let old = Section::parse(a);
    if let Ok(old) = &old {
        assert_eq!(old.text(), a);
        for account in old.accounts.keys() {
            if let Ok(p) = run::plan_one_off(old, id, account, b, &args, &[]) {
                assert!(old.accounts[account].one_off);
                assert_eq!(p.args, args);
            }
        }
        if let Ok(new) = Section::parse(b) {
            let now = old.in_force(&new);
            assert!(now.deliveries.iter().all(|(n, r)| {
                let was = &old.deliveries[n];
                r.key == was.key
                    && r.service == was.service
                    && r.to == was.to
                    && (was.restart || !r.restart)
            }));
            for (name, g) in &now.accounts {
                assert!(g.deliveries.is_subset(&old.accounts[name].deliveries));
                assert!(g.tasks.is_subset(&old.accounts[name].tasks));
                assert!(old.accounts[name].one_off || !g.one_off);
                if let Some(now) = &g.ssh {
                    let was = old.accounts[name]
                        .ssh
                        .as_ref()
                        .expect("nothing new applies");
                    assert!(now.key == was.key && now.max_minutes <= was.max_minutes);
                    assert!(was.from.is_empty() || !now.from.is_empty());
                }
            }
        }
    }
});
