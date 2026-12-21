#![no_main]
//! The parsers and rules that `kh-hostd` runs as root on text Keyholder or an agent can influence.

use kh_core::id::RootRunId;
use kh_core::root::{RunDoc, Section, run};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: (&str, &str, Vec<String>)| {
    let (a, b, args) = data;
    if let Ok(d) = RunDoc::parse(a) {
        assert_eq!(d.text(), a);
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
            for (name, g) in &now.accounts {
                assert!(g.tasks.is_subset(&old.accounts[name].tasks));
                assert!(old.accounts[name].one_off || !g.one_off);
            }
        }
    }
});
