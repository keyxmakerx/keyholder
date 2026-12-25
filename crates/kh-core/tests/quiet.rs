//! In a file of its own, because it changes the whole process.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use rustix::process::{DumpableBehavior, Resource, dumpable_behavior, getrlimit};

#[test]
fn a_process_leaves_no_dumps_and_only_the_helpers_commands_may_raise_the_limit() {
    let before = getrlimit(Resource::Core);
    kh_core::quiet::no_dumps_of_its_own().unwrap();
    let now = getrlimit(Resource::Core);
    assert_eq!((now.current, now.maximum), (Some(0), before.maximum));
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
    // Its own files in /proc are still its own to read.
    assert!(std::fs::read_dir("/proc/self/fd").unwrap().count() > 0);
    let raised = std::process::Command::new("sh")
        .args(["-c", "ulimit -Sc $(ulimit -Hc)"])
        .status()
        .unwrap();
    assert!(raised.success());

    kh_core::quiet::no_dumps().unwrap();
    let now = getrlimit(Resource::Core);
    assert_eq!((now.current, now.maximum), (Some(0), Some(0)));
    assert_eq!(dumpable_behavior().unwrap(), DumpableBehavior::NotDumpable);
}
