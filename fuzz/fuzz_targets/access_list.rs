#![no_main]
//! Access lists as the kernel hands them over: any bytes are read safely, and a loan gives nobody but its account more.

use kh_hostd::folders::acl::Acl;
use libfuzzer_sys::fuzz_target;

const AI: u32 = 1001;

fuzz_target!(|data: (&[u8], u16, u32, u32)| {
    let (bytes, perm, uid, gid) = data;
    let Some(list) = Acl::parse(bytes) else {
        return;
    };
    assert_eq!(Acl::parse(&list.bytes()), Some(list.clone()));
    let lent = list.clone().with_user(AI, perm);
    assert_eq!(Acl::parse(&lent.bytes()), Some(lent.clone()));
    assert_eq!(lent.allows(AI, &[gid], 0, 0), perm & 7);
    if uid != AI {
        let may = |l: &Acl| l.allows(uid, &[gid], 0, 0);
        assert_eq!(may(&lent), may(&list));
        // Without the account's entry, which may have been there before, nobody else notices either.
        assert_eq!(may(&lent.without_users(&[AI])), may(&list));
    }
});
