#![no_main]
//! What the root process reads from an agent, and from its own network process.

use kh_core::root::talk::{Ask, MAX_ASK_BYTES, receive, send};
use kh_hostd::wire::{Connect, MAX_NET_BYTES, Numbered, Reply};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // As it comes, and with a length that fits, so that the JSON is reached.
    let mut framed = (data.len() as u32).to_be_bytes().to_vec();
    framed.extend(data);
    for mut from in [data, framed.as_slice()] {
        let _ = receive::<Numbered<Reply>>(&mut &*from, MAX_NET_BYTES);
        let _ = receive::<Connect>(&mut &*from, MAX_NET_BYTES);
        if let Ok(ask) = receive::<Ask>(&mut from, MAX_ASK_BYTES) {
            let mut out = Vec::new();
            send(&mut out, &ask, usize::MAX).expect("it was read, so it can be written");
            let again: Ask = receive(&mut out.as_slice(), usize::MAX).expect("and read again");
            assert_eq!(format!("{ask:?}"), format!("{again:?}"));
        }
    }
});
