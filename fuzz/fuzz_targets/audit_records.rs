#![no_main]
//! The kernel's audit records, which hold text that an AI chose and are read by a root process.

use kh_core::activity::{Batch, FileAction, Ran, Touched};
use kh_core::id::FolderLoanId;
use kh_hostd::recording::parse::{Assembler, KEY_COMMAND, KEY_FILE, KEY_TRY};
use kh_hostd::recording::rules::Rule;
use libfuzzer_sys::fuzz_target;
use std::fmt::Write;

const CALL: u16 = 1300;
const ARGUMENTS: u16 = 1309;
const END: u16 = 1320;

fuzz_target!(|data: (Vec<(u16, Vec<u8>)>, Vec<String>)| {
    let (records, args) = data;
    let mut a = Assembler::default();
    for (kind, body) in &records {
        let _ = Rule::listed(body);
        // Mostly the types and the stamp that get past the first check.
        let key = [KEY_COMMAND, KEY_FILE, KEY_TRY][usize::from(kind % 3)];
        let kind = [CALL, 1307, ARGUMENTS, END, 1336, 1302, 1337, *kind][usize::from(kind / 3 % 8)];
        let mut text = format!("audit(1.000:{}): key=\"{key}\" ", body.len() % 3).into_bytes();
        text.extend(body);
        for t in [body, &text] {
            if let Some(e) = a.take(kind, t) {
                // Bytes that aren't text can each become a mark of three bytes.
                assert!(e.args.iter().map(String::len).sum::<usize>() <= 3 * 64 * 1024);
                assert!(e.exe.len() <= 3 * 4096 && e.cwd.len() <= 3 * 4096);
                assert!(e.items.len() <= 16 && e.items.iter().all(|i| i.name.len() <= 4096));
            }
        }
    }

    // As the kernel writes it: whatever the arguments hold, none of it is taken for something else.
    let args: Vec<String> = args.into_iter().take(20).collect();
    if args.iter().map(String::len).sum::<usize>() > 60_000 {
        return;
    }
    let mut line = format!("audit(1.000:9): argc={}", args.len());
    for (i, x) in args.iter().enumerate() {
        let _ = write!(line, " a{i}=");
        if x.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'"') {
            let _ = write!(line, "\"{x}\"");
        } else {
            for b in x.bytes() {
                let _ = write!(line, "{b:02X}");
            }
        }
    }
    let mut a = Assembler::default();
    a.take(
        CALL,
        format!("audit(1.000:9): uid=7 key=\"{KEY_COMMAND}\"").as_bytes(),
    );
    a.take(ARGUMENTS, line.as_bytes());
    let e = a.take(END, b"audit(1.000:9): ").expect("a whole event");
    // What leaves the machine about it always passes Keyholder's own check.
    let row = Ran::new(
        e.at,
        "ai",
        args.first().map_or("", |a| a),
        &e.args,
        false,
        false,
    );
    let batch = Batch {
        number: 1,
        from: e.at,
        to: e.at,
        ran: vec![row],
        more: 0,
        files: args
            .iter()
            .map(|path| {
                Touched {
                    at: e.at,
                    times: 1,
                    account: None,
                    loan: FolderLoanId::from_parts(1, [1; 10]).expect("an id"),
                    action: FileAction::Read,
                    path: path.clone(),
                    to: None,
                    program: path.clone(),
                    size: None,
                    cut: false,
                    root: false,
                    login: None,
                    refused: None,
                }
                .fit()
            })
            .collect(),
        more_files: 0,
        floods: Vec::new(),
        record_sha256: "00".repeat(32),
    };
    batch.check().expect("a batch that Keyholder takes");
    assert_eq!((e.args, e.uid, e.cut), (args, 7, false));
});
