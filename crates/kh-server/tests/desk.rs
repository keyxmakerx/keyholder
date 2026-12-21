//! The broker's socket: answers the broker's user, and cuts off everyone else before reading.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use kh_core::desk::{self, Answer, Ask, Begin, Secret};
use kh_server::config::{BrokerConfig, Config};
use kh_server::web::App;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

async fn start(dir: &Path, name: &str, uid: u32) -> anyhow::Result<BrokerConfig> {
    let cfg = Config::new("http://localhost:1", "127.0.0.1:0", dir.to_path_buf())?;
    let store = kh_server::db::open(&cfg.database_path()).await?;
    let app = App::new(cfg, store)?;
    let b = BrokerConfig {
        origin: "http://localhost:2".parse()?,
        socket: dir.join(name),
        uid,
    };
    kh_server::desk::start(app, &b)?;
    Ok(b)
}

/// Asks to begin a request with a token nobody has. `None` when the connection just ends.
async fn ask(socket: &Path) -> Option<Answer> {
    let mut s = UnixStream::connect(socket).await.unwrap();
    let ask = Ask::Begin(Begin {
        token: Secret::new("kh_nobody".into()),
        loan: "l_01jfz3q8w2k7m4n6p8r0s2t4v7".into(),
        host: "forge.example".into(),
        method: "GET".into(),
        path: "/".into(),
        query: None,
        peer: [192, 0, 2, 1].into(),
        forwarded: Vec::new(),
    });
    // The other end may be closed already.
    let _ = s.write_all(&desk::encode(&ask).unwrap()).await;
    let mut n = [0u8; 4];
    s.read_exact(&mut n).await.ok()?;
    let mut body = vec![0u8; desk::message_len(n).unwrap()];
    s.read_exact(&mut body).await.unwrap();
    Some(desk::decode(&body).unwrap())
}

#[tokio::test]
async fn only_the_brokers_user_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();

    let ours = start(dir.path(), "ours.sock", me).await.unwrap();
    let Some(Answer::Refused(r)) = ask(&ours.socket).await else {
        panic!("the broker's user must get an answer");
    };
    // This server has no vault, so it lends nothing.
    assert_eq!((r.status, r.code.as_str()), (503, "lending_halted"));

    let theirs = start(dir.path(), "theirs.sock", me + 1).await.unwrap();
    assert!(ask(&theirs.socket).await.is_none());
}

#[tokio::test]
async fn a_socket_left_behind_is_replaced_and_nothing_else_is() {
    let dir = tempfile::tempdir().unwrap();
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    drop(std::os::unix::net::UnixListener::bind(dir.path().join("desk.sock")).unwrap());
    let b = start(dir.path(), "desk.sock", me).await.unwrap();
    assert!(ask(&b.socket).await.is_some());

    std::fs::write(dir.path().join("notes.txt"), "keep").unwrap();
    assert!(start(dir.path(), "notes.txt", me).await.is_err());
    let kept = std::fs::read_to_string(dir.path().join("notes.txt")).unwrap();
    assert_eq!(kept, "keep");
}
