//! Helpers for kh-cli's own tests: the mock server, and running the built binary against it.

#![allow(dead_code, clippy::unwrap_used)]

pub mod mock;

pub use mock::*;

use std::process::{Command, Output};

/// The behaviour most tests want: enforcement on, with this build published.
pub fn behaviour() -> Behaviour {
    Behaviour {
        published: vec![own_hash()],
        ..Behaviour::default()
    }
}

/// Runs the kh binary against a mock.
pub trait KhExt {
    fn kh(&self, args: &[&str]) -> Output;
}

impl KhExt for Mock {
    /// Runs the kh binary against this mock, from a clean environment.
    fn kh(&self, args: &[&str]) -> Output {
        let home = tempfile::tempdir().unwrap();
        Command::new(env!("CARGO_BIN_EXE_kh"))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("KH_URL", &self.url)
            .env("KH_TOKEN", TOKEN)
            .args(args)
            .output()
            .unwrap()
    }
}

pub fn own_hash() -> String {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        kh_cli::selfhash::file_sha256(std::path::Path::new(env!("CARGO_BIN_EXE_kh"))).unwrap()
    })
    .clone()
}
