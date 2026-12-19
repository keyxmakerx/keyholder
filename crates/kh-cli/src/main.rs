//! `kh`, the client that AI agents use to ask for and use keys.

fn main() {
    // The client is built in wave 2. Until then the binary only reports its version.
    eprintln!("kh {}", env!("CARGO_PKG_VERSION"));
}
