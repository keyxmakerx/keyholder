//! The Keyholder server: web UI, `/api/v1`, setup wizard and recovery commands.

fn main() {
    // The server is built in wave 1. Until then the binary only reports its version.
    eprintln!("keyholder {}", env!("CARGO_PKG_VERSION"));
}
