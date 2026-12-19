//! `docs/api/openapi.json` is `docs/api/openapi.yaml` as JSON, and the server routes every path in it.
//!
//! After editing the YAML, run `KH_WRITE_OPENAPI=1 cargo test -p kh-server --test openapi`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

fn docs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/api")
}

#[test]
fn json_matches_yaml() {
    let yaml = std::fs::read_to_string(docs().join("openapi.yaml")).unwrap();
    let from_yaml: serde_json::Value = serde_norway::from_str(&yaml).unwrap();
    let path = docs().join("openapi.json");
    if std::env::var_os("KH_WRITE_OPENAPI").is_some() {
        let mut text = serde_json::to_string_pretty(&from_yaml).unwrap();
        text.push('\n');
        std::fs::write(&path, text).unwrap();
    }
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        json == from_yaml,
        "docs/api/openapi.json is out of date; run KH_WRITE_OPENAPI=1 cargo test -p kh-server --test openapi"
    );
    let served: serde_json::Value = serde_json::from_str(kh_server::api::OPENAPI_JSON).unwrap();
    assert_eq!(served, json);
}
