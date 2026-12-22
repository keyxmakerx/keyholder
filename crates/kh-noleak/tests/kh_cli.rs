//! No-leak scenarios for `kh-cli`.
//!
//! `kh` never receives a stored value: Keyholder never hands one to an agent, and `kh` has no call
//! that could carry one. The only secret it holds is the agent's own `kh_` token. Its errors and the
//! `Debug` output of everything that holds the token must not show it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../kh-cli/tests/common/mock.rs"]
mod mock;

use kh_cli::api::Api;
use kh_cli::config::Settings;
use kh_cli::secret::Secret;
use kh_noleak::{Harness, Shape};
use mock::{Behaviour, Mock};

fn api(m: &Mock, token: &str) -> Api {
    Api::new(Settings {
        server: m.url.clone(),
        token: Secret::new(token.to_owned()),
        ca_file: None,
    })
    .unwrap()
}

#[test]
fn kh_errors_do_not_echo_its_token() {
    let mut h = Harness::new();
    // A token the server does not know.
    let token = h.plant("agent token", Shape::AgentToken);
    let mock = Mock::start(Behaviour::default());
    let a = api(&mock, token.value());
    h.observe_debug("Api holding the token", &a);
    h.observe_value("wrong token error", &a.status().unwrap_err());
    h.observe_value("whoami error", &a.whoami().unwrap_err());
    let e = kh_cli::config::Settings::load(kh_cli::config::Sources {
        server: Some(mock.url.clone()),
        token: Some(format!("{} with a space", token.value())),
        ..Default::default()
    })
    .unwrap_err();
    h.observe_value("malformed token error", &e);
    h.assert_clean();
}
