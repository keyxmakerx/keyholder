//! The HTTP broker (decision 0002): an agent's request goes in, the credential is added here, and
//! the request goes on to a host the key's owner chose. The agent never gets the credential.
//!
//! The broker holds no vault token, no database and no approvals. For each request it asks the
//! server ([`desk`]), reads the key once with that loan's token, forwards ([`forward`]) and
//! reports how it ended. Answers are scrubbed of the credential ([`scrub`]) as a backstop.

pub mod attach;
pub mod config;
mod deliver;
pub mod desk;
pub mod forward;
pub mod http;
pub mod scrub;
