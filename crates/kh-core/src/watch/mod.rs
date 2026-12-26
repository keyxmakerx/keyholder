//! Watching what the AIs did (decision 0008): the fixed rules, and the stricter copy of the record that an AI service
//! may read. Both are plain functions over text.

pub mod rules;
pub mod strict;
pub mod words;

pub use rules::{Level, Rule};
pub use strict::{Class, Strict};
