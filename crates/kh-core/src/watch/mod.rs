//! Watching what the AIs did (decision 0008): the fixed rules, and the stricter copy of the record that an AI service
//! may read, with what such a review is told and may answer. All plain functions over text.

pub mod line;
pub mod review;
pub mod rules;
pub mod strict;
pub mod wire;
pub mod words;

pub use rules::{Level, Rule};
pub use strict::{Class, Strict};
