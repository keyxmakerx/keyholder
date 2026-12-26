//! `kh-watcher` (decision 0008): carries the stricter copy of what an AI did to the AI service that the owner connected,
//! and its answer back.
//!
//! It is a process of its own because it reads answers from outside. It has the service's key and nothing else of
//! Keyholder's: no vault token, no database, no way to approve or change anything. It gives the model no tools.

pub mod claude_code;
pub mod config;
pub mod desk;
pub mod keep;
pub mod measure;
pub mod run;
pub mod service;
