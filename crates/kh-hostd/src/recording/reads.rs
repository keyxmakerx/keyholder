//! Who reads a delivered value without being the service that it is for.

use super::parse::{Event, KEY_READ};
use super::rules::{Rule, for_reads};
use kh_core::id::DeliveryId;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The most readers that are kept until they are asked for.
const MOST: usize = 1000;

/// A file with a delivered value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// Where it is.
    pub path: String,
    /// Who may read it.
    pub readers: BTreeSet<u32>,
}

#[derive(Debug, Default)]
struct State {
    files: BTreeMap<DeliveryId, Watched>,
    strangers: BTreeSet<(DeliveryId, u32)>,
}

/// All of them.
#[derive(Debug, Default)]
pub(super) struct Reads(Mutex<State>);

impl Reads {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns whether anything is different now.
    pub(super) fn set(&self, files: BTreeMap<DeliveryId, Watched>) -> bool {
        let mut s = self.state();
        let news = s.files != files;
        s.files = files;
        news
    }

    /// The kernel takes no rule for a file in a folder that is gone. Then there is nothing to read either.
    pub(super) fn rules(&self) -> Vec<Rule> {
        self.state()
            .files
            .iter()
            .filter(|(_, w)| Path::new(&w.path).parent().is_some_and(Path::is_dir))
            .map(|(id, w)| for_reads(*id, &w.path, &Vec::from_iter(w.readers.iter().copied())))
            .collect()
    }

    /// Reads one event. This is on the thread that must keep up with the kernel.
    pub(super) fn heard(&self, e: &Event) {
        let id = e
            .key
            .strip_prefix(KEY_READ)
            .and_then(|k| DeliveryId::parse(k).ok());
        let mut s = self.state();
        if let Some(id) = id
            && s.files.contains_key(&id)
            && s.strangers.len() < MOST
        {
            s.strangers.insert((id, e.uid));
        }
    }

    pub(super) fn take(&self) -> Vec<(DeliveryId, u32)> {
        std::mem::take(&mut self.state().strangers)
            .into_iter()
            .collect()
    }
}
