//! The loop: ask the server for work every few seconds, also while a review runs, so that a disconnected service is
//! forgotten at once.

use std::time::Duration;

use kh_core::id::ReviewId;
use kh_core::watch::wire::{Answer, Ask, Connect, Format, Outcome, POLL_SECS, Trouble};
use tokio::task::JoinHandle;

use crate::desk::{Desk, DeskError};
use crate::keep::Keep;
use crate::service::Services;

/// All there is.
#[derive(Debug)]
pub struct Watcher {
    desk: Desk,
    keep: Keep,
    services: Services,
    connected: Option<Connect>,
    work: Option<(ReviewId, JoinHandle<Outcome>)>,
    /// A review that is over, until the server has heard of it.
    over: Option<(ReviewId, Outcome)>,
}

impl Watcher {
    /// Starts with what is kept.
    ///
    /// # Errors
    ///
    /// The kept connection can't be read.
    pub fn new(desk: Desk, keep: Keep, services: Services) -> std::io::Result<Self> {
        Ok(Self {
            connected: keep.load()?,
            desk,
            keep,
            services,
            work: None,
            over: None,
        })
    }

    /// Runs until the process ends.
    pub async fn run(mut self) {
        let mut quiet = false;
        loop {
            match self.step().await {
                Ok(()) => quiet = false,
                // Once is enough: the server may be down for a while.
                Err(e) if !quiet => {
                    tracing::warn!(error = %e, "could not ask for work");
                    quiet = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_secs(POLL_SECS)).await;
        }
    }

    /// One round: say what is over, and ask what is next.
    ///
    /// # Errors
    ///
    /// The server can't be asked. What is over is said again in the next round.
    pub async fn step(&mut self) -> Result<(), DeskError> {
        if self.work.as_ref().is_some_and(|(_, w)| w.is_finished())
            && let Some((id, w)) = self.work.take()
        {
            // Only a bug ends it without an outcome.
            let outcome = w.await.unwrap_or(Outcome::Failed(Trouble::NotDone));
            self.over = Some((id, outcome));
        }
        if let Some((id, outcome)) = &self.over {
            let done = Ask::Done {
                id: *id,
                outcome: outcome.clone(),
            };
            self.desk.ask(&done).await?;
            self.over = None;
        }
        let next = Ask::Next {
            connection: self.connected.as_ref().map(|c| c.id.clone()),
            working_on: self.work.as_ref().map(|(id, _)| *id),
        };
        match self.desk.ask(&next).await? {
            Answer::Nothing => {}
            Answer::Connect(c) => self.connect(*c).await?,
            Answer::Forget => self.forget().await,
            Answer::Review(r) => {
                // The server knows which connection it is for, and so does this end.
                if let Some(c) = self.connected.clone().filter(|c| c.id == r.connection)
                    && self.work.is_none()
                {
                    let services = self.services.clone();
                    let text = r.text;
                    self.work = Some((
                        r.id,
                        tokio::spawn(async move { services.review(&c, &text).await }),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Tries a service, and keeps it if it works.
    async fn connect(&mut self, c: Connect) -> Result<(), DeskError> {
        let trouble = self.try_and_keep(&c).await.err();
        let id = c.id.clone();
        if trouble.is_none() {
            self.connected = Some(c);
            tracing::info!("a service was connected");
        }
        self.desk.ask(&Ask::Connected { id, trouble }).await?;
        Ok(())
    }

    /// Claude Code runs as this user, so no key may be in the file while it runs.
    async fn try_and_keep(&mut self, c: &Connect) -> Result<(), Trouble> {
        let not_kept = |e: std::io::Error| {
            tracing::error!(error = %e, "could not keep the connected service");
            Trouble::NotDone
        };
        let claude_code = c.format == Format::ClaudeCode;
        if claude_code {
            self.keep.forget().map_err(not_kept)?;
        }
        let tried = self.services.check(c).await;
        if tried.is_ok() {
            // Before the new key is written: what still runs may be Claude Code.
            self.stop().await;
            return self.keep.store(c).map_err(not_kept);
        }
        if claude_code && let Some(before) = &self.connected {
            self.keep.store(before).map_err(not_kept)?;
        }
        tried
    }

    /// Ends a review that runs, and waits until it has ended.
    async fn stop(&mut self) {
        if let Some((_, w)) = self.work.take() {
            w.abort();
            let _ = w.await;
        }
        self.over = None;
    }

    async fn forget(&mut self) {
        self.stop().await;
        match self.keep.forget() {
            Ok(()) => {
                self.connected = None;
                tracing::info!("the service was disconnected, and its key deleted");
            }
            // It stays connected here, so the server says so again.
            Err(e) => tracing::error!(error = %e, "could not delete the service's key"),
        }
    }
}
