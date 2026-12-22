//! `keyholder anchor-log`: the outside copy of Keyholder's event log, run on another machine.
//!
//! It keeps no events, only anchors: an event's number and its hash. Because each event's hash covers all events before
//! it, that is enough to show later that any of them was changed or cut off. Anchors are appended to one file and
//! never changed or removed. There is no request that does so, not even for Keyholder itself, whose key can only add.
//!
//! It must not share a machine or an account with Keyholder: whoever can edit this file can hide a change to the log.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::anchor_wire::{Key, MAC, NONCE, PAGE, PATH, Page, Row, Send, Side};

/// The file's name in the folder.
pub const FILE: &str = "anchors.jsonl";

/// The anchors, in memory and in their file.
#[derive(Debug)]
pub struct AnchorLog {
    path: PathBuf,
    file: File,
    rows: Vec<Row>,
}

/// Why an anchor was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// It does not go on from what is kept here.
    Conflict,
    /// It makes no sense.
    Invalid,
}

impl AnchorLog {
    /// Opens the file in `dir`, or starts one. Holds a lock on it, so only one receiver writes to it.
    ///
    /// # Errors
    ///
    /// The file cannot be opened, is in use, or holds something other than anchors in order.
    pub fn open(dir: &Path) -> anyhow::Result<Self> {
        let path = dir.join(FILE);
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("cannot open {}", path.display()))?;
        if file.try_lock().is_err() {
            bail!("{} is in use by another anchor log", path.display());
        }
        let mut text = String::new();
        file.read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", path.display()))?;
        // A crash while writing leaves half a line at the end. It was never confirmed, so it can go.
        let whole = text.rfind('\n').map_or(0, |i| i + 1);
        if whole < text.len() {
            tracing::warn!("the last anchor was only half written and is dropped");
            file.set_len(whole as u64)?;
        }
        let mut rows: Vec<Row> = Vec::new();
        for (i, line) in text[..whole].lines().enumerate() {
            let row: Row = serde_json::from_str(line)
                .with_context(|| format!("{} line {} is not an anchor", path.display(), i + 1))?;
            if row.n != rows.len() as u64 + 1 {
                bail!("{} line {} is out of order", path.display(), i + 1);
            }
            rows.push(row);
        }
        Ok(Self { path, file, rows })
    }

    /// How many anchors are kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether none is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Takes an anchor: one further along in the same run, or the first of the next run. One already here is fine.
    /// The inner result says why it was refused.
    ///
    /// # Errors
    ///
    /// The file could not be written.
    pub fn add(&mut self, s: &Send, now_ms: i64) -> std::io::Result<Result<Row, Refused>> {
        if s.epoch < 0 || s.seq < 1 || s.from < 0 || s.from > s.seq {
            return Ok(Err(Refused::Invalid));
        }
        let from = match self.rows.last() {
            None => (s.epoch > 0).then_some(s.from),
            Some(last) if s.epoch == last.epoch && s.seq > last.seq => None,
            Some(last) if s.epoch == last.epoch + 1 => Some(s.from),
            Some(_) => {
                let known = self
                    .rows
                    .iter()
                    .rev()
                    .find(|r| r.epoch == s.epoch && r.seq == s.seq && r.hash == s.hash);
                return Ok(known.cloned().ok_or(Refused::Conflict));
            }
        };
        let row = Row {
            n: self.rows.len() as u64 + 1,
            epoch: s.epoch,
            from,
            seq: s.seq,
            hash: s.hash,
            at_ms: now_ms,
        };
        let mut line = serde_json::to_vec(&row)?;
        line.push(b'\n');
        let before = self.file.metadata()?.len();
        let written = self
            .file
            .write_all(&line)
            .and_then(|()| self.file.sync_data());
        if let Err(e) = written {
            // Half a line must not stay in front of the next one.
            let _ = self.file.set_len(before);
            return Err(e);
        }
        self.rows.push(row.clone());
        Ok(Ok(row))
    }

    /// The anchors after place `n`, oldest first.
    #[must_use]
    pub fn after(&self, n: u64) -> Page {
        let from = usize::try_from(n)
            .unwrap_or(usize::MAX)
            .min(self.rows.len());
        let to = (from + PAGE).min(self.rows.len());
        Page {
            rows: self.rows[from..to].to_vec(),
            more: to < self.rows.len(),
        }
    }
}

#[derive(Debug)]
struct Receiver {
    key: Key,
    log: Mutex<AnchorLog>,
}

/// The receiver's routes.
pub fn router(key: Key, log: AnchorLog) -> Router {
    Router::new()
        .route(PATH, get(list).post(add))
        .layer(DefaultBodyLimit::max(4096))
        .with_state(Arc::new(Receiver {
            key,
            log: Mutex::new(log),
        }))
}

/// Serves the receiver until the process is stopped.
///
/// # Errors
///
/// The key, the folder or the address cannot be used.
pub async fn serve(bind: SocketAddr, dir: &Path, key_file: &Path) -> anyhow::Result<()> {
    let key = Key::from_file(key_file)?;
    let log = AnchorLog::open(dir)?;
    tracing::info!(address = %bind, file = %log.path.display(), anchors = log.len(), "keeping anchors");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, router(key, log))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

/// The nonce, if the request is signed with the shared key.
fn signed(r: &Receiver, method: &Method, uri: &Uri, h: &HeaderMap, body: &[u8]) -> Option<String> {
    let nonce = h.get(NONCE)?.to_str().ok()?;
    let mac = h.get(MAC)?.to_str().ok()?;
    let path = uri.path_and_query()?.as_str();
    (nonce.len() == 32
        && r.key
            .check(Side::Ask(method.as_str(), path), nonce, body, mac))
    .then(|| nonce.to_owned())
}

fn answer(r: &Receiver, nonce: &str, status: StatusCode, body: Vec<u8>) -> Response {
    let mac = r.key.sign(Side::Answer(status.as_u16()), nonce, &body);
    (status, [(MAC, mac)], body).into_response()
}

fn unsigned() -> Response {
    tracing::warn!("a request without the shared key was refused");
    StatusCode::UNAUTHORIZED.into_response()
}

async fn list(State(r): State<Arc<Receiver>>, m: Method, uri: Uri, h: HeaderMap) -> Response {
    let Some(nonce) = signed(&r, &m, &uri, &h, b"") else {
        return unsigned();
    };
    let after = uri
        .query()
        .and_then(|q| q.strip_prefix("after="))
        .and_then(|v| v.parse().ok());
    let Some(after) = after else {
        return answer(&r, &nonce, StatusCode::BAD_REQUEST, Vec::new());
    };
    let page = match r.log.lock() {
        Ok(log) => log.after(after),
        Err(_) => return answer(&r, &nonce, StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    };
    match serde_json::to_vec(&page) {
        Ok(b) => answer(&r, &nonce, StatusCode::OK, b),
        Err(_) => answer(&r, &nonce, StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    }
}

async fn add(
    State(r): State<Arc<Receiver>>,
    m: Method,
    uri: Uri,
    h: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(nonce) = signed(&r, &m, &uri, &h, &body) else {
        return unsigned();
    };
    let Ok(send) = serde_json::from_slice::<Send>(&body) else {
        return answer(&r, &nonce, StatusCode::BAD_REQUEST, Vec::new());
    };
    let added = match r.log.lock() {
        Ok(mut log) => log.add(&send, kh_store::now_ms()),
        Err(_) => return answer(&r, &nonce, StatusCode::INTERNAL_SERVER_ERROR, Vec::new()),
    };
    match added {
        Ok(Ok(row)) => {
            if row.from.is_some() {
                tracing::warn!(epoch = row.epoch, from = row.from, seq = row.seq, hash = %row.hash,
                    "Keyholder started a new run of anchors: a person accepted that its log differs");
            } else {
                tracing::info!(epoch = row.epoch, seq = row.seq, hash = %row.hash, "anchor");
            }
            answer(&r, &nonce, StatusCode::OK, Vec::new())
        }
        Ok(Err(why)) => {
            tracing::warn!(epoch = send.epoch, seq = send.seq, hash = %send.hash, ?why,
                "refused an anchor that does not go on from the ones kept here");
            let status = match why {
                Refused::Conflict => StatusCode::CONFLICT,
                Refused::Invalid => StatusCode::BAD_REQUEST,
            };
            answer(&r, &nonce, status, Vec::new())
        }
        Err(e) => {
            tracing::error!(error = %e, "could not write an anchor");
            answer(&r, &nonce, StatusCode::INTERNAL_SERVER_ERROR, Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kh_core::event::EventHash;

    fn send(epoch: i64, from: i64, seq: i64, h: u8) -> Send {
        Send {
            epoch,
            from,
            seq,
            hash: EventHash([h; 32]),
        }
    }

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("kh-anchors-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn anchors_only_go_forward() {
        let d = dir();
        let mut l = AnchorLog::open(&d).unwrap();
        let mut add = |s: Send| l.add(&s, 1).unwrap();
        assert!(add(send(0, 0, 5, 5)).is_ok());
        assert!(add(send(0, 0, 9, 9)).is_ok());
        // Sent again, as after a lost answer.
        assert_eq!(add(send(0, 0, 9, 9)).unwrap().n, 2);
        assert_eq!(add(send(0, 0, 5, 5)).unwrap().n, 1);
        assert_eq!(add(send(0, 0, 9, 8)), Err(Refused::Conflict));
        assert_eq!(add(send(0, 0, 7, 7)), Err(Refused::Conflict));
        assert_eq!(add(send(2, 0, 10, 1)), Err(Refused::Conflict));
        assert_eq!(add(send(1, 7, 6, 1)), Err(Refused::Invalid));
        assert_eq!(add(send(1, 5, 6, 6)).unwrap().from, Some(5));
        assert_eq!(add(send(0, 0, 20, 1)), Err(Refused::Conflict));
        assert_eq!(l.len(), 3);
    }

    #[test]
    fn anchors_survive_a_restart_and_half_a_line() {
        let d = dir();
        let mut l = AnchorLog::open(&d).unwrap();
        l.add(&send(0, 0, 5, 5), 1).unwrap().unwrap();
        assert!(AnchorLog::open(&d).is_err(), "one receiver at a time");
        l.file.write_all(b"{\"n\":2,\"ep").unwrap();
        drop(l);
        let mut l = AnchorLog::open(&d).unwrap();
        assert_eq!(l.len(), 1);
        l.add(&send(0, 0, 6, 6), 1).unwrap().unwrap();
        drop(l);
        let l = AnchorLog::open(&d).unwrap();
        assert_eq!(l.after(1).rows[0].seq, 6);
        drop(l);
        std::fs::write(d.join(FILE), "not an anchor\n").unwrap();
        assert!(AnchorLog::open(&d).is_err());
    }

    #[test]
    fn long_logs_come_in_pages() {
        let d = dir();
        let mut l = AnchorLog::open(&d).unwrap();
        for i in 1..=(PAGE as i64 + 2) {
            l.rows.push(Row {
                n: u64::try_from(i).unwrap(),
                epoch: 0,
                from: None,
                seq: i,
                hash: EventHash([0; 32]),
                at_ms: 0,
            });
        }
        let first = l.after(0);
        assert!(first.more && first.rows.len() == PAGE);
        let rest = l.after(first.rows.last().unwrap().n);
        assert!(!rest.more && rest.rows.len() == 2);
        assert!(l.after(u64::MAX).rows.is_empty());
    }
}
