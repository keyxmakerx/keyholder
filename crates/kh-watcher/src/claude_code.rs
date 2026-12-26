//! Claude Code as the reader: the program that Anthropic publishes, next to this one, signed in by the owner with its own
//! login (decision 0008).
//!
//! Claude Code is made to act, and here it may only read. It is started for one review at a time with no tools, no
//! servers, no settings and an empty folder, and it says at its start what it gave the model. If that is anything but
//! nothing, or a tool is used all the same, it is stopped and its answer is thrown away. What holds if all of that fails
//! is the container: nothing of the owner's is in it but that login and the copy that Claude Code gets anyway.

use std::path::PathBuf;
use std::process::Stdio;

use kh_core::watch::review::INSTRUCTIONS;
use kh_core::watch::wire::Trouble;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command;

use crate::service::trouble;

/// The most bytes that Claude Code may say about one review.
const MOST_SAID: u64 = 4 * 1024 * 1024;

/// How it is started. `--tools ""` leaves the model without any built-in tool.
const ARGS: &[&str] = &[
    "--print",
    "--tools",
    "",
    "--restricted",
    "--strict-mcp-config",
    "--setting-sources",
    "",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--permission-mode",
    "dontAsk",
    "--input-format",
    "text",
    "--output-format",
    "stream-json",
    "--verbose",
];

/// Its whole environment, besides where its login is.
const ENV: &[(&str, &str)] = &[
    ("PATH", "/usr/bin:/bin"),
    ("DISABLE_UPDATES", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
    ("CLAUDE_CODE_DISABLE_AUTO_MEMORY", "1"),
    ("CLAUDE_CODE_DISABLE_CLAUDE_MDS", "1"),
    // What a claude.ai login would bring along.
    ("CLAUDE_CODE_DISABLE_ARTIFACT", "1"),
    ("ENABLE_CLAUDEAI_MCP_SERVERS", "false"),
];

/// Claude Code on this machine.
#[derive(Debug, Clone)]
pub struct ClaudeCode {
    program: PathBuf,
    /// Its home, with its login.
    dir: PathBuf,
}

impl ClaudeCode {
    /// The program, and the folder with its login.
    #[must_use]
    pub fn new(program: PathBuf, dir: PathBuf) -> Self {
        Self { program, dir }
    }

    /// Has lines reviewed. Returns the text of the answer, and the tokens read and written.
    ///
    /// # Errors
    ///
    /// Why there is no answer. Claude Code is stopped then, and also if the caller stops waiting.
    pub async fn ask(&self, model: &str, lines: &str) -> Result<(String, u64, u64), Trouble> {
        let empty = tempfile::tempdir().map_err(|_| Trouble::NotDone)?;
        let mut child = Command::new(&self.program)
            .args(ARGS)
            // One word, so that it can't be read as another option.
            .arg(format!("--model={model}"))
            .args(["--system-prompt", INSTRUCTIONS])
            .env_clear()
            .envs(ENV.iter().copied())
            .env("HOME", &self.dir)
            .env("CLAUDE_CONFIG_DIR", &self.dir)
            .current_dir(empty.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            // It could repeat what was sent.
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| {
                tracing::error!(error = %e, "could not start Claude Code");
                Trouble::NotInstalled
            })?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(Trouble::NotDone);
        };
        let write = async move {
            // If it ends early, what it said tells why.
            let _ = stdin.write_all(lines.as_bytes()).await;
            drop(stdin);
        };
        let ((), said) = tokio::join!(write, listen(BufReader::new(stdout.take(MOST_SAID))));
        let _ = child.kill().await;
        if let Err(t) = &said {
            tracing::warn!(why = t.as_str(), "Claude Code gave no answer");
        }
        said
    }
}

/// Reads what Claude Code says, one JSON object on each line, up to its result.
async fn listen(
    mut out: impl tokio::io::AsyncBufRead + Unpin,
) -> Result<(String, u64, u64), Trouble> {
    let mut line = Vec::new();
    let mut began = false;
    loop {
        line.clear();
        let n = out.read_until(b'\n', &mut line).await;
        if n.map_err(|_| Trouble::NotDone)? == 0 {
            return Err(Trouble::NotDone);
        }
        let v: Value = serde_json::from_slice(&line).map_err(|_| Trouble::BadAnswer)?;
        match (v["type"].as_str(), v["subtype"].as_str()) {
            (Some("system"), Some("init")) => {
                let none = |name: &str| v[name].as_array().is_some_and(Vec::is_empty);
                if !none("tools") || !none("mcp_servers") {
                    return Err(Trouble::HadTools);
                }
                began = true;
            }
            (Some("assistant"), _) => {
                let parts = v["message"]["content"].as_array();
                let harmless = |p: &Value| {
                    matches!(
                        p["type"].as_str(),
                        Some("text" | "thinking" | "redacted_thinking")
                    )
                };
                if !parts.is_some_and(|p| p.iter().all(harmless)) {
                    return Err(Trouble::HadTools);
                }
                if v["error"] == "authentication_failed" {
                    return Err(Trouble::NotSignedIn);
                }
            }
            (Some("result"), subtype) => {
                // It has to have said that there were no tools.
                if !began {
                    return Err(Trouble::HadTools);
                }
                return result(&v, subtype);
            }
            _ => {}
        }
    }
}

fn result(v: &Value, subtype: Option<&str>) -> Result<(String, u64, u64), Trouble> {
    if v["is_error"] != false {
        return Err(match v["api_error_status"].as_u64() {
            Some(401 | 403) => Trouble::NotSignedIn,
            Some(s) => trouble(u16::try_from(s).unwrap_or(400)),
            None => Trouble::Refused,
        });
    }
    if v["stop_reason"] == "refusal" {
        return Err(Trouble::Declined);
    }
    if subtype != Some("success") || v["stop_reason"] != "end_turn" {
        return Err(Trouble::BadAnswer);
    }
    let count = |name: &str| v["usage"][name].as_u64().unwrap_or(0);
    let read = [
        "input_tokens",
        "cache_read_input_tokens",
        "cache_creation_input_tokens",
    ]
    .into_iter()
    .map(count)
    .fold(0, u64::saturating_add);
    let text = v["result"].as_str().unwrap_or_default().to_owned();
    Ok((text, read, count("output_tokens")))
}
