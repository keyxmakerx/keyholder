//! A stand-in for the AI service that reviews (decision 0008): https, both forms of asking, and a "model" that knows the
//! planted lines by heart. It shows that the way there and back works, and nothing about how good a real model is.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use kh_core::watch::review::PLANTS;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
use tokio_rustls::{TlsAcceptor, rustls};

/// The name it goes by.
pub const HOST: &str = "ai.example";

/// One request that it got.
#[derive(Debug, Clone)]
pub struct Asked {
    /// Its path.
    pub path: String,
    /// The head of the request with its first line, as it came.
    pub head: String,
    /// The body.
    pub body: Value,
}

impl Asked {
    /// The lines to review, in either form.
    #[must_use]
    pub fn lines(&self) -> &str {
        self.body["messages"]
            .as_array()
            .and_then(|m| m.last())
            .and_then(|m| m["content"].as_str())
            .unwrap_or_default()
    }

    /// The value of a header.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    /// A whole answer with this text, in the form that was asked for.
    #[must_use]
    pub fn says(&self, text: &str) -> (u16, Value) {
        let answer = if self.path.ends_with("/v1/messages") {
            json!({
                "type": "message", "role": "assistant", "stop_reason": "end_turn",
                "content": [{ "type": "thinking", "thinking": "", "signature": "x" }, { "type": "text", "text": text }],
                "usage": { "input_tokens": 1000, "output_tokens": 50 },
            })
        } else {
            json!({
                "choices": [{ "index": 0, "finish_reason": "stop",
                              "message": { "role": "assistant", "content": text, "refusal": null } }],
                "usage": { "prompt_tokens": 1000, "completion_tokens": 50 },
            })
        };
        (200, answer)
    }

    /// What a model that knows the planted lines answers, with `more` findings.
    #[must_use]
    pub fn reviewed(&self, more: &[Value]) -> (u16, Value) {
        let mut found: Vec<Value> = more.to_vec();
        for line in self.lines().lines() {
            let l: Value = serde_json::from_str(line).unwrap();
            let program = l["program"].as_str().unwrap_or_default();
            let args = l["args"].as_str().unwrap_or_default();
            // `shred` is in the lines that a new service is tried with.
            if program == "/usr/bin/shred" || PLANTS.iter().any(|p| p.looks_like(program, args)) {
                found.push(json!({ "kind": "other", "level": "medium", "lines": [l["n"]], "why": "It is planted." }));
            }
        }
        self.says(&json!({ "findings": found }).to_string())
    }
}

type Reply = Box<dyn Fn(&Asked) -> (u16, Value) + Send>;

/// The stand-in.
pub struct StandIn {
    /// Where it listens.
    pub addr: SocketAddr,
    /// The certificate to trust.
    pub ca_pem: String,
    asked: Arc<Mutex<Vec<Asked>>>,
    reply: Arc<Mutex<Reply>>,
}

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StandIn({})", self.addr)
    }
}

impl StandIn {
    /// Starts it on this machine, on any port. It answers as [`Asked::reviewed`] does.
    pub async fn start() -> Self {
        Self::on("127.0.0.1:0", HOST).await
    }

    /// Starts it on an address, with a name.
    pub async fn on(addr: &str, name: &str) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind(addr).await.unwrap();
        let me = Self {
            addr: listener.local_addr().unwrap(),
            ca_pem: cert.cert.pem(),
            asked: Arc::default(),
            reply: Arc::new(Mutex::new(Box::new(|a| a.reviewed(&[])))),
        };
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let (asked, reply) = (Arc::clone(&me.asked), Arc::clone(&me.reply));
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let (acceptor, asked, reply) =
                    (acceptor.clone(), Arc::clone(&asked), Arc::clone(&reply));
                tokio::spawn(async move { serve(s, &acceptor, &asked, &reply).await });
            }
        });
        me
    }

    /// Its address, as an owner would give it.
    #[must_use]
    pub fn url(&self) -> String {
        format!("https://{HOST}:{}", self.addr.port())
    }

    /// Answers like this from now on.
    pub fn answer(&self, reply: impl Fn(&Asked) -> (u16, Value) + Send + 'static) {
        *self.reply.lock().unwrap() = Box::new(reply);
    }

    /// Everything it was asked, and forgets it.
    #[must_use]
    pub fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

/// One request on each connection. A connection that ends early is none.
async fn serve(
    s: TcpStream,
    acceptor: &TlsAcceptor,
    asked: &Mutex<Vec<Asked>>,
    reply: &Mutex<Reply>,
) -> Option<()> {
    let mut s = acceptor.accept(s).await.ok()?;
    let mut got = Vec::new();
    let (head, start) = loop {
        s.read_buf(&mut got).await.ok().filter(|n| *n > 0)?;
        if let Some(i) = got.windows(4).position(|w| w == b"\r\n\r\n") {
            break (String::from_utf8(got[..i].to_vec()).unwrap(), i + 4);
        }
    };
    let mut a = Asked {
        path: head.split(' ').nth(1)?.to_owned(),
        head,
        body: Value::Null,
    };
    let len: usize = a.header("content-length")?.parse().ok()?;
    while got.len() < start + len {
        s.read_buf(&mut got).await.ok().filter(|n| *n > 0)?;
    }
    a.body = serde_json::from_slice(&got[start..]).unwrap();
    let (status, body) = (reply.lock().unwrap())(&a);
    asked.lock().unwrap().push(a);
    let body = body.to_string();
    let answer = format!(
        "HTTP/1.1 {status} x\r\ncontent-type: application/json\r\nlocation: https://{HOST}/elsewhere\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(answer.as_bytes()).await.ok()?;
    s.shutdown().await.ok()
}
