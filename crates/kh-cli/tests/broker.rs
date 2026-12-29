//! The kh binary and real git, against the real server and the real broker, with a git server
//! (`git http-backend`) behind TLS that wants a password only the vault has.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../../kh-noleak/tests/world/mod.rs"]
mod world;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;
use tokio::io::AsyncWriteExt as _;
use world::World;

const VALUE: &str = "forge-password-7c1f-42aa-b0d9";

/// A git server: the CGI program git ships, behind basic auth. `/api/…` answers with what it got.
async fn forge(root: PathBuf, req: Request) -> Response {
    let want = format!("Basic {}", STANDARD.encode(format!("bot:{VALUE}")));
    let h = req.headers().clone();
    if h.get(header::AUTHORIZATION).map(HeaderValue::as_bytes) != Some(want.as_bytes()) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let text = |n: HeaderName| {
        h.get(n)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    let (method, uri) = (req.method().clone(), req.uri().clone());
    let body = axum::body::to_bytes(req.into_body(), 64 * 1024 * 1024)
        .await
        .unwrap();
    if uri.path().starts_with("/api/") {
        let status = match uri.path() {
            "/api/missing" => StatusCode::NOT_FOUND,
            _ => StatusCode::OK,
        };
        let said = format!("{method} {uri} {}", String::from_utf8_lossy(&body));
        return (status, said).into_response();
    }
    let mut p = tokio::process::Command::new("git")
        .arg("http-backend")
        .env("GIT_PROJECT_ROOT", root)
        .env("GIT_HTTP_EXPORT_ALL", "1")
        .env("REMOTE_USER", "bot")
        .env("REQUEST_METHOD", method.as_str())
        .env("PATH_INFO", uri.path())
        .env("QUERY_STRING", uri.query().unwrap_or_default())
        .env("CONTENT_TYPE", text(header::CONTENT_TYPE))
        .env("CONTENT_LENGTH", body.len().to_string())
        .env("HTTP_CONTENT_ENCODING", text(header::CONTENT_ENCODING))
        .env(
            "GIT_PROTOCOL",
            text(HeaderName::from_static("git-protocol")),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = p.stdin.take().unwrap();
    let write = async move {
        let _ = stdin.write_all(&body).await;
    };
    let (out, ()) = tokio::join!(p.wait_with_output(), write);
    let out = out.unwrap().stdout;
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let mut r = Response::new(Body::from(out[end + 4..].to_vec()));
    for line in std::str::from_utf8(&out[..end]).unwrap().lines() {
        let (k, v) = line.split_once(": ").unwrap();
        if k.eq_ignore_ascii_case("status") {
            *r.status_mut() = v[..3].parse().unwrap();
        } else {
            let k = HeaderName::from_bytes(k.as_bytes()).unwrap();
            r.headers_mut().insert(k, v.parse().unwrap());
        }
    }
    r
}

/// Runs kh as the agent would, in `dir`, off the async workers.
async fn kh(w: &World, dir: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_kh"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("KH_URL", &w.server)
        .env("KH_TOKEN", &w.token)
        .current_dir(dir)
        .stdin(Stdio::null())
        .args(args);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[track_caller]
fn good(o: &Output) -> String {
    assert!(
        o.status.success(),
        "{:?}: {}{}",
        o.status,
        text(&o.stdout),
        text(&o.stderr)
    );
    text(&o.stdout)
}

/// Runs git with no Keyholder in sight.
fn git(dir: &Path, args: &[&str]) -> String {
    good(
        &Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir)
            .output()
            .unwrap(),
    )
}

async fn setup() -> (World, tempfile::TempDir, tempfile::TempDir) {
    let root = tempfile::tempdir().unwrap();
    git(
        root.path(),
        &["init", "-q", "--bare", "-b", "main", "me/app.git"],
    );
    git(
        &root.path().join("me/app.git"),
        &["config", "http.receivepack", "true"],
    );
    let at = root.path().to_path_buf();
    let service = Router::new().fallback(any(move |req| forge(at.clone(), req)));
    let w = world::world(service).await;
    (w, root, tempfile::tempdir().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_clones_and_pushes_without_the_password() {
    let (mut w, root, home) = setup().await;
    let home = home.path();
    let app = format!("https://{}/me/app.git", w.service);
    let both = "GET HEAD /**\ngit-fetch git-push /me/app";
    let loan = w.lend("forge/app", "password", "basic", both, VALUE).await;

    let o = kh(&w, home, &["git", &loan, "clone", "-q", &app]).await;
    good(&o);
    let work = home.join("app");
    // The remote is the forge itself, and no setting or token was left behind.
    assert_eq!(git(&work, &["remote", "get-url", "origin"]).trim(), app);
    let left = std::fs::read_to_string(work.join(".git/config")).unwrap();
    assert!(!left.contains("broker") && !left.contains("kh_"), "{left}");
    assert!(!home.join(".gitconfig").exists());

    git(&work, &["config", "user.name", "CI bot"]);
    git(&work, &["config", "user.email", "ci@example.com"]);
    // Large enough that git asks before it sends, and sends in chunks.
    let mut big = String::new();
    for i in 0..120_000u32 {
        big.push_str(&format!("{:08x}\n", i.wrapping_mul(2_654_435_761)));
    }
    std::fs::write(work.join("big.txt"), big).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-qm", "First"]);
    let o = kh(
        &w,
        &work,
        &[
            "git",
            &loan,
            "-c",
            "http.postBuffer=65536",
            "push",
            "-q",
            "origin",
            "HEAD:main",
        ],
    )
    .await;
    good(&o);
    let head = git(&work, &["rev-parse", "HEAD"]);
    let bare = root.path().join("me/app.git");
    assert_eq!(git(&bare, &["rev-parse", "main"]), head);

    // A second clone gets it all back.
    let o = kh(&w, home, &["git", &loan, "clone", "-q", &app, "again"]).await;
    good(&o);
    assert_eq!(git(&home.join("again"), &["rev-parse", "HEAD"]), head);

    // Each request was one use, and each was recorded.
    let (asked, ended, uses): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM broker_requests), (SELECT count(*) FROM broker_results),
                (SELECT uses_made FROM loans)",
    )
    .fetch_one(w.store.pool())
    .await
    .unwrap();
    assert!(asked >= 7, "{asked}");
    assert_eq!((asked, uses), (ended, asked));

    // Without the loan, git gets nowhere and nobody is asked for a password.
    let o = kh(&w, home, &["return", &loan]).await;
    good(&o);
    let o = kh(&w, home, &["git", &loan, "clone", "-q", &app, "third"]).await;
    assert!(!o.status.success());
    assert!(!text(&o.stderr).contains(VALUE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_for_reading_cannot_push() {
    let (mut w, root, home) = setup().await;
    let home = home.path();
    let app = format!("https://{}/me/app.git", w.service);
    // POST is allowed everywhere, which still allows no push.
    let read = "GET HEAD POST /**\ngit-fetch /me/app";
    let loan = w.lend("forge/app", "password", "basic", read, VALUE).await;
    good(&kh(&w, home, &["git", &loan, "clone", "-q", &app]).await);
    let work = home.join("app");
    git(&work, &["config", "user.name", "CI bot"]);
    git(&work, &["config", "user.email", "ci@example.com"]);
    git(
        &work,
        &["commit", "-q", "--allow-empty", "-m", "Not allowed"],
    );
    let o = kh(
        &w,
        &work,
        &["git", &loan, "push", "-q", "origin", "HEAD:main"],
    )
    .await;
    assert!(!o.status.success());
    let bare = root.path().join("me/app.git");
    assert_eq!(git(&bare, &["for-each-ref"]), "");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kh_sends_requests_on_a_loan() {
    let (mut w, _root, home) = setup().await;
    let home = home.path();
    let allow = "GET HEAD /**\nPOST /api/notes\nGET /api/me ?page";
    let loan = w.lend("forge/api", "password", "basic", allow, VALUE).await;
    let at = |path: &str| format!("https://{}{path}", w.service);

    // An agent can see where its loan may be used, and for what.
    let status = good(&kh(&w, home, &["status", "--json"]).await);
    let status: Value = serde_json::from_str(&status).unwrap();
    let d = &status["loans"][0]["destination"];
    assert_eq!(d["hosts"][0], w.service.as_str());
    assert_eq!(d["allow"][1], "POST /api/notes");
    assert_eq!(d["allow"][2], "GET /api/me ?page");
    assert_eq!(d["deny"][0], "GET /admin/**");

    let o = kh(&w, home, &["send", &loan, "GET", &at("/api/me?page=2")]).await;
    assert_eq!(good(&o), "GET /api/me?page=2 ");
    let o = kh(&w, home, &["send", &loan, "GET", &at("/api/me?all=1")]).await;
    assert_eq!(o.status.code(), Some(77));
    let says = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(says.contains("not that query"), "{says}");
    let note = at("/api/notes");
    let o = kh(&w, home, &["send", &loan, "POST", &note, "-d", "hello"]).await;
    assert_eq!(good(&o), "POST /api/notes hello");
    std::fs::write(home.join("note.txt"), "from a file").unwrap();
    let args = ["send", &loan, "POST", &note, "--data-file", "note.txt"];
    let o = kh(&w, home, &args).await;
    assert_eq!(good(&o), "POST /api/notes from a file");

    // The service's own error: its answer, and an exit code of its own.
    let o = kh(&w, home, &["send", &loan, "GET", &at("/api/missing")]).await;
    assert_eq!(o.status.code(), Some(22), "{}", text(&o.stderr));
    assert_eq!(text(&o.stdout), "GET /api/missing ");
    // Refused by a rule, or by the host.
    for (method, url) in [
        ("GET", at("/admin/users")),
        ("DELETE", at("/api/notes")),
        ("GET", "https://elsewhere.example/".into()),
    ] {
        let o = kh(&w, home, &["send", &loan, method, &url]).await;
        assert_eq!(o.status.code(), Some(77), "{}", text(&o.stderr));
        assert_eq!(text(&o.stdout), "");
    }

    // The address for other tools.
    let o = kh(&w, home, &["url", &loan, &at("/api/me")]).await;
    let want = format!("http://{}/broker/{loan}/{}/api/me\n", w.broker, w.service);
    assert_eq!(good(&o), want);
}
