#![allow(dead_code)]

use actix_web::http::StatusCode;
use actix_web::web::Bytes;
use actix_web::{web, App, HttpServer};
use async_compression::tokio::bufread::GzipEncoder;
use async_trait::async_trait;
use base64::Engine as _;
use git_http_backend::actix_git_router;
use git_http_backend::auth::{
    GitAccess, GitAuthContext, GitAuthOutcome, GitAuthenticator, GitAuthorizer, GitPrincipal,
};
use git_http_backend::config::GitHttpOptions;
use git_http_backend::hooks::{GitPushHooks, PushEvent};
use git_http_backend::lfs::{FsLfsStore, LfsByteStream, LfsRepo, LfsStore};
use git_http_backend::locks::PushLockManager;
use git_http_backend::{GitConfig, GitHttpApp};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone, Debug)]
pub struct BaseConfig {
    pub root: PathBuf,
}

#[async_trait]
impl GitConfig for BaseConfig {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

#[derive(Clone)]
pub struct Template {
    root: PathBuf,
    options: GitHttpOptions,
    auth: Arc<dyn GitAuthenticator>,
    authorizer: Arc<dyn GitAuthorizer>,
    lfs: Arc<dyn LfsStore>,
    hooks: Arc<dyn GitPushHooks>,
    locks: PushLockManager,
}

impl Template {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let app = GitHttpApp::new(BaseConfig { root: root.clone() });
        Self {
            root,
            options: app.options,
            auth: app.authenticator,
            authorizer: app.authorizer,
            lfs: app.lfs_store,
            hooks: app.push_hooks,
            locks: app.push_locks,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn options(&self) -> &GitHttpOptions {
        &self.options
    }

    pub fn options_mut(&mut self) -> &mut GitHttpOptions {
        &mut self.options
    }

    pub fn with_options(mut self, options: GitHttpOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_auth(mut self, auth: Arc<dyn GitAuthenticator>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_authorizer(mut self, authorizer: Arc<dyn GitAuthorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    pub fn with_lfs(mut self, lfs: Arc<dyn LfsStore>) -> Self {
        self.lfs = lfs;
        self
    }

    pub fn with_hooks(mut self, hooks: Arc<dyn GitPushHooks>) -> Self {
        self.hooks = hooks;
        self
    }

    pub fn with_locks(mut self, locks: PushLockManager) -> Self {
        self.locks = locks;
        self
    }

    pub fn build(&self) -> GitHttpApp<BaseConfig> {
        GitHttpApp::new(BaseConfig {
            root: self.root.clone(),
        })
        .with_options(self.options.clone())
        .with_authenticator(Arc::clone(&self.auth))
        .with_authorizer(Arc::clone(&self.authorizer))
        .with_lfs_store(Arc::clone(&self.lfs))
        .with_push_hooks(Arc::clone(&self.hooks))
        .with_push_locks(self.locks.clone())
    }
}

pub struct RunningServer {
    pub addr: String,
    handle: actix_web::dev::ServerHandle,
}

impl RunningServer {
    pub fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    pub async fn stop(self) {
        let _ = self.handle.stop(true).await;
    }
}

pub async fn start_server(template: Template) -> RunningServer {
    let server = HttpServer::new(move || {
        let app = template.build();
        App::new()
            .app_data(web::Data::new(app))
            .configure(actix_git_router::<GitHttpApp<BaseConfig>>)
    })
    .workers(1)
    .bind(("127.0.0.1", 0))
    .expect("bind test server");
    let addr = server.addrs()[0].to_string();
    let server = server.run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    wait_ready(&addr).await;
    RunningServer { addr, handle }
}

async fn wait_ready(addr: &str) {
    for _ in 0..100 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("server at {addr} did not become ready");
}

#[derive(Debug)]
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("response is not JSON")
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(line_end) = find_bytes(data, b"\r\n") {
        let line = String::from_utf8_lossy(&data[..line_end]);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = match usize::from_str_radix(size_text, 16) {
            Ok(size) => size,
            Err(_) => break,
        };
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    out
}

fn parse_response(buffer: &[u8], is_head: bool) -> RawResponse {
    let Some(header_end) = find_bytes(buffer, b"\r\n\r\n") else {
        panic!(
            "invalid HTTP response without header terminator: {:?}",
            String::from_utf8_lossy(buffer)
        );
    };
    let header_text = String::from_utf8_lossy(&buffer[..header_end]);
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            line.split_once(':')
                .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect();
    let mut body = buffer[header_end + 4..].to_vec();
    if is_head {
        body.clear();
    } else if headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    }) {
        body = decode_chunked(&body);
    } else if let Some(length) = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
    {
        body.truncate(length.min(body.len()));
    }
    RawResponse {
        status,
        headers,
        body,
    }
}

async fn read_all_response(
    mut reader: tokio::net::tcp::OwnedReadHalf,
    is_head: bool,
) -> RawResponse {
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), reader.read_to_end(&mut buffer))
        .await
        .expect("timed out waiting for HTTP response")
        .expect("failed reading HTTP response");
    parse_response(&buffer, is_head)
}

pub async fn request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let has_length = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let has_chunked = headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"));
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        if !has_length && !has_chunked {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .await
        .expect("write request head");
    if let Some(body) = body {
        stream.write_all(body).await.expect("write request body");
    }
    stream.flush().await.expect("flush request");
    let (reader, writer) = stream.into_split();
    let response = read_all_response(reader, method == "HEAD").await;
    drop(writer);
    response
}

pub async fn send_chunked(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    chunks: Vec<Vec<u8>>,
    delay: Duration,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n");
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("transfer-encoding") {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let prefix = format!("{:x}\r\n", chunk.len());
        stream.write_all(prefix.as_bytes()).await.unwrap();
        stream.write_all(&chunk).await.unwrap();
        stream.write_all(b"\r\n").await.unwrap();
        stream.flush().await.unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
    stream.write_all(b"0\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();
    let (reader, writer) = stream.into_split();
    let response = read_all_response(reader, method == "HEAD").await;
    drop(writer);
    response
}

pub async fn send_partial(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body_prefix: &[u8],
    total_length: usize,
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    let mut has_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_length {
        head.push_str(&format!("Content-Length: {total_length}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await.unwrap();
    if !body_prefix.is_empty() {
        stream.write_all(body_prefix).await.unwrap();
    }
    stream.flush().await.unwrap();
    let (reader, writer) = stream.into_split();
    let response = read_all_response(reader, method == "HEAD").await;
    drop(writer);
    response
}

pub async fn send_and_drop(addr: &str, path: &str, headers: &[(&str, &str)], total: usize) {
    let mut stream = TcpStream::connect(addr).await.expect("connect to server");
    let mut head = format!("POST {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (name, value) in headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!("Content-Length: {total}\r\n\r\n"));
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(b"w").await.unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(stream);
}

pub async fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzipEncoder::new(tokio::io::BufReader::new(data));
    let mut out = Vec::new();
    encoder.read_to_end(&mut out).await.unwrap();
    out
}

pub fn basic(user: &str, password: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
    )
}

pub fn git_ok(args: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git {:?} failed\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

pub async fn git_cmd(args: Vec<String>) -> Output {
    tokio::process::Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .await
        .expect("run git")
}

pub fn init_bare(root: &Path, owner: &str, repo: &str) -> PathBuf {
    let path = root.join(owner).join(repo);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    git_ok(&["init", "--bare", "-b", "main", path.to_str().unwrap()]);
    path
}

pub fn init_work(path: &Path, file: &str, content: &str) -> String {
    std::fs::create_dir_all(path).unwrap();
    git_ok(&["-C", path.to_str().unwrap(), "init", "-b", "main"]);
    std::fs::write(path.join(file), content).unwrap();
    git_ok(&["-C", path.to_str().unwrap(), "add", "."]);
    git_ok(&[
        "-C",
        path.to_str().unwrap(),
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-m",
        "initial",
    ]);
    git_ok(&["-C", path.to_str().unwrap(), "rev-parse", "HEAD"])
}

pub fn commit_file(work: &Path, file: &str, content: &str, message: &str) -> String {
    std::fs::write(work.join(file), content).unwrap();
    git_ok(&["-C", work.to_str().unwrap(), "add", "."]);
    git_ok(&[
        "-C",
        work.to_str().unwrap(),
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "commit",
        "-m",
        message,
    ]);
    git_ok(&["-C", work.to_str().unwrap(), "rev-parse", "HEAD"])
}

pub fn push_repo(root: &Path, owner: &str, repo: &str) -> (PathBuf, String) {
    let bare = init_bare(root, owner, repo);
    let work = tempfile::tempdir().unwrap();
    let commit = init_work(work.path(), "README.md", "hello\n");
    git_ok(&[
        "-C",
        work.path().to_str().unwrap(),
        "push",
        bare.to_str().unwrap(),
        "HEAD:refs/heads/main",
    ]);
    git_ok(&["--git-dir", bare.to_str().unwrap(), "repack", "-ad"]);
    git_ok(&["--git-dir", bare.to_str().unwrap(), "update-server-info"]);
    (bare, commit)
}

pub async fn git_push(url: &str, work: &Path, refspec: &str, extra: &[&str]) -> Output {
    let mut args = vec!["-C".to_owned(), work.to_str().unwrap().to_owned()];
    args.extend([
        "-c".to_owned(),
        "user.name=Test".to_owned(),
        "-c".to_owned(),
        "user.email=test@example.com".to_owned(),
        "push".to_owned(),
    ]);
    for item in extra {
        args.push((*item).to_owned());
    }
    args.extend([url.to_owned(), refspec.to_owned()]);
    git_cmd(args).await
}

pub fn assert_git_success(output: &Output, context: &str) {
    assert!(
        output.status.success(),
        "{context} failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub async fn lfs_put(store: &FsLfsStore, repo: &LfsRepo, data: &[u8]) -> String {
    let oid = sha256_hex(data);
    let stream: LfsByteStream = Box::pin(futures_util::stream::iter(vec![Ok::<Bytes, io::Error>(
        Bytes::from(data.to_vec()),
    )]));
    let size = store
        .put(repo, &oid, data.len() as u64, stream)
        .await
        .expect("seed LFS object");
    assert_eq!(size, data.len() as u64);
    oid
}

pub fn lfs_repo(root: &Path, owner: &str, repo: &str) -> LfsRepo {
    let base_path = format!("/{owner}/{repo}");
    let path = root.join(owner).join(repo);
    let path = std::fs::canonicalize(path).expect("canonical LFS repo");
    LfsRepo {
        owner: owner.to_owned(),
        name: repo.to_owned(),
        base_path,
        path,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMode {
    AllowAll,
    RequireUser,
    ReadOnly,
}

#[derive(Debug)]
pub struct TestAuth {
    pub mode: AuthMode,
    pub accesses: Mutex<Vec<GitAccess>>,
}

impl TestAuth {
    pub fn new(mode: AuthMode) -> Self {
        Self {
            mode,
            accesses: Mutex::new(Vec::new()),
        }
    }

    pub fn accesses(&self) -> Vec<GitAccess> {
        self.accesses.lock().unwrap().clone()
    }
}

#[async_trait]
impl GitAuthenticator for TestAuth {
    async fn authenticate(&self, context: &GitAuthContext<'_>) -> GitAuthOutcome {
        self.accesses.lock().unwrap().push(context.access);
        match self.mode {
            AuthMode::AllowAll => GitAuthOutcome::Allowed(GitPrincipal::anonymous()),
            AuthMode::ReadOnly => {
                if context.access == GitAccess::Read {
                    GitAuthOutcome::Allowed(GitPrincipal::anonymous())
                } else {
                    GitAuthOutcome::Unauthenticated
                }
            }
            AuthMode::RequireUser => {
                let Some(credentials) = context.credentials else {
                    return GitAuthOutcome::Unauthenticated;
                };
                if credentials.token() == "forbidden" {
                    return GitAuthOutcome::Forbidden;
                }
                let username = credentials.username().unwrap_or("bearer");
                if credentials.token() == "good" && credentials.username().is_none() {
                    return GitAuthOutcome::Allowed(GitPrincipal {
                        id: "bearer-user".to_owned(),
                        name: "Bearer User".to_owned(),
                    });
                }
                if credentials.username().is_some() {
                    return GitAuthOutcome::Allowed(GitPrincipal {
                        id: username.to_owned(),
                        name: username.to_owned(),
                    });
                }
                GitAuthOutcome::Unauthenticated
            }
        }
    }
}

#[derive(Debug)]
pub struct RecordingHooks {
    pub events: Mutex<Vec<PushEvent>>,
    pub fail: bool,
    pub delay: Duration,
    pub active: AtomicUsize,
    pub max_active: AtomicUsize,
}

impl RecordingHooks {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            fail: false,
            delay: Duration::ZERO,
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
        }
    }

    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::new()
        }
    }

    pub fn delayed(delay: Duration) -> Self {
        Self {
            delay,
            ..Self::new()
        }
    }

    pub fn events(&self) -> Vec<PushEvent> {
        self.events.lock().unwrap().clone()
    }
}

#[async_trait]
impl GitPushHooks for RecordingHooks {
    async fn after_push(
        &self,
        event: &PushEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_active.fetch_max(active, Ordering::SeqCst);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.events.lock().unwrap().push(event.clone());
        self.active.fetch_sub(1, Ordering::SeqCst);
        if self.fail {
            Err("test hook failure".into())
        } else {
            Ok(())
        }
    }
}

pub fn status_is(response: &RawResponse, expected: u16) {
    assert_eq!(
        response.status,
        expected,
        "unexpected status {} body={:?} headers={:?}",
        StatusCode::from_u16(response.status)
            .map(|code| format!("{code}"))
            .unwrap_or_else(|_| response.status.to_string()),
        response.text(),
        response.headers
    );
}

pub fn make_upload_request(head_oid: &str, extra_wants: &[String]) -> Vec<u8> {
    let mut body = Vec::new();
    let first = format!("want {head_oid} multi_ack_detailed side-band-64k thin-pack ofs-delta\n");
    let len = first.len() + 4;
    body.extend_from_slice(format!("{len:04x}{first}").as_bytes());
    for oid in extra_wants {
        let line = format!("want {oid}\n");
        body.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
    }
    body.extend_from_slice(b"00000009done\n");
    body
}
