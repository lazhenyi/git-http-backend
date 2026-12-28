mod common;

use async_trait::async_trait;
use common::*;
use git_http_backend::auth::{
    GitAccess, GitAuthOutcome, GitAuthorizationContext, GitAuthorizer, SshLfsContext, SshLfsToken,
    SshLfsTokenIssuer,
};
use git_http_backend::config::SshConfig;
use git_http_backend::hooks::RefOutcome;
use git_http_backend::locks::PushLockManager;
use git_http_backend::ssh::{SshServer, SystemSshAuthenticator};
use git_http_backend::GitHttpApp;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

struct RecordingAuthorizer {
    deny_write: AtomicBool,
    contexts: Mutex<Vec<(GitAccess, String, String)>>,
}

impl RecordingAuthorizer {
    fn new() -> Self {
        Self {
            deny_write: AtomicBool::new(false),
            contexts: Mutex::new(Vec::new()),
        }
    }

    fn deny_write(&self, deny: bool) {
        self.deny_write.store(deny, Ordering::SeqCst);
    }

    fn contexts(&self) -> Vec<(GitAccess, String, String)> {
        self.contexts.lock().unwrap().clone()
    }
}

#[async_trait]
impl GitAuthorizer for RecordingAuthorizer {
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome {
        self.contexts.lock().unwrap().push((
            context.access,
            context.route.base_path.clone(),
            context.principal.name.clone(),
        ));
        if context.access == GitAccess::Write && self.deny_write.load(Ordering::SeqCst) {
            GitAuthOutcome::Forbidden
        } else {
            GitAuthOutcome::Allowed(context.principal.clone())
        }
    }
}

struct TestLfsTokenIssuer;

#[async_trait]
impl SshLfsTokenIssuer for TestLfsTokenIssuer {
    async fn issue(&self, context: &SshLfsContext<'_>) -> Result<SshLfsToken, GitAuthOutcome> {
        let mut header = BTreeMap::new();
        header.insert(
            "Authorization".to_owned(),
            format!(
                "Bearer lfs-{}",
                if context.access == GitAccess::Write {
                    "upload"
                } else {
                    "download"
                }
            ),
        );
        Ok(SshLfsToken {
            header,
            expires_at: Some("2030-01-01T00:00:00Z".to_owned()),
        })
    }
}

struct TestKeys {
    dir: PathBuf,
    key: PathBuf,
    authorized_keys: PathBuf,
    known_hosts: PathBuf,
}

impl TestKeys {
    fn create(root: &Path) -> Self {
        let dir = root.join("ssh-keys");
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("id_ed25519");
        let output = std::process::Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "git-http-backend-test",
                "-f",
            ])
            .arg(&key)
            .output()
            .expect("run ssh-keygen");
        assert!(
            output.status.success(),
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let public_key = std::fs::read_to_string(key.with_extension("pub")).unwrap();
        let authorized_keys = dir.join("authorized_keys");
        std::fs::write(&authorized_keys, public_key).unwrap();
        let known_hosts = dir.join("known_hosts");
        std::fs::write(&known_hosts, "").unwrap();
        Self {
            dir,
            key,
            authorized_keys,
            known_hosts,
        }
    }

    fn generate_extra_key(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        let output = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&path)
            .output()
            .expect("run ssh-keygen");
        assert!(output.status.success());
        path
    }
}

struct RunningSsh {
    port: u16,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl RunningSsh {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
        let _ = self.task.await;
    }
}

async fn start_ssh(app: GitHttpApp<BaseConfig>) -> RunningSsh {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = SshServer::new(app).expect("build SSH server");
    let (shutdown, receiver) = watch::channel(false);
    let task = tokio::spawn(async move {
        if let Err(error) = server.run_on_listener(listener, receiver).await {
            eprintln!("SSH server stopped: {error}");
        }
    });
    tokio::task::yield_now().await;
    RunningSsh {
        port,
        shutdown,
        task,
    }
}

fn test_ssh_config() -> SshConfig {
    SshConfig {
        addr: "127.0.0.1".to_owned(),
        port: 0,
        username: Some("git".to_owned()),
        auth_rejection_time: Duration::from_millis(20),
        command_timeout: Some(Duration::from_secs(30)),
        ..SshConfig::default()
    }
}

fn posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn git_ssh_command(keys: &TestKeys, port: u16) -> String {
    format!(
        "ssh -i \"{}\" -p {} -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=no -o UserKnownHostsFile=\"{}\" -o BatchMode=yes -o LogLevel=ERROR",
        posix(&keys.key),
        port,
        posix(&keys.known_hosts)
    )
}

async fn run_git_ssh(ssh_command: &str, args: &[&str]) -> Output {
    let mut command = tokio::process::Command::new("git");
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .arg("-c")
        .arg(format!("core.sshCommand={ssh_command}"))
        .args(args);
    command.output().await.expect("run git")
}

async fn run_ssh(
    key: &Path,
    known_hosts: &Path,
    port: u16,
    username: &str,
    remote_command: &str,
) -> Output {
    tokio::process::Command::new("ssh")
        .args([
            "-i",
            &posix(key),
            "-p",
            &port.to_string(),
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            &format!("UserKnownHostsFile={}", posix(known_hosts)),
            "-o",
            "BatchMode=yes",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=10",
            &format!("{username}@127.0.0.1"),
            remote_command,
        ])
        .output()
        .await
        .expect("run ssh")
}

fn output_text(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[actix_web::test]
async fn system_ssh_key_clone_push_and_push_hook() {
    let temp = tempfile::tempdir().unwrap();
    let (bare, initial_head) = push_repo(temp.path(), "test", "test.git");
    let keys = TestKeys::create(temp.path());
    let hooks = Arc::new(RecordingHooks::new());
    let authorizer = Arc::new(RecordingAuthorizer::new());
    let app = Template::new(temp.path())
        .with_hooks(hooks.clone())
        .with_locks(PushLockManager::new())
        .build()
        .with_ssh_config(test_ssh_config())
        .with_ssh_authenticator(Arc::new(SystemSshAuthenticator::new(&keys.authorized_keys)))
        .with_authorizer(authorizer.clone());
    let server = start_ssh(app).await;
    let ssh_command = git_ssh_command(&keys, server.port);
    let url = format!("ssh://git@127.0.0.1:{}/test/test.git", server.port);
    let clone_dir = temp.path().join("clone");

    let clone = run_git_ssh(&ssh_command, &["clone", &url, clone_dir.to_str().unwrap()]).await;
    assert_git_success(&clone, "git clone over SSH");
    assert_eq!(
        std::fs::read_to_string(clone_dir.join("README.md")).unwrap(),
        "hello\n"
    );
    assert!(
        hooks.events().is_empty(),
        "upload-pack must not trigger push hooks"
    );
    assert!(authorizer.contexts().iter().any(|context| {
        context.0 == GitAccess::Read && context.1 == "/test/test.git" && context.2 == "git"
    }));

    let new_head = commit_file(&clone_dir, "next.txt", "from ssh\n", "ssh push");
    let push = run_git_ssh(
        &ssh_command,
        &["-C", clone_dir.to_str().unwrap(), "push", &url, "HEAD:main"],
    )
    .await;
    assert_git_success(&push, "git push over SSH");

    let events = hooks.events();
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert!(event.success);
    assert_eq!(event.owner, "test");
    assert_eq!(event.repository, "test.git");
    assert_eq!(event.principal.name, "git");
    assert_eq!(event.updates.len(), 1);
    assert_eq!(event.updates[0].ref_name, "refs/heads/main");
    assert_eq!(event.updates[0].old_oid, initial_head);
    assert_eq!(event.updates[0].new_oid, new_head);
    assert_eq!(event.updates[0].outcome, RefOutcome::Accepted);

    assert_eq!(
        git_ok(&[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ]),
        new_head
    );
    assert!(authorizer.contexts().iter().any(|context| {
        context.0 == GitAccess::Write && context.1 == "/test/test.git" && context.2 == "git"
    }));

    authorizer.deny_write(true);
    let denied_head = commit_file(&clone_dir, "denied.txt", "no push\n", "denied push");
    let denied = run_git_ssh(
        &ssh_command,
        &["-C", clone_dir.to_str().unwrap(), "push", &url, "HEAD:main"],
    )
    .await;
    assert!(!denied.status.success());
    assert!(
        output_text(&denied).contains("Repository access denied"),
        "unexpected denied push output: {}",
        output_text(&denied)
    );
    assert_eq!(
        git_ok(&[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ]),
        new_head
    );
    let mut expected_refs = git_ok(&["--git-dir", bare.to_str().unwrap(), "rev-list", "--all"]);
    expected_refs.push('\n');
    assert!(!expected_refs.contains(&denied_head));

    server.stop().await;
}

#[actix_web::test]
async fn ssh_public_key_and_username_rejections() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let keys = TestKeys::create(temp.path());
    let other_key = keys.generate_extra_key("id_other");
    let app = Template::new(temp.path())
        .build()
        .with_ssh_config(test_ssh_config())
        .with_ssh_authenticator(Arc::new(SystemSshAuthenticator::new(&keys.authorized_keys)));
    let server = start_ssh(app).await;
    let remote = "git-lfs-authenticate test/test.git download";

    let bad_key = run_ssh(&other_key, &keys.known_hosts, server.port, "git", remote).await;
    assert!(!bad_key.status.success());
    assert!(!String::from_utf8_lossy(&bad_key.stdout).contains("href"));

    let bad_user = run_ssh(&keys.key, &keys.known_hosts, server.port, "other", remote).await;
    assert!(!bad_user.status.success());
    assert!(!String::from_utf8_lossy(&bad_user.stdout).contains("href"));

    let invalid_command =
        run_ssh(&keys.key, &keys.known_hosts, server.port, "git", "sh -c id").await;
    assert!(!invalid_command.status.success());
    let invalid_output = output_text(&invalid_command);
    assert!(
        invalid_output.contains("exec request failed")
            || invalid_output.contains("Expected git-upload-pack"),
        "unexpected invalid command output: {invalid_output}"
    );

    let shell = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::process::Command::new("ssh")
            .stdin(Stdio::null())
            .args([
                "-i",
                &posix(&keys.key),
                "-p",
                &server.port.to_string(),
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                &format!("UserKnownHostsFile={}", posix(&keys.known_hosts)),
                "-o",
                "BatchMode=yes",
                "-o",
                "LogLevel=ERROR",
                "git@127.0.0.1",
            ])
            .output()
            .await
            .unwrap()
    })
    .await
    .expect("ssh shell rejection timed out");
    assert!(!shell.status.success());
    let shell_output = output_text(&shell);
    assert!(
        shell_output.contains("shell request failed")
            || shell_output.contains("only supports Git and Git LFS"),
        "unexpected shell output: {shell_output}"
    );

    server.stop().await;
}

#[actix_web::test]
async fn ssh_lfs_authenticate_uses_issuer_and_authorizer() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let keys = TestKeys::create(temp.path());
    let authorizer = Arc::new(RecordingAuthorizer::new());
    let mut ssh_config = test_ssh_config();
    ssh_config.lfs_base_url = Some("https://lfs.example.test/base/".to_owned());
    let app = Template::new(temp.path())
        .build()
        .with_ssh_config(ssh_config)
        .with_ssh_authenticator(Arc::new(SystemSshAuthenticator::new(&keys.authorized_keys)))
        .with_authorizer(authorizer.clone())
        .with_ssh_lfs_token_issuer(Arc::new(TestLfsTokenIssuer));
    let server = start_ssh(app).await;

    let download = run_ssh(
        &keys.key,
        &keys.known_hosts,
        server.port,
        "git",
        "git-lfs-authenticate test/test.git download",
    )
    .await;
    assert!(
        download.status.success(),
        "LFS download auth failed: {}",
        output_text(&download)
    );
    let download_json: Value = serde_json::from_slice(&download.stdout).unwrap();
    assert_eq!(
        download_json["href"],
        "https://lfs.example.test/base/test/test.git/info/lfs"
    );
    assert_eq!(
        download_json["header"]["Authorization"],
        "Bearer lfs-download"
    );
    assert_eq!(download_json["expires_at"], "2030-01-01T00:00:00Z");

    let upload = run_ssh(
        &keys.key,
        &keys.known_hosts,
        server.port,
        "git",
        "git-lfs-authenticate test/test.git upload",
    )
    .await;
    assert!(
        upload.status.success(),
        "LFS upload auth failed: {}",
        output_text(&upload)
    );
    let upload_json: Value = serde_json::from_slice(&upload.stdout).unwrap();
    assert_eq!(upload_json["header"]["Authorization"], "Bearer lfs-upload");
    assert_eq!(
        upload_json["href"],
        "https://lfs.example.test/base/test/test.git/info/lfs"
    );

    let contexts = authorizer.contexts();
    assert!(contexts
        .iter()
        .any(|context| { context.0 == GitAccess::Read && context.1 == "/test/test.git" }));
    assert!(contexts
        .iter()
        .any(|context| { context.0 == GitAccess::Write && context.1 == "/test/test.git" }));

    authorizer.deny_write(true);
    let denied = run_ssh(
        &keys.key,
        &keys.known_hosts,
        server.port,
        "git",
        "git-lfs-authenticate test/test.git upload",
    )
    .await;
    assert!(!denied.status.success());
    assert!(output_text(&denied).contains("Repository access denied"));
    assert!(!String::from_utf8_lossy(&denied.stdout).contains("href"));

    let still_allowed = run_ssh(
        &keys.key,
        &keys.known_hosts,
        server.port,
        "git",
        "git-lfs-authenticate test/test.git download",
    )
    .await;
    assert!(still_allowed.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&still_allowed.stdout).unwrap()["header"]["Authorization"],
        "Bearer lfs-download"
    );

    server.stop().await;
}

#[actix_web::test]
async fn cli_starts_ssh_and_opendal_lfs_storage() {
    let temp = tempfile::tempdir().unwrap();
    push_repo(temp.path(), "test", "test.git");
    let keys = TestKeys::create(temp.path());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = listener.local_addr().unwrap().port();
    drop(listener);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let ssh_port = listener.local_addr().unwrap().port();
    drop(listener);
    let lfs_dir = temp.path().join("cli-opendal-lfs");

    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_server"))
        .args([
            "--root",
            temp.path().to_str().unwrap(),
            "--addr",
            "127.0.0.1",
            "--port",
            &http_port.to_string(),
            "--ssh-addr",
            "127.0.0.1",
            "--ssh-port",
            &ssh_port.to_string(),
            "--ssh-username",
            "git",
            "--ssh-authorized-keys",
            keys.authorized_keys.to_str().unwrap(),
            "--ssh-lfs-base-url",
            "https://cli.example.test",
            "--lfs-local-dir",
            lfs_dir.to_str().unwrap(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn server binary");

    let http_addr = format!("127.0.0.1:{http_port}");
    let mut http_ready = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(&http_addr).await.is_ok() {
            http_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(http_ready, "CLI HTTP listener did not become ready");

    let mut lfs_response = None;
    for _ in 0..100 {
        let output = run_ssh(
            &keys.key,
            &keys.known_hosts,
            ssh_port,
            "git",
            "git-lfs-authenticate test/test.git download",
        )
        .await;
        if output.status.success() {
            lfs_response = Some(output);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let output = lfs_response.expect("CLI SSH LFS authenticate did not succeed");
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        json["href"],
        "https://cli.example.test/test/test.git/info/lfs"
    );
    assert!(
        lfs_dir.exists(),
        "OpenDAL local LFS directory was not created"
    );

    let _ = child.kill().await;
    let _ = child.wait().await;
}
