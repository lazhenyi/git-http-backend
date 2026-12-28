//! Git over SSH server with system `authorized_keys` authentication and a
//! pluggable `git-lfs-authenticate` token issuer.
//!
//! Environment variables:
//! - `GIT_ROOT`: directory containing bare repositories (default: `repos`)
//! - `SSH_ADDR`: listen address (default: `127.0.0.1`)
//! - `SSH_PORT`: listen port (default: `2222`)
//! - `SSH_HOST_KEY`: optional persistent OpenSSH host private key
//! - `SSH_AUTHORIZED_KEYS`: optional authorized keys file (defaults to the
//!   system `~/.ssh/authorized_keys`)
//! - `LFS_BASE_URL`: HTTP LFS base URL advertised by `git-lfs-authenticate`
//!
//! Pair this with `examples/http_server.rs` for the actual LFS transfer
//! endpoint, and replace the example token issuer with one that issues tokens
//! accepted by your HTTP LFS authenticator.

use async_trait::async_trait;
use git_http_backend::auth::{GitAuthOutcome, SshLfsContext, SshLfsToken, SshLfsTokenIssuer};
use git_http_backend::config::SshConfig;
use git_http_backend::ssh::{SshServer, SystemSshAuthenticator};
use git_http_backend::{GitConfig, GitHttpApp};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Clone)]
struct RootConfig {
    root: PathBuf,
}

#[async_trait]
impl GitConfig for RootConfig {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

struct ExampleLfsTokenIssuer;

#[async_trait]
impl SshLfsTokenIssuer for ExampleLfsTokenIssuer {
    async fn issue(&self, context: &SshLfsContext<'_>) -> Result<SshLfsToken, GitAuthOutcome> {
        let mut header = BTreeMap::new();
        header.insert(
            "Authorization".to_owned(),
            format!("Bearer lfs-{}", context.principal.name),
        );
        Ok(SshLfsToken {
            header,
            expires_at: None,
        })
    }
}

fn ssh_config() -> SshConfig {
    SshConfig {
        addr: std::env::var("SSH_ADDR").unwrap_or_else(|_| "127.0.0.1".to_owned()),
        port: std::env::var("SSH_PORT")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(2222),
        host_key_path: std::env::var_os("SSH_HOST_KEY").map(PathBuf::from),
        username: Some("git".to_owned()),
        lfs_base_url: std::env::var("LFS_BASE_URL").ok(),
        ..SshConfig::default()
    }
}

fn ssh_authenticator(configured: Option<&Path>) -> Arc<SystemSshAuthenticator> {
    match configured {
        Some(path) => Arc::new(SystemSshAuthenticator::new(path)),
        None => Arc::new(SystemSshAuthenticator::default()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::var("GIT_ROOT").unwrap_or_else(|_| "repos".to_owned()));
    let configured_keys = std::env::var_os("SSH_AUTHORIZED_KEYS").map(PathBuf::from);
    let app = GitHttpApp::new(RootConfig { root })
        .with_ssh_config(ssh_config())
        .with_ssh_authenticator(ssh_authenticator(configured_keys.as_deref()))
        .with_ssh_lfs_token_issuer(Arc::new(ExampleLfsTokenIssuer));
    app.validate()
        .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;
    let config = app.ssh_config.clone();
    let server = SshServer::new(app)?;
    println!(
        "Git SSH server listening on ssh://git@{}:{}",
        config.addr, config.port
    );
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    server.run(shutdown_rx).await?;
    Ok(())
}
