#![warn(clippy::doc_markdown, missing_debug_implementations)]
#![doc = include_str!("../README.md")]

/// Actix-web integration.
pub mod actix;
/// Authentication and authorization types.
pub mod auth;
/// Server and runtime options.
pub mod config;
/// Push event hooks.
pub mod hooks;
/// Git LFS protocol and storage.
pub mod lfs;
/// Push serialization locks.
pub mod locks;
/// SSH transport, system authentication, and SSH LFS support.
pub mod ssh;

use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;

pub use actix::handler::ActixGitHttp;
pub use actix::router as actix_git_router;
use auth::{
    AllowAllAuthorizer, AllowAnonymous, AnonymousSshLfsTokenIssuer, GitAuthenticator,
    GitAuthorizer, SshAuthenticator, SshLfsTokenIssuer,
};
use config::{GitHttpOptions, SshConfig};
use hooks::{GitPushHooks, NoopPushHooks};
use lfs::{FsLfsStore, LfsStore};
use locks::PushLockManager;

/// Configuration and pluggable services for the Git HTTP backend.
#[async_trait]
pub trait GitConfig: Send + Sync {
    /// Map a decoded repository base path such as `/owner/repo.git` to a directory.
    async fn rewrite(&self, path: String) -> PathBuf;

    /// Runtime options for this backend.
    fn options(&self) -> GitHttpOptions {
        GitHttpOptions::default()
    }

    /// Authentication provider.
    fn authenticator(&self) -> Arc<dyn GitAuthenticator> {
        Arc::new(AllowAnonymous)
    }

    /// Authorization provider applied after authentication.
    fn authorizer(&self) -> Arc<dyn GitAuthorizer> {
        Arc::new(AllowAllAuthorizer)
    }

    /// SSH server options.
    fn ssh_config(&self) -> SshConfig {
        SshConfig::default()
    }

    /// SSH public-key authentication provider.
    fn ssh_authenticator(&self) -> Arc<dyn SshAuthenticator> {
        Arc::new(ssh::SystemSshAuthenticator::default())
    }

    /// SSH LFS authentication response token issuer.
    fn ssh_lfs_token_issuer(&self) -> Arc<dyn SshLfsTokenIssuer> {
        Arc::new(AnonymousSshLfsTokenIssuer)
    }

    /// LFS object and lock storage.
    fn lfs_store(&self) -> Arc<dyn LfsStore> {
        Arc::new(FsLfsStore)
    }

    /// Hooks invoked after receive-pack finishes.
    fn push_hooks(&self) -> Arc<dyn GitPushHooks> {
        Arc::new(NoopPushHooks)
    }

    /// Per-repository push lock manager.
    fn push_locks(&self) -> PushLockManager {
        PushLockManager::shared()
    }
}

/// Wrapper that combines a base `GitConfig` with explicit service overrides.
pub struct GitHttpApp<T> {
    /// Base configuration providing `rewrite`.
    pub config: T,
    /// Runtime options.
    pub options: GitHttpOptions,
    /// Authentication provider.
    pub authenticator: Arc<dyn GitAuthenticator>,
    /// Authorization provider.
    pub authorizer: Arc<dyn GitAuthorizer>,
    /// SSH server options.
    pub ssh_config: SshConfig,
    /// SSH public-key authenticator.
    pub ssh_authenticator: Arc<dyn SshAuthenticator>,
    /// SSH LFS token issuer.
    pub ssh_lfs_token_issuer: Arc<dyn SshLfsTokenIssuer>,
    /// LFS storage.
    pub lfs_store: Arc<dyn LfsStore>,
    /// Push hooks.
    pub push_hooks: Arc<dyn GitPushHooks>,
    /// Push lock manager.
    pub push_locks: PushLockManager,
}

impl<T> std::fmt::Debug for GitHttpApp<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHttpApp")
            .field("options", &self.options)
            .field("ssh_config", &self.ssh_config)
            .finish_non_exhaustive()
    }
}

impl<T: Clone> Clone for GitHttpApp<T> {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            options: self.options.clone(),
            authenticator: Arc::clone(&self.authenticator),
            authorizer: Arc::clone(&self.authorizer),
            ssh_config: self.ssh_config.clone(),
            ssh_authenticator: Arc::clone(&self.ssh_authenticator),
            ssh_lfs_token_issuer: Arc::clone(&self.ssh_lfs_token_issuer),
            lfs_store: Arc::clone(&self.lfs_store),
            push_hooks: Arc::clone(&self.push_hooks),
            push_locks: self.push_locks.clone(),
        }
    }
}

impl<T: GitConfig> GitHttpApp<T> {
    /// Wrap a base config, inheriting its service defaults.
    pub fn new(config: T) -> Self {
        let options = config.options();
        let authenticator = config.authenticator();
        let authorizer = config.authorizer();
        let ssh_config = config.ssh_config();
        let ssh_authenticator = config.ssh_authenticator();
        let ssh_lfs_token_issuer = config.ssh_lfs_token_issuer();
        let lfs_store = config.lfs_store();
        let push_hooks = config.push_hooks();
        let push_locks = config.push_locks();
        Self {
            config,
            options,
            authenticator,
            authorizer,
            ssh_config,
            ssh_authenticator,
            ssh_lfs_token_issuer,
            lfs_store,
            push_hooks,
            push_locks,
        }
    }

    /// Replace runtime options.
    pub fn with_options(mut self, options: GitHttpOptions) -> Self {
        self.options = options;
        self
    }

    /// Replace the authenticator.
    pub fn with_authenticator(mut self, auth: Arc<dyn GitAuthenticator>) -> Self {
        self.authenticator = auth;
        self
    }

    /// Replace the authorization provider.
    pub fn with_authorizer(mut self, authorizer: Arc<dyn GitAuthorizer>) -> Self {
        self.authorizer = authorizer;
        self
    }

    /// Replace SSH server options.
    pub fn with_ssh_config(mut self, config: SshConfig) -> Self {
        self.ssh_config = config;
        self
    }

    /// Replace the SSH public-key authenticator.
    pub fn with_ssh_authenticator(mut self, auth: Arc<dyn SshAuthenticator>) -> Self {
        self.ssh_authenticator = auth;
        self
    }

    /// Replace the SSH LFS token issuer.
    pub fn with_ssh_lfs_token_issuer(mut self, issuer: Arc<dyn SshLfsTokenIssuer>) -> Self {
        self.ssh_lfs_token_issuer = issuer;
        self
    }

    /// Replace LFS storage.
    pub fn with_lfs_store(mut self, store: Arc<dyn LfsStore>) -> Self {
        self.lfs_store = store;
        self
    }

    /// Replace push hooks.
    pub fn with_push_hooks(mut self, hooks: Arc<dyn GitPushHooks>) -> Self {
        self.push_hooks = hooks;
        self
    }

    /// Replace the push lock manager.
    pub fn with_push_locks(mut self, locks: PushLockManager) -> Self {
        self.push_locks = locks;
        self
    }

    /// Validate the configured options.
    pub fn validate(&self) -> Result<(), String> {
        self.options.validate()?;
        self.ssh_config.validate()
    }
}

#[async_trait]
impl<T: GitConfig> GitConfig for GitHttpApp<T> {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.config.rewrite(path).await
    }

    fn options(&self) -> GitHttpOptions {
        self.options.clone()
    }

    fn authenticator(&self) -> Arc<dyn GitAuthenticator> {
        Arc::clone(&self.authenticator)
    }

    fn authorizer(&self) -> Arc<dyn GitAuthorizer> {
        Arc::clone(&self.authorizer)
    }

    fn ssh_config(&self) -> SshConfig {
        self.ssh_config.clone()
    }

    fn ssh_authenticator(&self) -> Arc<dyn SshAuthenticator> {
        Arc::clone(&self.ssh_authenticator)
    }

    fn ssh_lfs_token_issuer(&self) -> Arc<dyn SshLfsTokenIssuer> {
        Arc::clone(&self.ssh_lfs_token_issuer)
    }

    fn lfs_store(&self) -> Arc<dyn LfsStore> {
        Arc::clone(&self.lfs_store)
    }

    fn push_hooks(&self) -> Arc<dyn GitPushHooks> {
        Arc::clone(&self.push_hooks)
    }

    fn push_locks(&self) -> PushLockManager {
        self.push_locks.clone()
    }
}
