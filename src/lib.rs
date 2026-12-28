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

use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::Arc;

pub use actix::handler::ActixGitHttp;
pub use actix::router as actix_git_router;
use auth::{AllowAnonymous, GitAuthenticator};
use config::GitHttpOptions;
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

    /// Authentication and authorization provider.
    fn authenticator(&self) -> Arc<dyn GitAuthenticator> {
        Arc::new(AllowAnonymous)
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
            .finish_non_exhaustive()
    }
}

impl<T: GitConfig> GitHttpApp<T> {
    /// Wrap a base config, inheriting its service defaults.
    pub fn new(config: T) -> Self {
        let options = config.options();
        let authenticator = config.authenticator();
        let lfs_store = config.lfs_store();
        let push_hooks = config.push_hooks();
        let push_locks = config.push_locks();
        Self {
            config,
            options,
            authenticator,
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
        self.options.validate()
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
