use crate::auth::GitPrincipal;
use actix_web::web::Bytes;
use async_trait::async_trait;
use futures_util::Stream;
use std::path::PathBuf;
use std::pin::Pin;

/// Byte stream accepted by and returned from LFS storage.
pub type LfsByteStream =
    Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static>>;

/// Repository identity and canonical filesystem path passed to an `LfsStore`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsRepo {
    /// Decoded owner segment.
    pub owner: String,
    /// Decoded repository segment, including any `.git` suffix.
    pub name: String,
    /// Decoded repository base path.
    pub base_path: String,
    /// Canonical repository directory.
    pub path: PathBuf,
}

/// Stored LFS object metadata and streaming body.
pub struct LfsRead {
    /// Object byte length.
    pub size: u64,
    /// Streaming object bytes.
    pub body: LfsByteStream,
}

impl std::fmt::Debug for LfsRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LfsRead")
            .field("size", &self.size)
            .field("body", &"<stream>")
            .finish()
    }
}

/// One persisted LFS lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsLock {
    /// UUID string.
    pub id: String,
    /// Locked repository path.
    pub path: String,
    /// Owner principal.
    pub owner: GitPrincipal,
    /// RFC3339 UTC timestamp with second precision.
    pub locked_at: String,
}

/// Normalized lock-list filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsLockFilter {
    /// Exact path filter.
    pub path: Option<String>,
    /// Decimal offset cursor.
    pub cursor: Option<String>,
    /// Page size within `1..=lfs_lock_max_limit`.
    pub limit: usize,
}

/// One page of locks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsLockPage {
    /// Locks in this page.
    pub locks: Vec<LfsLock>,
    /// Cursor for the next page, when present.
    pub next_cursor: Option<String>,
}

/// Result of creating a lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LfsLockCreate {
    /// New lock created.
    Created(LfsLock),
    /// Same owner already holds this path.
    AlreadyOwned(LfsLock),
    /// Another owner holds this path.
    Conflict(LfsLock),
}

/// Result of unlocking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LfsUnlock {
    /// Lock was deleted; contains the previous lock.
    Deleted(LfsLock),
    /// No lock with this id exists.
    NotFound,
    /// Caller is not the owner and did not force.
    Forbidden,
}

/// Storage failure categories.
#[derive(Debug)]
pub enum LfsStoreError {
    /// Object not found.
    NotFound,
    /// Computed object id did not match the requested id.
    OidMismatch {
        /// Requested id.
        expected: String,
        /// Actual computed id.
        actual: String,
    },
    /// Uploaded byte count did not match expected size.
    SizeMismatch {
        /// Expected size.
        expected: u64,
        /// Actual size.
        actual: u64,
    },
    /// Payload exceeded an implementation limit.
    PayloadTooLarge {
        /// Limit in bytes.
        limit: u64,
    },
    /// Filesystem or stream I/O error.
    Io(std::io::Error),
    /// Other backend failure.
    Other(String),
}

impl std::fmt::Display for LfsStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("LFS object not found"),
            Self::OidMismatch { expected, actual } => {
                write!(
                    f,
                    "LFS object hash mismatch: expected {expected}, got {actual}"
                )
            }
            Self::SizeMismatch { expected, actual } => {
                write!(
                    f,
                    "LFS object size mismatch: expected {expected}, got {actual}"
                )
            }
            Self::PayloadTooLarge { limit } => {
                write!(f, "LFS payload exceeds limit of {limit} bytes")
            }
            Self::Io(error) => write!(f, "LFS storage I/O error: {error}"),
            Self::Other(message) => write!(f, "LFS storage error: {message}"),
        }
    }
}

impl std::error::Error for LfsStoreError {}

/// Pluggable LFS object and lock storage.
#[async_trait]
pub trait LfsStore: Send + Sync {
    /// Return the stored object's size, if it exists.
    async fn stat(&self, repo: &LfsRepo, oid: &str) -> Result<Option<u64>, LfsStoreError>;

    /// Open a stored object for streaming download.
    async fn get(&self, repo: &LfsRepo, oid: &str) -> Result<Option<LfsRead>, LfsStoreError>;

    /// Verify and publish an uploaded object.
    async fn put(
        &self,
        repo: &LfsRepo,
        oid: &str,
        expected_size: u64,
        body: LfsByteStream,
    ) -> Result<u64, LfsStoreError>;

    /// List locks with filtering and offset pagination.
    async fn list_locks(
        &self,
        repo: &LfsRepo,
        filter: &LfsLockFilter,
    ) -> Result<LfsLockPage, LfsStoreError>;

    /// Create a lock or report ownership/conflict.
    async fn create_lock(
        &self,
        repo: &LfsRepo,
        owner: &GitPrincipal,
        path: &str,
    ) -> Result<LfsLockCreate, LfsStoreError>;

    /// Delete a lock, enforcing ownership unless `force` is set.
    async fn unlock(
        &self,
        repo: &LfsRepo,
        actor: &GitPrincipal,
        id: &str,
        force: bool,
    ) -> Result<LfsUnlock, LfsStoreError>;
}
