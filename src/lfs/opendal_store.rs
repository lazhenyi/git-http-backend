use crate::auth::GitPrincipal;
use crate::lfs::protocol::valid_oid;
use crate::lfs::storage::{
    LfsByteStream, LfsLock, LfsLockCreate, LfsLockFilter, LfsLockPage, LfsRead, LfsRepo, LfsStore,
    LfsStoreError, LfsUnlock,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use opendal::{services, ErrorKind, Operator};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};

const LOCK_PREFIX: &str = "lfs";

static LOCKS: LazyLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// `OpenDAL`-backed LFS object and lock storage.
///
/// Any `OpenDAL` operator (local filesystem, S3, or another provider) can back
/// the same repository-relative layout:
/// `{owner}/{repo}/lfs/objects/<oid[0..2]>/<oid[2..4]>/<oid>` and
/// `{owner}/{repo}/lfs/locks.json`.
#[derive(Clone)]
pub struct OpenDalLfsStore {
    operator: Operator,
    prefix: String,
}

impl fmt::Debug for OpenDalLfsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDalLfsStore")
            .field("prefix", &self.prefix)
            .finish_non_exhaustive()
    }
}

/// Configuration for the `OpenDAL` S3 service.
#[derive(Clone, Default)]
pub struct OpenDalS3Config {
    /// Target bucket.
    pub bucket: String,
    /// Optional S3 region.
    pub region: Option<String>,
    /// Optional custom endpoint, for S3-compatible object stores.
    pub endpoint: Option<String>,
    /// Optional static access key id.
    pub access_key_id: Option<String>,
    /// Optional static secret access key.
    pub secret_access_key: Option<String>,
    /// Optional static session token.
    pub session_token: Option<String>,
    /// Optional root prefix inside the bucket.
    pub root: Option<String>,
    /// Optional LFS layout prefix inside the operator.
    pub prefix: Option<String>,
}

impl fmt::Debug for OpenDalS3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenDalS3Config")
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[redacted]"),
            )
            .field("root", &self.root)
            .field("prefix", &self.prefix)
            .finish()
    }
}

impl OpenDalLfsStore {
    /// Wrap an existing `OpenDAL` operator.
    pub fn from_operator(operator: Operator) -> Self {
        Self {
            operator,
            prefix: String::new(),
        }
    }

    /// Add a key prefix inside the operator.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into().trim_matches('/').to_owned();
        self
    }

    /// Create a local filesystem store rooted at `root`.
    pub fn local(root: impl AsRef<Path>) -> Result<Self, LfsStoreError> {
        let root = root.as_ref();
        std::fs::create_dir_all(root).map_err(LfsStoreError::Io)?;
        let canonical = std::fs::canonicalize(root).map_err(LfsStoreError::Io)?;
        let root_text = canonical
            .to_str()
            .ok_or_else(|| LfsStoreError::Other("local LFS root is not valid UTF-8".to_owned()))?;
        let builder = services::Fs::default().root(root_text);
        let operator = Operator::new(builder).map_err(opendal_error_to_other)?;
        Ok(Self::from_operator(operator))
    }

    /// Create an S3 (or S3-compatible) store.
    pub fn s3(config: OpenDalS3Config) -> Result<Self, LfsStoreError> {
        if config.bucket.trim().is_empty() {
            return Err(LfsStoreError::Other(
                "S3 bucket must not be empty".to_owned(),
            ));
        }
        let mut builder = services::S3::default().bucket(&config.bucket);
        if let Some(region) = config.region.as_deref() {
            builder = builder.region(region);
        }
        if let Some(endpoint) = config.endpoint.as_deref() {
            builder = builder.endpoint(endpoint);
        }
        if let Some(root) = config.root.as_deref() {
            builder = builder.root(root);
        }
        if let Some(access_key_id) = config.access_key_id.as_deref() {
            builder = builder.access_key_id(access_key_id);
        }
        if let Some(secret_access_key) = config.secret_access_key.as_deref() {
            builder = builder.secret_access_key(secret_access_key);
        }
        if let Some(session_token) = config.session_token.as_deref() {
            builder = builder.session_token(session_token);
        }
        let operator = Operator::new(builder).map_err(opendal_error_to_other)?;
        let mut store = Self::from_operator(operator);
        if let Some(prefix) = config.prefix {
            store = store.with_prefix(prefix);
        }
        Ok(store)
    }

    fn repo_prefix(&self, repo: &LfsRepo) -> String {
        let repo_key = repo.base_path.trim_matches('/');
        if self.prefix.is_empty() {
            repo_key.to_owned()
        } else {
            format!("{}/{repo_key}", self.prefix)
        }
    }

    fn object_key(&self, repo: &LfsRepo, oid: &str) -> String {
        format!(
            "{}/{LOCK_PREFIX}/objects/{}/{}/{oid}",
            self.repo_prefix(repo),
            &oid[..2],
            &oid[2..4]
        )
    }

    fn temp_key(&self, repo: &LfsRepo) -> String {
        format!(
            "{}/{LOCK_PREFIX}/tmp/{}.part",
            self.repo_prefix(repo),
            uuid::Uuid::new_v4()
        )
    }

    fn locks_key(&self, repo: &LfsRepo) -> String {
        format!("{}/{LOCK_PREFIX}/locks.json", self.repo_prefix(repo))
    }

    async fn lock_for(&self, repo: &LfsRepo) -> tokio::sync::OwnedMutexGuard<()> {
        let key = self.locks_key(repo);
        let mutex = {
            let mut locks = LOCKS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            locks
                .entry(key)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        mutex.lock_owned().await
    }

    async fn cleanup(&self, key: &str) {
        let _ = self.operator.delete(key).await;
    }

    async fn publish(
        &self,
        temp: &str,
        target: &str,
        existing_ok_size: Option<u64>,
    ) -> Result<(), LfsStoreError> {
        if self.operator.rename(temp, target).await.is_ok() {
            return Ok(());
        }
        if let Some(expected_size) = existing_ok_size {
            if let Ok(metadata) = self.operator.stat(target).await {
                if metadata.is_file() && metadata.content_length() == expected_size {
                    self.cleanup(temp).await;
                    return Ok(());
                }
            }
        }
        if self.operator.copy(temp, target).await.is_ok() {
            self.cleanup(temp).await;
            return Ok(());
        }
        let _ = self.operator.delete(target).await;
        if self.operator.rename(temp, target).await.is_ok() {
            return Ok(());
        }
        if self.operator.copy(temp, target).await.is_ok() {
            self.cleanup(temp).await;
            return Ok(());
        }
        if let Ok(buffer) = self.operator.read(temp).await {
            if self.operator.write(target, buffer).await.is_ok() {
                self.cleanup(temp).await;
                return Ok(());
            }
        }
        self.cleanup(temp).await;
        Err(LfsStoreError::Other(
            "failed to publish LFS object or lock file".to_owned(),
        ))
    }

    async fn read_records(&self, repo: &LfsRepo) -> Result<Vec<LockRecord>, LfsStoreError> {
        let key = self.locks_key(repo);
        match self.operator.read(&key).await {
            Ok(buffer) => {
                let bytes = buffer.to_bytes();
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    return Ok(Vec::new());
                }
                serde_json::from_slice(&bytes)
                    .map_err(|error| LfsStoreError::Other(format!("invalid locks file: {error}")))
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(opendal_error_to_io(error)),
        }
    }

    async fn write_records(
        &self,
        repo: &LfsRepo,
        records: &[LockRecord],
    ) -> Result<(), LfsStoreError> {
        let payload = serde_json::to_vec(records)
            .map_err(|error| LfsStoreError::Other(format!("cannot serialize locks: {error}")))?;
        let temp = format!(
            "{}/{LOCK_PREFIX}/tmp/{}.locks.tmp",
            self.repo_prefix(repo),
            uuid::Uuid::new_v4()
        );
        let target = self.locks_key(repo);
        let mut writer = match self.operator.writer(&temp).await {
            Ok(writer) => writer,
            Err(error) => return Err(opendal_error_to_io(error)),
        };
        if let Err(error) = writer.write(payload).await {
            let _ = writer.abort().await;
            self.cleanup(&temp).await;
            return Err(opendal_error_to_io(error));
        }
        if let Err(error) = writer.close().await {
            self.cleanup(&temp).await;
            return Err(opendal_error_to_io(error));
        }
        self.publish(&temp, &target, None).await
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LockRecord {
    id: String,
    path: String,
    owner: LockOwner,
    locked_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LockOwner {
    id: String,
    name: String,
}

impl LockRecord {
    fn into_lock(self) -> LfsLock {
        LfsLock {
            id: self.id,
            path: self.path,
            owner: GitPrincipal {
                id: self.owner.id,
                name: self.owner.name,
            },
            locked_at: self.locked_at,
        }
    }
}

fn opendal_error_to_io(error: opendal::Error) -> LfsStoreError {
    LfsStoreError::Io(std::io::Error::from(error))
}

fn opendal_error_to_other(error: opendal::Error) -> LfsStoreError {
    LfsStoreError::Other(error.to_string())
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[async_trait]
impl LfsStore for OpenDalLfsStore {
    async fn stat(&self, repo: &LfsRepo, oid: &str) -> Result<Option<u64>, LfsStoreError> {
        if !valid_oid(oid) {
            return Ok(None);
        }
        let key = self.object_key(repo, oid);
        match self.operator.stat(&key).await {
            Ok(metadata) if metadata.is_file() => Ok(Some(metadata.content_length())),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(opendal_error_to_io(error)),
        }
    }

    async fn get(&self, repo: &LfsRepo, oid: &str) -> Result<Option<LfsRead>, LfsStoreError> {
        if !valid_oid(oid) {
            return Ok(None);
        }
        let key = self.object_key(repo, oid);
        let size = match self.stat(repo, oid).await? {
            Some(size) => size,
            None => return Ok(None),
        };
        let reader = match self.operator.reader(&key).await {
            Ok(reader) => reader,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(opendal_error_to_io(error)),
        };
        let stream = reader
            .into_bytes_stream(..)
            .await
            .map_err(opendal_error_to_io)?;
        let body = stream;
        Ok(Some(LfsRead {
            size,
            body: Box::pin(body),
        }))
    }

    async fn put(
        &self,
        repo: &LfsRepo,
        oid: &str,
        expected_size: u64,
        mut body: LfsByteStream,
    ) -> Result<u64, LfsStoreError> {
        if !valid_oid(oid) {
            return Err(LfsStoreError::Other("invalid object id".to_owned()));
        }
        let temp = self.temp_key(repo);
        let target = self.object_key(repo, oid);
        let mut writer = match self.operator.writer(&temp).await {
            Ok(writer) => writer,
            Err(error) => return Err(opendal_error_to_io(error)),
        };
        let mut hasher = Sha256::new();
        let mut size = 0_u64;
        let mut exceeded = false;
        let mut stream_error: Option<std::io::Error> = None;
        while let Some(chunk) = body.next().await {
            match chunk {
                Ok(bytes) => {
                    size = size.saturating_add(bytes.len() as u64);
                    if size > expected_size {
                        exceeded = true;
                    }
                    if !exceeded {
                        hasher.update(&bytes);
                        if let Err(error) = writer.write(bytes).await {
                            let _ = writer.abort().await;
                            self.cleanup(&temp).await;
                            return Err(opendal_error_to_io(error));
                        }
                    }
                }
                Err(error) => {
                    stream_error = Some(error);
                    break;
                }
            }
        }
        if let Some(error) = stream_error {
            let _ = writer.abort().await;
            self.cleanup(&temp).await;
            return Err(LfsStoreError::Io(error));
        }
        if exceeded {
            let _ = writer.abort().await;
            self.cleanup(&temp).await;
            return Err(LfsStoreError::SizeMismatch {
                expected: expected_size,
                actual: size,
            });
        }
        if let Err(error) = writer.close().await {
            self.cleanup(&temp).await;
            return Err(opendal_error_to_io(error));
        }
        let actual_oid = hex_encode(&hasher.finalize());
        if actual_oid != oid {
            self.cleanup(&temp).await;
            return Err(LfsStoreError::OidMismatch {
                expected: oid.to_owned(),
                actual: actual_oid,
            });
        }
        if size != expected_size {
            self.cleanup(&temp).await;
            return Err(LfsStoreError::SizeMismatch {
                expected: expected_size,
                actual: size,
            });
        }
        self.publish(&temp, &target, Some(expected_size)).await?;
        Ok(size)
    }

    async fn list_locks(
        &self,
        repo: &LfsRepo,
        filter: &LfsLockFilter,
    ) -> Result<LfsLockPage, LfsStoreError> {
        let _guard = self.lock_for(repo).await;
        let offset = match filter.cursor.as_deref() {
            Some(cursor) => cursor
                .parse::<usize>()
                .map_err(|_| LfsStoreError::Other("invalid cursor".to_owned()))?,
            None => 0,
        };
        let mut records = self.read_records(repo).await?;
        records.retain(|record| {
            filter
                .path
                .as_deref()
                .is_none_or(|wanted| record.path == wanted)
        });
        records.sort_by(|left, right| {
            (left.locked_at.as_str(), left.id.as_str())
                .cmp(&(right.locked_at.as_str(), right.id.as_str()))
        });
        let total = records.len();
        let end = offset.saturating_add(filter.limit).min(total);
        let locks: Vec<LfsLock> = if offset < total {
            records[offset..end]
                .iter()
                .cloned()
                .map(LockRecord::into_lock)
                .collect()
        } else {
            Vec::new()
        };
        let next_cursor = (end < total).then(|| end.to_string());
        Ok(LfsLockPage { locks, next_cursor })
    }

    async fn create_lock(
        &self,
        repo: &LfsRepo,
        owner: &GitPrincipal,
        path: &str,
    ) -> Result<LfsLockCreate, LfsStoreError> {
        let _guard = self.lock_for(repo).await;
        let mut records = self.read_records(repo).await?;
        if let Some(existing) = records.iter().find(|record| record.path == path) {
            if existing.owner.id == owner.id {
                return Ok(LfsLockCreate::AlreadyOwned(existing.clone().into_lock()));
            }
            return Ok(LfsLockCreate::Conflict(existing.clone().into_lock()));
        }
        let record = LockRecord {
            id: uuid::Uuid::new_v4().to_string(),
            path: path.to_owned(),
            owner: LockOwner {
                id: owner.id.clone(),
                name: owner.name.clone(),
            },
            locked_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        };
        records.push(record.clone());
        self.write_records(repo, &records).await?;
        Ok(LfsLockCreate::Created(record.into_lock()))
    }

    async fn unlock(
        &self,
        repo: &LfsRepo,
        actor: &GitPrincipal,
        id: &str,
        force: bool,
    ) -> Result<LfsUnlock, LfsStoreError> {
        let _guard = self.lock_for(repo).await;
        let mut records = self.read_records(repo).await?;
        let Some(index) = records.iter().position(|record| record.id == id) else {
            return Ok(LfsUnlock::NotFound);
        };
        if records[index].owner.id != actor.id && !force {
            return Ok(LfsUnlock::Forbidden);
        }
        let removed = records.remove(index);
        self.write_records(repo, &records).await?;
        Ok(LfsUnlock::Deleted(removed.into_lock()))
    }
}

/// Convenience alias for a local `OpenDAL` store used in tests and documentation.
pub fn local_opendal_store(root: impl AsRef<Path>) -> Result<OpenDalLfsStore, LfsStoreError> {
    OpenDalLfsStore::local(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::web::Bytes;
    use futures_util::stream;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn repo_fixture() -> (TempDir, LfsRepo) {
        let temp = tempfile::tempdir().unwrap();
        let path: PathBuf = temp.path().join("owner").join("repo.git");
        std::fs::create_dir_all(&path).unwrap();
        let repo = LfsRepo {
            owner: "owner".to_owned(),
            name: "repo.git".to_owned(),
            base_path: "/owner/repo.git".to_owned(),
            path,
        };
        (temp, repo)
    }

    fn stream_of(content: Vec<u8>) -> LfsByteStream {
        Box::pin(stream::iter(vec![Ok::<Bytes, std::io::Error>(
            Bytes::from(content),
        )]))
    }

    fn sha256_hex(content: &[u8]) -> String {
        hex_encode(&Sha256::digest(content))
    }

    async fn read_object(store: &OpenDalLfsStore, repo: &LfsRepo, oid: &str) -> Vec<u8> {
        let read = store.get(repo, oid).await.unwrap().unwrap();
        let mut body = read.body;
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next().await {
            bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(bytes.len() as u64, read.size);
        bytes
    }

    #[actix_web::test]
    async fn local_roundtrip_mismatch_and_reupload() {
        let (temp, repo) = repo_fixture();
        let root = temp.path().join("lfs-root");
        let store = OpenDalLfsStore::local(&root).unwrap();
        let content = b"opendal-local-lfs".to_vec();
        let oid = sha256_hex(&content);
        assert_eq!(store.stat(&repo, &oid).await.unwrap(), None);
        assert!(store.get(&repo, &oid).await.unwrap().is_none());
        assert_eq!(
            store
                .put(
                    &repo,
                    &oid,
                    content.len() as u64,
                    stream_of(content.clone())
                )
                .await
                .unwrap(),
            content.len() as u64
        );
        assert_eq!(
            store.stat(&repo, &oid).await.unwrap(),
            Some(content.len() as u64)
        );
        assert_eq!(read_object(&store, &repo, &oid).await, content);
        store
            .put(
                &repo,
                &oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await
            .unwrap();
        let wrong_oid = "0".repeat(64);
        let mismatch = store
            .put(
                &repo,
                &wrong_oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await
            .unwrap_err();
        assert!(matches!(mismatch, LfsStoreError::OidMismatch { .. }));
        assert_eq!(store.stat(&repo, &wrong_oid).await.unwrap(), None);
        let size = store
            .put(&repo, &oid, 3, stream_of(b"hello".to_vec()))
            .await
            .unwrap_err();
        assert!(matches!(
            size,
            LfsStoreError::SizeMismatch {
                expected: 3,
                actual: 5
            }
        ));
    }

    #[actix_web::test]
    async fn memory_locks_lifecycle_and_pagination() {
        let (_temp, repo) = repo_fixture();
        let operator = Operator::new(opendal::services::Memory::default()).unwrap();
        let store = OpenDalLfsStore::from_operator(operator).with_prefix("lfs");
        let alice = GitPrincipal {
            id: "alice".to_owned(),
            name: "Alice".to_owned(),
        };
        let bob = GitPrincipal {
            id: "bob".to_owned(),
            name: "Bob".to_owned(),
        };
        let created = store.create_lock(&repo, &alice, "a.bin").await.unwrap();
        assert!(matches!(created, LfsLockCreate::Created(_)));
        let again = store.create_lock(&repo, &alice, "a.bin").await.unwrap();
        assert!(matches!(again, LfsLockCreate::AlreadyOwned(_)));
        let conflict = store.create_lock(&repo, &bob, "a.bin").await.unwrap();
        assert!(matches!(conflict, LfsLockCreate::Conflict(_)));
        assert!(matches!(
            store.create_lock(&repo, &bob, "b.bin").await.unwrap(),
            LfsLockCreate::Created(_)
        ));
        let page = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: None,
                    cursor: None,
                    limit: 1,
                },
            )
            .await
            .unwrap();
        assert_eq!(page.locks.len(), 1);
        assert_eq!(page.next_cursor.as_deref(), Some("1"));
        let second = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: None,
                    cursor: Some("1".to_owned()),
                    limit: 10,
                },
            )
            .await
            .unwrap();
        assert_eq!(second.locks.len(), 1);
        assert_eq!(second.next_cursor, None);
        let filtered = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: Some("a.bin".to_owned()),
                    cursor: None,
                    limit: 10,
                },
            )
            .await
            .unwrap();
        assert_eq!(filtered.locks.len(), 1);
        assert_eq!(filtered.locks[0].owner.id, "alice");
        let lock_id = filtered.locks[0].id.clone();
        assert!(matches!(
            store.unlock(&repo, &bob, &lock_id, false).await.unwrap(),
            LfsUnlock::Forbidden
        ));
        assert!(matches!(
            store.unlock(&repo, &alice, &lock_id, false).await.unwrap(),
            LfsUnlock::Deleted(_)
        ));
        assert!(matches!(
            store.unlock(&repo, &alice, &lock_id, false).await.unwrap(),
            LfsUnlock::NotFound
        ));
    }

    #[actix_web::test]
    async fn memory_objects_roundtrip() {
        let (_temp, repo) = repo_fixture();
        let operator = Operator::new(opendal::services::Memory::default()).unwrap();
        let store = OpenDalLfsStore::from_operator(operator);
        let content = vec![7_u8; 200_000];
        let oid = sha256_hex(&content);
        store
            .put(
                &repo,
                &oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await
            .unwrap();
        assert_eq!(read_object(&store, &repo, &oid).await, content);
    }

    #[test]
    fn s3_config_debug_redacts_credentials() {
        let config = OpenDalS3Config {
            bucket: "demo".to_owned(),
            region: Some("us-east-1".to_owned()),
            access_key_id: Some("access".to_owned()),
            secret_access_key: Some("super-secret".to_owned()),
            session_token: Some("token-value".to_owned()),
            ..OpenDalS3Config::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret"));
        assert!(!debug.contains("token-value"));
        assert!(!debug.contains("\"access\""));
        assert!(debug.contains("[redacted]"));
        let store = OpenDalLfsStore::s3(config).unwrap();
        assert_eq!(store.prefix, "");
        assert!(OpenDalLfsStore::s3(OpenDalS3Config::default()).is_err());
    }

    #[actix_web::test]
    async fn aborted_stream_cleans_temporary_object() {
        let (_temp, repo) = repo_fixture();
        let operator = Operator::new(opendal::services::Memory::default()).unwrap();
        let store = OpenDalLfsStore::from_operator(operator);
        let oid = sha256_hex(b"never-complete");
        let failing = Box::pin(stream::iter(vec![
            Ok(Bytes::from_static(b"never-complete")),
            Err(std::io::Error::other("stream failure")),
        ]));
        let result = store.put(&repo, &oid, 14, failing).await;
        assert!(matches!(result, Err(LfsStoreError::Io(_))));
        assert_eq!(store.stat(&repo, &oid).await.unwrap(), None);
    }
}
