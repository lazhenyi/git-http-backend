use crate::auth::GitPrincipal;
use crate::lfs::protocol::valid_oid;
use crate::lfs::storage::{
    LfsByteStream, LfsLock, LfsLockCreate, LfsLockFilter, LfsLockPage, LfsRead, LfsRepo, LfsStore,
    LfsStoreError, LfsUnlock,
};
use actix_web::web::Bytes;
use async_trait::async_trait;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// Default filesystem-backed LFS store.
#[derive(Clone, Copy, Debug, Default)]
pub struct FsLfsStore;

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

fn object_path(repo: &LfsRepo, oid: &str) -> Result<PathBuf, LfsStoreError> {
    if !valid_oid(oid) {
        return Err(LfsStoreError::Other("invalid object id".to_owned()));
    }
    Ok(repo
        .path
        .join("lfs")
        .join("objects")
        .join(&oid[0..2])
        .join(&oid[2..4])
        .join(oid))
}

fn locks_path(repo: &LfsRepo) -> PathBuf {
    repo.path.join("lfs").join("locks.json")
}

fn lock_mutex(path: &Path, repo: &LfsRepo) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: LazyLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| {
        std::fs::canonicalize(&repo.path)
            .unwrap_or_else(|_| repo.path.clone())
            .join("lfs")
            .join("locks.json")
    });
    let mut locked = LOCKS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locked
        .entry(key)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn lock_io(error: std::io::Error) -> LfsStoreError {
    LfsStoreError::Io(error)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

async fn remove_quietly(path: &Path) {
    let _ = tokio::fs::remove_file(path).await;
}

async fn read_locks(path: &Path) -> Result<Vec<LockRecord>, LfsStoreError> {
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            if bytes.iter().all(u8::is_ascii_whitespace) {
                return Ok(Vec::new());
            }
            serde_json::from_slice(&bytes)
                .map_err(|error| LfsStoreError::Other(format!("invalid locks file: {error}")))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(lock_io(error)),
    }
}

async fn write_locks(path: &Path, records: &[LockRecord]) -> Result<(), LfsStoreError> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(lock_io)?;
    }
    let bytes = serde_json::to_vec(records)
        .map_err(|error| LfsStoreError::Other(format!("cannot serialize locks: {error}")))?;
    let temp_path = path.with_file_name(format!("locks.json.{}.tmp", Uuid::new_v4()));
    let mut file = tokio::fs::File::create(&temp_path).await.map_err(lock_io)?;
    if let Err(error) = file.write_all(&bytes).await {
        drop(file);
        remove_quietly(&temp_path).await;
        return Err(lock_io(error));
    }
    if let Err(error) = file.flush().await {
        drop(file);
        remove_quietly(&temp_path).await;
        return Err(lock_io(error));
    }
    drop(file);
    match tokio::fs::rename(&temp_path, path).await {
        Ok(()) => Ok(()),
        Err(first_error) => {
            if tokio::fs::metadata(path).await.is_ok() {
                if let Err(remove_error) = tokio::fs::remove_file(path).await {
                    remove_quietly(&temp_path).await;
                    return Err(lock_io(remove_error));
                }
                if let Err(rename_error) = tokio::fs::rename(&temp_path, path).await {
                    remove_quietly(&temp_path).await;
                    return Err(lock_io(rename_error));
                }
                Ok(())
            } else {
                remove_quietly(&temp_path).await;
                Err(lock_io(first_error))
            }
        }
    }
}

#[async_trait]
impl LfsStore for FsLfsStore {
    async fn stat(&self, repo: &LfsRepo, oid: &str) -> Result<Option<u64>, LfsStoreError> {
        let path = object_path(repo, oid)?;
        match tokio::fs::metadata(&path).await {
            Ok(metadata) if metadata.is_file() => Ok(Some(metadata.len())),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(lock_io(error)),
        }
    }

    async fn get(&self, repo: &LfsRepo, oid: &str) -> Result<Option<LfsRead>, LfsStoreError> {
        let path = object_path(repo, oid)?;
        let mut file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(lock_io(error)),
        };
        let metadata = file.metadata().await.map_err(lock_io)?;
        if !metadata.is_file() {
            return Ok(None);
        }
        let size = metadata.len();
        let body = async_stream::stream! {
            let mut buffer = vec![0u8; 64 * 1024];
            loop {
                match file.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(read) => yield Ok(Bytes::copy_from_slice(&buffer[..read])),
                    Err(error) => {
                        yield Err(error);
                        break;
                    }
                }
            }
        };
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
        body: LfsByteStream,
    ) -> Result<u64, LfsStoreError> {
        let target = object_path(repo, oid)?;
        let temp_dir = repo.path.join("lfs").join("tmp");
        tokio::fs::create_dir_all(&temp_dir)
            .await
            .map_err(lock_io)?;
        let temp_path = temp_dir.join(format!("{}.part", Uuid::new_v4()));
        let mut file = tokio::fs::File::create(&temp_path).await.map_err(lock_io)?;
        let mut hasher = Sha256::new();
        let mut actual = 0u64;
        let mut exceeded = false;
        let mut stream = body;
        let mut failure: Option<LfsStoreError> = None;

        while let Some(item) = stream.next().await {
            match item {
                Ok(chunk) => {
                    actual = actual.saturating_add(chunk.len() as u64);
                    if actual > expected_size {
                        exceeded = true;
                        continue;
                    }
                    hasher.update(&chunk);
                    if let Err(error) = file.write_all(&chunk).await {
                        failure = Some(lock_io(error));
                        break;
                    }
                }
                Err(error) => {
                    failure = Some(lock_io(error));
                    break;
                }
            }
        }
        if failure.is_none() && !exceeded {
            if let Err(error) = file.flush().await {
                failure = Some(lock_io(error));
            }
        }
        drop(file);

        if let Some(error) = failure {
            remove_quietly(&temp_path).await;
            return Err(error);
        }
        if exceeded || actual != expected_size {
            remove_quietly(&temp_path).await;
            return Err(LfsStoreError::SizeMismatch {
                expected: expected_size,
                actual,
            });
        }
        let actual_oid = hex_encode(&hasher.finalize());
        if actual_oid != oid {
            remove_quietly(&temp_path).await;
            return Err(LfsStoreError::OidMismatch {
                expected: oid.to_owned(),
                actual: actual_oid,
            });
        }
        if let Some(parent) = target.parent() {
            if let Err(error) = tokio::fs::create_dir_all(parent).await {
                remove_quietly(&temp_path).await;
                return Err(lock_io(error));
            }
        }
        match tokio::fs::rename(&temp_path, &target).await {
            Ok(()) => Ok(expected_size),
            Err(rename_error) => {
                if let Ok(metadata) = tokio::fs::metadata(&target).await {
                    if metadata.is_file() && metadata.len() == expected_size {
                        remove_quietly(&temp_path).await;
                        return Ok(expected_size);
                    }
                }
                remove_quietly(&temp_path).await;
                Err(lock_io(rename_error))
            }
        }
    }

    async fn list_locks(
        &self,
        repo: &LfsRepo,
        filter: &LfsLockFilter,
    ) -> Result<LfsLockPage, LfsStoreError> {
        let path = locks_path(repo);
        let mutex = lock_mutex(&path, repo);
        let _guard = mutex.lock().await;
        let records = read_locks(&path).await?;
        let offset = match filter.cursor.as_deref() {
            Some(cursor) => cursor
                .parse::<usize>()
                .map_err(|_| LfsStoreError::Other("invalid cursor".to_owned()))?,
            None => 0,
        };
        let mut filtered: Vec<LockRecord> = records
            .into_iter()
            .filter(|record| {
                filter
                    .path
                    .as_deref()
                    .is_none_or(|want| record.path == want)
            })
            .collect();
        filtered.sort_by(|left, right| {
            (left.locked_at.as_str(), left.id.as_str())
                .cmp(&(right.locked_at.as_str(), right.id.as_str()))
        });
        let total = filtered.len();
        let end = offset.saturating_add(filter.limit).min(total);
        let page_records: Vec<LockRecord> = if offset >= total {
            Vec::new()
        } else {
            filtered[offset..end].to_vec()
        };
        let next_cursor = (end < total).then(|| end.to_string());
        let locks = page_records
            .into_iter()
            .map(LockRecord::into_lock)
            .collect();
        Ok(LfsLockPage { locks, next_cursor })
    }

    async fn create_lock(
        &self,
        repo: &LfsRepo,
        owner: &GitPrincipal,
        path: &str,
    ) -> Result<LfsLockCreate, LfsStoreError> {
        let lock_path = locks_path(repo);
        let mutex = lock_mutex(&lock_path, repo);
        let _guard = mutex.lock().await;
        let mut records = read_locks(&lock_path).await?;
        if let Some(existing) = records.iter().find(|record| record.path == path).cloned() {
            if existing.owner.id == owner.id {
                return Ok(LfsLockCreate::AlreadyOwned(existing.into_lock()));
            }
            return Ok(LfsLockCreate::Conflict(existing.into_lock()));
        }
        let locked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let record = LockRecord {
            id: Uuid::new_v4().to_string(),
            path: path.to_owned(),
            owner: LockOwner {
                id: owner.id.clone(),
                name: owner.name.clone(),
            },
            locked_at,
        };
        let lock = record.clone().into_lock();
        records.push(record);
        write_locks(&lock_path, &records).await?;
        Ok(LfsLockCreate::Created(lock))
    }

    async fn unlock(
        &self,
        repo: &LfsRepo,
        actor: &GitPrincipal,
        id: &str,
        force: bool,
    ) -> Result<LfsUnlock, LfsStoreError> {
        let lock_path = locks_path(repo);
        let mutex = lock_mutex(&lock_path, repo);
        let _guard = mutex.lock().await;
        let mut records = read_locks(&lock_path).await?;
        let Some(index) = records.iter().position(|record| record.id == id) else {
            return Ok(LfsUnlock::NotFound);
        };
        if records[index].owner.id != actor.id && !force {
            return Ok(LfsUnlock::Forbidden);
        }
        let removed = records.remove(index);
        write_locks(&lock_path, &records).await?;
        Ok(LfsUnlock::Deleted(removed.into_lock()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lfs::storage::{
        LfsByteStream, LfsLockCreate, LfsLockFilter, LfsRepo, LfsStore, LfsStoreError, LfsUnlock,
    };
    use actix_web::web::Bytes;
    use futures_util::StreamExt;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    fn repo_fixture() -> (TempDir, LfsRepo) {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("repo");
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
        Box::pin(futures_util::stream::iter(vec![
            Ok::<Bytes, std::io::Error>(Bytes::from(content)),
        ]))
    }

    fn sha256_hex(content: &[u8]) -> String {
        Sha256::digest(content)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    async fn read_object(store: &FsLfsStore, repo: &LfsRepo, oid: &str) -> Option<Vec<u8>> {
        let mut read = store.get(repo, oid).await.unwrap()?;
        let mut out = Vec::new();
        while let Some(chunk) = read.body.next().await {
            out.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(read.size, out.len() as u64);
        Some(out)
    }

    fn assert_tmp_empty(repo: &LfsRepo) {
        let tmp = repo.path.join("lfs").join("tmp");
        if let Ok(entries) = std::fs::read_dir(tmp) {
            assert_eq!(entries.count(), 0, "temporary upload file was left behind");
        }
    }

    #[tokio::test]
    async fn put_stat_get_and_reupload_object() {
        let (_temp, repo) = repo_fixture();
        let store = FsLfsStore;
        let content = b"hello lfs object".to_vec();
        let oid = sha256_hex(&content);

        assert_eq!(store.stat(&repo, &oid).await.unwrap(), None);
        assert!(read_object(&store, &repo, &oid).await.is_none());

        let size = store
            .put(
                &repo,
                &oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await
            .unwrap();
        assert_eq!(size, content.len() as u64);
        assert_eq!(store.stat(&repo, &oid).await.unwrap(), Some(size));
        assert_eq!(
            read_object(&store, &repo, &oid).await.as_deref(),
            Some(&content[..])
        );

        let object = repo
            .path
            .join("lfs")
            .join("objects")
            .join(&oid[..2])
            .join(&oid[2..4])
            .join(&oid);
        assert!(object.is_file());
        assert_tmp_empty(&repo);

        let again = store
            .put(
                &repo,
                &oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await
            .unwrap();
        assert_eq!(again, content.len() as u64);
        assert_eq!(store.stat(&repo, &oid).await.unwrap(), Some(size));
        assert_tmp_empty(&repo);
    }

    #[tokio::test]
    async fn put_rejects_oid_and_size_mismatches_without_publishing() {
        let (_temp, repo) = repo_fixture();
        let store = FsLfsStore;
        let content = b"hello".to_vec();
        let actual_oid = sha256_hex(&content);
        let expected_oid = "b".repeat(64);

        let result = store
            .put(
                &repo,
                &expected_oid,
                content.len() as u64,
                stream_of(content.clone()),
            )
            .await;
        assert!(matches!(
            &result,
            Err(LfsStoreError::OidMismatch {
                expected,
                actual
            }) if expected == &expected_oid && actual == &actual_oid
        ));
        assert_eq!(store.stat(&repo, &expected_oid).await.unwrap(), None);
        assert_eq!(store.stat(&repo, &actual_oid).await.unwrap(), None);
        assert_tmp_empty(&repo);

        let result = store
            .put(&repo, &actual_oid, 3, stream_of(content.clone()))
            .await;
        assert!(matches!(
            result,
            Err(LfsStoreError::SizeMismatch {
                expected: 3,
                actual: 5
            })
        ));
        assert_eq!(store.stat(&repo, &actual_oid).await.unwrap(), None);
        assert_tmp_empty(&repo);
    }

    #[tokio::test]
    async fn locks_create_list_page_filter_unlock_and_persist() {
        let (_temp, repo) = repo_fixture();
        let store = FsLfsStore;
        let owner1 = GitPrincipal {
            id: "user-1".to_owned(),
            name: "Alice".to_owned(),
        };
        let owner2 = GitPrincipal {
            id: "user-2".to_owned(),
            name: "Bob".to_owned(),
        };

        let lock_a = match store.create_lock(&repo, &owner1, "dir/a").await.unwrap() {
            LfsLockCreate::Created(lock) => lock,
            other => panic!("unexpected lock creation: {other:?}"),
        };
        assert_eq!(lock_a.path, "dir/a");
        assert_eq!(lock_a.owner, owner1);
        assert_eq!(lock_a.id.len(), 36);
        assert!(lock_a.locked_at.ends_with('Z'));

        let again = store.create_lock(&repo, &owner1, "dir/a").await.unwrap();
        assert!(
            matches!(&again, LfsLockCreate::AlreadyOwned(lock) if lock.id == lock_a.id),
            "{again:?}"
        );
        let conflict = store.create_lock(&repo, &owner2, "dir/a").await.unwrap();
        assert!(
            matches!(&conflict, LfsLockCreate::Conflict(lock) if lock.id == lock_a.id),
            "{conflict:?}"
        );

        let lock_b = match store.create_lock(&repo, &owner2, "dir/b").await.unwrap() {
            LfsLockCreate::Created(lock) => lock,
            other => panic!("unexpected lock creation: {other:?}"),
        };
        let lock_c = match store.create_lock(&repo, &owner1, "z.txt").await.unwrap() {
            LfsLockCreate::Created(lock) => lock,
            other => panic!("unexpected lock creation: {other:?}"),
        };

        let first_page = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: None,
                    cursor: None,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        assert_eq!(first_page.locks.len(), 2);
        assert_eq!(first_page.next_cursor.as_deref(), Some("2"));
        let second_page = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: None,
                    cursor: first_page.next_cursor.clone(),
                    limit: 2,
                },
            )
            .await
            .unwrap();
        assert_eq!(second_page.locks.len(), 1);
        assert_eq!(second_page.next_cursor, None);
        let mut all_ids: Vec<String> = first_page
            .locks
            .iter()
            .chain(second_page.locks.iter())
            .map(|lock| lock.id.clone())
            .collect();
        all_ids.sort();
        let mut expected_ids = vec![lock_a.id.clone(), lock_b.id.clone(), lock_c.id.clone()];
        expected_ids.sort();
        assert_eq!(all_ids, expected_ids);

        let filtered = store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: Some("dir/b".to_owned()),
                    cursor: None,
                    limit: 100,
                },
            )
            .await
            .unwrap();
        assert_eq!(filtered.locks.len(), 1);
        assert_eq!(filtered.locks[0].id, lock_b.id);
        assert_eq!(filtered.next_cursor, None);

        let locks_file = repo.path.join("lfs").join("locks.json");
        let persisted: Vec<serde_json::Value> =
            serde_json::from_slice(&tokio::fs::read(&locks_file).await.unwrap()).unwrap();
        assert_eq!(persisted.len(), 3);
        assert!(persisted
            .iter()
            .any(|entry| entry["id"] == lock_a.id && entry["owner"]["id"] == "user-1"));

        assert!(matches!(
            store
                .unlock(&repo, &owner2, &lock_a.id, false)
                .await
                .unwrap(),
            LfsUnlock::Forbidden
        ));
        let deleted = store
            .unlock(&repo, &owner2, &lock_a.id, true)
            .await
            .unwrap();
        assert!(matches!(deleted, LfsUnlock::Deleted(lock) if lock.id == lock_a.id));
        assert!(matches!(
            store
                .unlock(&repo, &owner1, &lock_a.id, false)
                .await
                .unwrap(),
            LfsUnlock::NotFound
        ));
        assert!(matches!(
            store.unlock(&repo, &owner1, "missing", true).await.unwrap(),
            LfsUnlock::NotFound
        ));

        let fresh_store = FsLfsStore;
        let remaining = fresh_store
            .list_locks(
                &repo,
                &LfsLockFilter {
                    path: None,
                    cursor: None,
                    limit: 100,
                },
            )
            .await
            .unwrap();
        assert_eq!(remaining.locks.len(), 2);
    }
}
