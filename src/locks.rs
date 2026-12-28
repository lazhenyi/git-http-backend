use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::OwnedMutexGuard;

/// Process-local serialization lock manager keyed by canonical repository path.
#[derive(Clone)]
pub struct PushLockManager {
    locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl std::fmt::Debug for PushLockManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushLockManager").finish_non_exhaustive()
    }
}

impl Default for PushLockManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PushLockManager {
    /// Create an independent manager.
    pub fn new() -> Self {
        Self {
            locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Process-wide shared manager used by default trait implementations.
    pub fn shared() -> Self {
        static SHARED: LazyLock<PushLockManager> = LazyLock::new(PushLockManager::new);
        SHARED.clone()
    }

    /// Acquire the lock for `key`, waiting at most `wait`.
    pub async fn acquire(
        &self,
        key: &str,
        wait: Duration,
    ) -> Result<PushLockGuard, PushLockTimeout> {
        let mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            map.entry(key.to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        match tokio::time::timeout(wait, mutex.lock_owned()).await {
            Ok(guard) => Ok(PushLockGuard { _guard: guard }),
            Err(_) => Err(PushLockTimeout),
        }
    }
}

/// Owned guard that releases the push lock when dropped.
pub struct PushLockGuard {
    _guard: OwnedMutexGuard<()>,
}

impl std::fmt::Debug for PushLockGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushLockGuard").finish_non_exhaustive()
    }
}

/// Returned when a push lock could not be acquired in time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PushLockTimeout;

impl std::fmt::Display for PushLockTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("push lock acquisition timed out")
    }
}

impl std::error::Error for PushLockTimeout {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn serializes_same_key_and_times_out_until_release() {
        let manager = PushLockManager::new();
        let guard = manager
            .acquire("repo-key", Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(
            manager.acquire("repo-key", Duration::from_millis(20)).await,
            Err(PushLockTimeout)
        ));
        let other = manager
            .acquire("other-key", Duration::from_millis(50))
            .await
            .unwrap();
        drop(other);
        drop(guard);
        let next = manager
            .acquire("repo-key", Duration::from_millis(200))
            .await
            .unwrap();
        drop(next);
    }
}
