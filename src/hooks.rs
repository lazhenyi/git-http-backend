use crate::auth::GitPrincipal;
use async_trait::async_trait;
use std::path::PathBuf;

/// Final outcome for one ref update command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefOutcome {
    /// Git accepted the update.
    Accepted,
    /// Git rejected the update with a reason.
    Rejected(String),
    /// No report-status outcome was observed for this ref.
    Unconfirmed,
}

/// Input command and resulting outcome for a pushed ref.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefUpdate {
    /// Full ref name.
    pub ref_name: String,
    /// Previous object id.
    pub old_oid: String,
    /// New object id.
    pub new_oid: String,
    /// Parsed outcome.
    pub outcome: RefOutcome,
}

/// Event delivered after a receive-pack subprocess and report parsing finish.
#[derive(Clone, Debug)]
pub struct PushEvent {
    /// Decoded owner segment.
    pub owner: String,
    /// Decoded repository segment, including any `.git` suffix.
    pub repository: String,
    /// Canonical repository path.
    pub repo_path: PathBuf,
    /// Authorized principal.
    pub principal: GitPrincipal,
    /// Whether the push succeeded.
    pub success: bool,
    /// Process exit code, if available.
    pub exit_code: Option<i32>,
    /// Parsed ref updates in command order.
    pub updates: Vec<RefUpdate>,
}

/// Hook invoked after receive-pack finishes.
#[async_trait]
pub trait GitPushHooks: Send + Sync {
    /// Observe a completed push. Errors are logged and do not change the HTTP response.
    async fn after_push(
        &self,
        event: &PushEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;
}

/// Default no-op push hook.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopPushHooks;

#[async_trait]
impl GitPushHooks for NoopPushHooks {
    async fn after_push(
        &self,
        _event: &PushEvent,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        Ok(())
    }
}
