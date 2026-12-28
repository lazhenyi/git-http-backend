use crate::config::GitHttpConfig;
use crate::GitConfig;
use async_trait::async_trait;
use std::path::PathBuf;

/// Default `GitConfig` implementation rooted at a local directory.
#[derive(Clone, Debug)]
pub struct ActixGitHttp {
    /// Filesystem and CLI configuration.
    pub config: GitHttpConfig,
}

#[async_trait]
impl GitConfig for ActixGitHttp {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.config.root.join(path.trim_start_matches('/'))
    }
}
