use std::fmt;

/// Errors produced while serving Git over SSH.
#[derive(Debug)]
pub enum SshError {
    Config(String),
    InvalidCommand,
    AccessDenied,
    RepositoryUnavailable,
    LfsUnsupported,
    LfsBaseUrlMissing,
    AuthTimeout,
    CommandTimeout,
    PushBusy,
    Shutdown,
    Ssh(russh::Error),
    Io(std::io::Error),
    Task(tokio::task::JoinError),
    Other(String),
}

impl SshError {
    pub(crate) fn client_message(&self) -> &'static str {
        match self {
            Self::InvalidCommand => {
                "ERROR: Expected git-upload-pack, git-receive-pack, git-upload-archive or git-lfs-authenticate.\n"
            }
            Self::AccessDenied | Self::RepositoryUnavailable => {
                "ERROR: Repository access denied or repository unavailable.\n"
            }
            Self::LfsUnsupported | Self::LfsBaseUrlMissing => {
                "ERROR: Git LFS over SSH is not enabled.\n"
            }
            Self::AuthTimeout => "ERROR: Service temporarily unavailable; please retry later.\n",
            Self::CommandTimeout => "ERROR: Git command timed out.\n",
            Self::PushBusy => "ERROR: Repository push is busy; retry later.\n",
            Self::Shutdown => "ERROR: SSH server shutting down.\n",
            _ => "ERROR: Git operation failed.\n",
        }
    }
}

impl fmt::Display for SshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(message) => write!(f, "SSH configuration: {message}"),
            Self::InvalidCommand => f.write_str("invalid Git command"),
            Self::AccessDenied => f.write_str("repository access denied"),
            Self::RepositoryUnavailable => f.write_str("repository is unavailable"),
            Self::LfsUnsupported => f.write_str("Git LFS over SSH is not supported"),
            Self::LfsBaseUrlMissing => f.write_str("Git LFS base URL is not configured for SSH"),
            Self::AuthTimeout => f.write_str("SSH authentication service timed out"),
            Self::CommandTimeout => f.write_str("Git command timed out"),
            Self::PushBusy => f.write_str("repository push is busy"),
            Self::Shutdown => f.write_str("SSH server shutting down"),
            Self::Ssh(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
            Self::Task(error) => error.fmt(f),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SshError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ssh(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Task(error) => Some(error),
            _ => None,
        }
    }
}

impl From<russh::Error> for SshError {
    fn from(error: russh::Error) -> Self {
        Self::Ssh(error)
    }
}

impl From<std::io::Error> for SshError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<tokio::task::JoinError> for SshError {
    fn from(error: tokio::task::JoinError) -> Self {
        Self::Task(error)
    }
}
