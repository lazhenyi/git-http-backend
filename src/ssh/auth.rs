use crate::auth::{GitAuthOutcome, GitPrincipal, SshAuthContext, SshAuthenticator};
use async_trait::async_trait;
use russh::keys::ssh_key::authorized_keys::AuthorizedKeys;
use russh::keys::ssh_key::PublicKey;
use std::path::{Path, PathBuf};

/// Default system SSH public-key authenticator.
///
/// Reads OpenSSH `authorized_keys` format and accepts a key only when its
/// parsed public key matches an entry. The default path is
/// `$HOME/.ssh/authorized_keys` (`%USERPROFILE%\.ssh\authorized_keys` on
/// Windows). A missing or unreadable file rejects authentication.
#[derive(Clone, Debug)]
pub struct SystemSshAuthenticator {
    authorized_keys_path: PathBuf,
    username: Option<String>,
}

impl Default for SystemSshAuthenticator {
    fn default() -> Self {
        Self {
            authorized_keys_path: default_authorized_keys_path(),
            username: None,
        }
    }
}

impl SystemSshAuthenticator {
    /// Read keys from an explicit `authorized_keys` file.
    pub fn new(authorized_keys_path: impl Into<PathBuf>) -> Self {
        Self {
            authorized_keys_path: authorized_keys_path.into(),
            username: None,
        }
    }

    /// Also require this SSH username in addition to a matching key.
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    pub fn authorized_keys_path(&self) -> &Path {
        &self.authorized_keys_path
    }
}

fn default_authorized_keys_path() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".ssh").join("authorized_keys")
    } else if let Some(profile) = std::env::var_os("USERPROFILE") {
        PathBuf::from(profile).join(".ssh").join("authorized_keys")
    } else {
        PathBuf::from(".ssh").join("authorized_keys")
    }
}

#[async_trait]
impl SshAuthenticator for SystemSshAuthenticator {
    async fn authenticate(&self, context: &SshAuthContext<'_>) -> GitAuthOutcome {
        if let Some(expected) = self.username.as_deref() {
            if context.username != expected {
                return GitAuthOutcome::Unauthenticated;
            }
        }
        let Ok(contents) = tokio::fs::read_to_string(&self.authorized_keys_path).await else {
            return GitAuthOutcome::Unauthenticated;
        };
        let Ok(offered) = PublicKey::from_openssh(context.public_key) else {
            return GitAuthOutcome::Unauthenticated;
        };
        let mut matched = false;
        for entry in AuthorizedKeys::new(&contents).flatten() {
            let candidate = entry.public_key();
            if candidate.algorithm() == offered.algorithm()
                && candidate.key_data() == offered.key_data()
            {
                matched = true;
                break;
            }
        }
        if !matched {
            return GitAuthOutcome::Unauthenticated;
        }
        GitAuthOutcome::Allowed(GitPrincipal {
            id: context.fingerprint.to_owned(),
            name: context.username.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
    use russh::keys::PrivateKey;

    fn test_public_key(seed: u8) -> (PrivateKey, String) {
        let secret = Ed25519PrivateKey::from_bytes(&[seed; 32]);
        let keypair = Ed25519Keypair::from(secret);
        let private = PrivateKey::new(keypair.into(), "test".to_owned()).unwrap();
        let public = private.public_key().to_openssh().unwrap();
        (private, public)
    }

    #[actix_web::test]
    async fn accepts_matching_authorized_key_and_rejects_other_keys() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("authorized_keys");
        let (_, public) = test_public_key(1);
        let (_, other_public) = test_public_key(2);
        std::fs::write(&path, format!("{public} comment\n")).unwrap();
        let authenticator = SystemSshAuthenticator::new(&path).with_username("git");
        let context = SshAuthContext {
            username: "git",
            fingerprint: "SHA256:test",
            public_key: &public,
        };
        match authenticator.authenticate(&context).await {
            GitAuthOutcome::Allowed(principal) => {
                assert_eq!(principal.id, "SHA256:test");
                assert_eq!(principal.name, "git");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        let wrong_user = SshAuthContext {
            username: "other",
            fingerprint: "SHA256:test",
            public_key: &public,
        };
        assert_eq!(
            authenticator.authenticate(&wrong_user).await,
            GitAuthOutcome::Unauthenticated
        );
        let wrong_key = SshAuthContext {
            username: "git",
            fingerprint: "SHA256:other",
            public_key: &other_public,
        };
        assert_eq!(
            authenticator.authenticate(&wrong_key).await,
            GitAuthOutcome::Unauthenticated
        );
    }

    #[actix_web::test]
    async fn missing_file_or_malformed_key_is_unauthenticated() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("missing");
        let authenticator = SystemSshAuthenticator::new(&path);
        let context = SshAuthContext {
            username: "git",
            fingerprint: "SHA256:test",
            public_key: "not a key",
        };
        assert_eq!(
            authenticator.authenticate(&context).await,
            GitAuthOutcome::Unauthenticated
        );
    }

    #[test]
    fn default_path_ends_with_ssh_authorized_keys() {
        let path = default_authorized_keys_path();
        assert_eq!(
            path.file_name().and_then(|name| name.to_str()),
            Some("authorized_keys")
        );
        assert_eq!(
            path.parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str()),
            Some(".ssh")
        );
    }
}
