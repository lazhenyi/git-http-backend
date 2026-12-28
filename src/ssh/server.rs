use super::handler::SshHandler;
use super::SshError;
use crate::config::SshConfig;
use crate::GitConfig;
use russh::keys::ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey};
use russh::keys::PrivateKey;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Embedded SSH server with its own listener, address, and port.
pub struct SshServer<T: GitConfig + 'static> {
    state: Arc<T>,
    config: SshConfig,
    host_key: Arc<PrivateKey>,
}

impl<T: GitConfig + 'static> fmt::Debug for SshServer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshServer")
            .field("addr", &self.config.addr)
            .field("port", &self.config.port)
            .field("username", &self.config.username)
            .finish_non_exhaustive()
    }
}

impl<T: GitConfig + 'static> SshServer<T> {
    /// Build a server from the state's [`GitConfig::ssh_config`].
    pub fn new(state: T) -> Result<Self, SshError> {
        let config = state.ssh_config();
        Self::with_config(Arc::new(state), config)
    }

    /// Build a server from an explicit config and shared state.
    pub fn with_config(state: Arc<T>, config: SshConfig) -> Result<Self, SshError> {
        config.validate().map_err(SshError::Config)?;
        let host_key = load_host_key(config.host_key_path.as_deref())?;
        Ok(Self {
            state,
            config,
            host_key: Arc::new(host_key),
        })
    }

    /// Build a server with an explicit host key (useful for tests and deployments).
    pub fn with_host_key(
        state: Arc<T>,
        config: SshConfig,
        host_key: PrivateKey,
    ) -> Result<Self, SshError> {
        config.validate().map_err(SshError::Config)?;
        Ok(Self {
            state,
            config,
            host_key: Arc::new(host_key),
        })
    }

    /// Effective SSH configuration.
    pub fn config(&self) -> &SshConfig {
        &self.config
    }

    /// Bind the configured `addr:port` and serve until shutdown.
    pub async fn run(&self, shutdown: watch::Receiver<bool>) -> Result<(), SshError> {
        let listener = TcpListener::bind((self.config.addr.as_str(), self.config.port)).await?;
        self.run_on_listener(listener, shutdown).await
    }

    /// Serve on an existing listener, such as one bound to port `0` in tests.
    pub async fn run_on_listener(
        &self,
        listener: TcpListener,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), SshError> {
        let protocol = Arc::new(self.protocol_config());
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (socket, peer) = accepted?;
                    if let Err(error) = socket.set_nodelay(true) {
                        tracing::debug!(%peer, %error, "failed to set SSH socket nodelay");
                    }
                    let handler = SshHandler::new(
                        self.state.clone(),
                        Arc::new(self.config.clone()),
                        shutdown.clone(),
                    );
                    let protocol = Arc::clone(&protocol);
                    tokio::spawn(async move {
                        if let Err(error) = russh::server::run_stream(protocol, socket, handler).await {
                            tracing::debug!(%peer, %error, "SSH session ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }

    fn protocol_config(&self) -> russh::server::Config {
        russh::server::Config {
            methods: [russh::MethodKind::PublicKey].as_slice().into(),
            keys: vec![(*self.host_key).clone()],
            auth_rejection_time: self.config.auth_rejection_time,
            auth_rejection_time_initial: Some(Duration::ZERO),
            max_auth_attempts: self.config.max_auth_attempts,
            inactivity_timeout: Some(self.config.inactivity_timeout),
            keepalive_interval: Some(self.config.keepalive_interval),
            keepalive_max: self.config.keepalive_max,
            nodelay: true,
            ..Default::default()
        }
    }
}

fn load_host_key(path: Option<&std::path::Path>) -> Result<PrivateKey, SshError> {
    if let Some(path) = path {
        return russh::keys::load_secret_key(path, None).map_err(|error| {
            SshError::Config(format!(
                "failed to load SSH host key {}: {error}",
                path.display()
            ))
        });
    }
    generate_host_key()
}

fn generate_host_key() -> Result<PrivateKey, SshError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|error| {
        SshError::Other(format!("failed to generate SSH host key seed: {error}"))
    })?;
    let secret = Ed25519PrivateKey::from_bytes(&seed);
    let keypair = Ed25519Keypair::from(secret);
    PrivateKey::new(keypair.into(), "git-http-backend".to_owned())
        .map_err(|error| SshError::Other(format!("failed to create SSH host key: {error}")))
}
