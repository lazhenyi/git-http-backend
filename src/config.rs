use actix_web::http::Uri;
use std::path::PathBuf;
use std::time::Duration;

/// git http server config
#[derive(Clone, Debug)]
pub struct GitHttpConfig {
    /// git repository root
    pub root: PathBuf,
    /// git http server port
    pub port: u16,
    /// git http server address
    pub addr: String,
}

/// Runtime behavior options for Git HTTP and LFS endpoints.
#[derive(Clone, Debug)]
pub struct GitHttpOptions {
    /// Realm advertised in `WWW-Authenticate`.
    pub auth_realm: String,
    /// Maximum decoded (and raw) request body size.
    pub max_request_body_bytes: u64,
    /// Maximum idle time between request body chunks.
    pub body_idle_timeout: Duration,
    /// Total time allowed for a smart HTTP transfer.
    pub request_timeout: Option<Duration>,
    /// Time allowed for `git ... --advertise-refs`.
    pub advertise_timeout: Duration,
    /// Maximum LFS batch/lock JSON request body size.
    pub lfs_batch_max_bytes: usize,
    /// Maximum number of objects in an LFS batch request.
    pub lfs_batch_max_objects: usize,
    /// Maximum LFS lock page size.
    pub lfs_lock_max_limit: usize,
    /// Optional externally visible base URL for LFS action hrefs.
    pub lfs_base_url: Option<String>,
    /// Time to wait for a repository push lock.
    pub push_lock_wait: Duration,
}

impl Default for GitHttpOptions {
    fn default() -> Self {
        Self {
            auth_realm: "git-http-backend".to_owned(),
            max_request_body_bytes: 8 * 1024 * 1024 * 1024,
            body_idle_timeout: Duration::from_secs(60),
            request_timeout: Some(Duration::from_secs(3600)),
            advertise_timeout: Duration::from_secs(30),
            lfs_batch_max_bytes: 1024 * 1024,
            lfs_batch_max_objects: 1000,
            lfs_lock_max_limit: 100,
            lfs_base_url: None,
            push_lock_wait: Duration::from_secs(120),
        }
    }
}

impl GitHttpOptions {
    /// Validate all option bounds and the optional LFS base URL.
    pub fn validate(&self) -> Result<(), String> {
        if self.auth_realm.is_empty()
            || self.auth_realm.len() > 128
            || !self.auth_realm.bytes().all(|byte| byte.is_ascii_graphic())
            || self.auth_realm.contains(['"', '\\'])
        {
            return Err(
                "auth_realm must be 1..=128 visible ASCII bytes without quotes or backslashes"
                    .to_owned(),
            );
        }
        if self.max_request_body_bytes == 0 {
            return Err("max_request_body_bytes must be greater than zero".to_owned());
        }
        if !(128..=64 * 1024 * 1024).contains(&self.lfs_batch_max_bytes) {
            return Err("lfs_batch_max_bytes must be within 128..=67108864".to_owned());
        }
        if !(1..=65_536).contains(&self.lfs_batch_max_objects) {
            return Err("lfs_batch_max_objects must be within 1..=65536".to_owned());
        }
        if !(1..=100).contains(&self.lfs_lock_max_limit) {
            return Err("lfs_lock_max_limit must be within 1..=100".to_owned());
        }
        let idle_secs = self.body_idle_timeout.as_secs();
        if !(1..=86_400).contains(&idle_secs) {
            return Err("body_idle_timeout must be within 1..=86400 seconds".to_owned());
        }
        if let Some(timeout) = self.request_timeout {
            let secs = timeout.as_secs();
            if !(1..=31_536_000).contains(&secs) {
                return Err("request_timeout must be within 1..=31536000 seconds".to_owned());
            }
        }
        let advertise_secs = self.advertise_timeout.as_secs();
        if !(1..=3_600).contains(&advertise_secs) {
            return Err("advertise_timeout must be within 1..=3600 seconds".to_owned());
        }
        let lock_secs = self.push_lock_wait.as_secs();
        if !(1..=600).contains(&lock_secs) {
            return Err("push_lock_wait must be within 1..=600 seconds".to_owned());
        }
        if let Some(base_url) = self.lfs_base_url.as_deref() {
            validate_base_url(base_url)?;
        }
        Ok(())
    }
}

/// SSH server runtime options, with a listener independent from HTTP.
#[derive(Clone, Debug)]
pub struct SshConfig {
    /// Whether the embedded SSH listener is started by the CLI server.
    pub enabled: bool,
    /// Bind address.
    pub addr: String,
    /// Bind port; `0` requests an OS-assigned port in tests.
    pub port: u16,
    /// Optional persistent OpenSSH private host key path.
    pub host_key_path: Option<PathBuf>,
    /// Accepted SSH username; `None` accepts any non-empty username.
    pub username: Option<String>,
    /// Timeout for one public-key authentication check.
    pub auth_timeout: Duration,
    /// Delay after a rejected authentication attempt.
    pub auth_rejection_time: Duration,
    /// Maximum idle time for an authenticated SSH session.
    pub inactivity_timeout: Duration,
    /// SSH keepalive interval.
    pub keepalive_interval: Duration,
    /// Missed keepalives before disconnecting.
    pub keepalive_max: usize,
    /// Maximum authentication attempts per connection.
    pub max_auth_attempts: usize,
    /// Maximum concurrent channels per connection.
    pub max_channels_per_connection: usize,
    /// Maximum exec request command length.
    pub max_command_bytes: usize,
    /// Maximum duration of one SSH Git transfer or LFS authenticate command.
    pub command_timeout: Option<Duration>,
    /// Optional externally visible base URL advertised to Git LFS.
    pub lfs_base_url: Option<String>,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            addr: "0.0.0.0".to_owned(),
            port: 2222,
            host_key_path: None,
            username: Some("git".to_owned()),
            auth_timeout: Duration::from_secs(10),
            auth_rejection_time: Duration::from_millis(500),
            inactivity_timeout: Duration::from_secs(600),
            keepalive_interval: Duration::from_secs(30),
            keepalive_max: 3,
            max_auth_attempts: 6,
            max_channels_per_connection: 8,
            max_command_bytes: 4096,
            command_timeout: Some(Duration::from_secs(3600)),
            lfs_base_url: None,
        }
    }
}

impl SshConfig {
    /// Validate all SSH option bounds.
    pub fn validate(&self) -> Result<(), String> {
        if self.addr.is_empty() || self.addr.chars().any(char::is_control) {
            return Err("ssh addr must be non-empty and contain no control characters".to_owned());
        }
        if let Some(username) = self.username.as_deref() {
            if username.is_empty()
                || username.len() > 64
                || !username.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err("ssh username must be 1..=64 visible ASCII bytes".to_owned());
            }
        }
        let auth = self.auth_timeout.as_secs();
        if !(1..=120).contains(&auth) {
            return Err("ssh auth_timeout must be within 1..=120 seconds".to_owned());
        }
        if self.auth_rejection_time > Duration::from_secs(10) {
            return Err("ssh auth_rejection_time must be at most 10 seconds".to_owned());
        }
        let inactivity = self.inactivity_timeout.as_secs();
        if !(1..=86_400).contains(&inactivity) {
            return Err("ssh inactivity_timeout must be within 1..=86400 seconds".to_owned());
        }
        let keepalive = self.keepalive_interval.as_secs();
        if !(1..=3_600).contains(&keepalive) {
            return Err("ssh keepalive_interval must be within 1..=3600 seconds".to_owned());
        }
        if !(1..=100).contains(&self.keepalive_max) {
            return Err("ssh keepalive_max must be within 1..=100".to_owned());
        }
        if !(1..=100).contains(&self.max_auth_attempts) {
            return Err("ssh max_auth_attempts must be within 1..=100".to_owned());
        }
        if !(1..=1024).contains(&self.max_channels_per_connection) {
            return Err("ssh max_channels_per_connection must be within 1..=1024".to_owned());
        }
        if !(64..=65_536).contains(&self.max_command_bytes) {
            return Err("ssh max_command_bytes must be within 64..=65536".to_owned());
        }
        if let Some(timeout) = self.command_timeout {
            let secs = timeout.as_secs();
            if !(1..=31_536_000).contains(&secs) {
                return Err("ssh command_timeout must be within 1..=31536000 seconds".to_owned());
            }
        }
        if let Some(base_url) = self.lfs_base_url.as_deref() {
            validate_base_url(base_url)
                .map_err(|message| message.replace("lfs_base_url", "ssh lfs_base_url"))?;
        }
        Ok(())
    }
}

fn validate_base_url(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || matches!(byte, b'?' | b'#'))
    {
        return Err(
            "lfs_base_url must not contain controls, spaces, query, or fragment".to_owned(),
        );
    }
    let uri = value
        .parse::<Uri>()
        .map_err(|_| "lfs_base_url must be an absolute URL".to_owned())?;
    match uri.scheme_str() {
        Some(scheme)
            if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => {}
        _ => return Err("lfs_base_url must use http or https".to_owned()),
    }
    let authority = uri
        .authority()
        .ok_or_else(|| "lfs_base_url must include an authority".to_owned())?;
    if authority.host().is_empty() {
        return Err("lfs_base_url must include a host".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_options_are_valid() {
        assert!(GitHttpOptions::default().validate().is_ok());
    }

    #[test]
    fn validates_numeric_and_time_bounds() {
        let base = GitHttpOptions::default();

        let mut options = base.clone();
        options.auth_realm.clear();
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.auth_realm = "bad\"realm".to_owned();
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.auth_realm = "réalm".to_owned();
        assert!(options.validate().is_err());

        let mut options = base.clone();
        options.max_request_body_bytes = 0;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_batch_max_bytes = 127;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_batch_max_bytes = 128;
        assert!(options.validate().is_ok());
        let mut options = base.clone();
        options.lfs_batch_max_bytes = 64 * 1024 * 1024 + 1;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_batch_max_objects = 0;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_batch_max_objects = 65_537;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_lock_max_limit = 0;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.lfs_lock_max_limit = 101;
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.body_idle_timeout = Duration::from_secs(0);
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.body_idle_timeout = Duration::from_secs(86_401);
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.request_timeout = Some(Duration::from_secs(0));
        assert!(options.validate().is_err());
        let mut options = base.clone();
        options.request_timeout = None;
        assert!(options.validate().is_ok());
        let mut options = base.clone();
        options.advertise_timeout = Duration::from_secs(3_601);
        assert!(options.validate().is_err());
        let mut options = base;
        options.push_lock_wait = Duration::from_secs(0);
        assert!(options.validate().is_err());
    }

    #[test]
    fn validates_lfs_base_url() {
        for valid in ["http://example.com", "https://example.com/base/"] {
            let options = GitHttpOptions {
                lfs_base_url: Some(valid.to_owned()),
                ..GitHttpOptions::default()
            };
            assert!(options.validate().is_ok(), "{valid}");
        }
        for invalid in [
            "",
            "/relative",
            "ftp://example.com",
            "http://",
            "http://example.com?x=1",
            "http://example.com#frag",
            "http://example.com/with space",
            "http://example.com/\u{7f}",
        ] {
            let options = GitHttpOptions {
                lfs_base_url: Some(invalid.to_owned()),
                ..GitHttpOptions::default()
            };
            assert!(options.validate().is_err(), "{invalid:?}");
        }
    }
}
