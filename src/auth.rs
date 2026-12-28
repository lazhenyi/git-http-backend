use crate::actix::error::GitHttpError;
use crate::actix::route::GitRoute;
use actix_web::http::header::{HeaderMap, AUTHORIZATION};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::collections::BTreeMap;

/// Supported HTTP authorization schemes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthScheme {
    /// HTTP Basic
    Basic,
    /// Bearer token
    Bearer,
}

/// Parsed HTTP credentials. Debug output never contains the secret token.
#[derive(Clone)]
pub struct GitCredentials {
    scheme: AuthScheme,
    username: Option<String>,
    token: String,
}

impl GitCredentials {
    /// Parse optional credentials from `Authorization`.
    pub fn parse_optional(headers: &HeaderMap) -> Result<Option<Self>, GitHttpError> {
        let mut values = headers.get_all(AUTHORIZATION);
        let Some(value) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() || value.as_bytes().len() > 8192 {
            return Err(GitHttpError::Unauthorized);
        }
        let value = value.to_str().map_err(|_| GitHttpError::Unauthorized)?;
        let (scheme, raw) = value.split_once(' ').ok_or(GitHttpError::Unauthorized)?;
        let (scheme, username, token) = if scheme.eq_ignore_ascii_case("Basic") {
            let decoded = STANDARD
                .decode(raw)
                .map_err(|_| GitHttpError::Unauthorized)?;
            let text = String::from_utf8(decoded).map_err(|_| GitHttpError::Unauthorized)?;
            let (username, password) = text.split_once(':').ok_or(GitHttpError::Unauthorized)?;
            if username.is_empty() || username.chars().any(char::is_control) {
                return Err(GitHttpError::Unauthorized);
            }
            (
                AuthScheme::Basic,
                Some(username.to_owned()),
                password.to_owned(),
            )
        } else if scheme.eq_ignore_ascii_case("Bearer") {
            (AuthScheme::Bearer, None, raw.to_owned())
        } else {
            return Err(GitHttpError::Unauthorized);
        };
        if token.is_empty() || token.len() > 4096 || !token.bytes().all(|c| c.is_ascii_graphic()) {
            return Err(GitHttpError::Unauthorized);
        }
        Ok(Some(Self {
            scheme,
            username,
            token,
        }))
    }

    /// Scheme used by these credentials.
    pub fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    /// Basic-auth username, when present.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Password or bearer token.
    pub fn token(&self) -> &str {
        &self.token
    }
}

impl std::fmt::Debug for GitCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GitCredentials([redacted])")
    }
}

/// Authenticated principal passed to authorization, LFS locks, and hooks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitPrincipal {
    /// Stable unique principal id.
    pub id: String,
    /// Human-readable principal name.
    pub name: String,
}

impl GitPrincipal {
    /// Principal used by the default anonymous authenticator.
    pub fn anonymous() -> Self {
        Self {
            id: "anonymous".to_owned(),
            name: "anonymous".to_owned(),
        }
    }
}

/// Access level requested by an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitAccess {
    /// Read repository data or LFS objects/locks.
    Read,
    /// Push repository data or modify LFS objects/locks.
    Write,
}

/// Context passed to `GitAuthenticator::authenticate`.
#[derive(Debug)]
pub struct GitAuthContext<'a> {
    /// Parsed route.
    pub route: &'a GitRoute,
    /// Required access level.
    pub access: GitAccess,
    /// Parsed credentials, if the request included valid Authorization.
    pub credentials: Option<&'a GitCredentials>,
}

/// Authorization decision.
#[derive(Debug, PartialEq, Eq)]
pub enum GitAuthOutcome {
    /// Request is allowed for this principal.
    Allowed(GitPrincipal),
    /// Credentials are missing or invalid; respond 401.
    Unauthenticated,
    /// Credentials are valid but lack access; respond 403.
    Forbidden,
}

/// Pluggable authentication and authorization hook.
#[async_trait]
pub trait GitAuthenticator: Send + Sync {
    /// Authorize a request context.
    async fn authenticate(&self, context: &GitAuthContext<'_>) -> GitAuthOutcome;
}

/// Default authenticator that allows every request as anonymous.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAnonymous;

#[async_trait]
impl GitAuthenticator for AllowAnonymous {
    async fn authenticate(&self, _context: &GitAuthContext<'_>) -> GitAuthOutcome {
        GitAuthOutcome::Allowed(GitPrincipal::anonymous())
    }
}

/// Context passed to authorization checks after authentication succeeds.
#[derive(Debug)]
pub struct GitAuthorizationContext<'a> {
    /// Authenticated principal.
    pub principal: &'a GitPrincipal,
    /// Parsed route.
    pub route: &'a GitRoute,
    /// Required access level.
    pub access: GitAccess,
}

/// Pluggable authorization hook applied to every authenticated HTTP or SSH request.
#[async_trait]
pub trait GitAuthorizer: Send + Sync {
    /// Decide whether the principal may perform the requested access.
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome;
}

/// Default authorizer that allows every authenticated principal.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllAuthorizer;

#[async_trait]
impl GitAuthorizer for AllowAllAuthorizer {
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome {
        GitAuthOutcome::Allowed(context.principal.clone())
    }
}

/// Context passed to SSH public-key authentication.
#[derive(Debug)]
pub struct SshAuthContext<'a> {
    /// SSH username supplied by the client.
    pub username: &'a str,
    /// SHA-256 fingerprint of the offered public key.
    pub fingerprint: &'a str,
    /// Offered public key in OpenSSH format (`key-type base64`).
    pub public_key: &'a str,
}

/// Pluggable SSH public-key authenticator.
#[async_trait]
pub trait SshAuthenticator: Send + Sync {
    /// Authenticate an offered SSH public key.
    async fn authenticate(&self, context: &SshAuthContext<'_>) -> GitAuthOutcome;
}

/// Context passed to SSH LFS token issuance.
#[derive(Debug)]
pub struct SshLfsContext<'a> {
    /// Authenticated principal.
    pub principal: &'a GitPrincipal,
    /// Parsed repository route.
    pub route: &'a GitRoute,
    /// LFS operation access level (`Read` for download, `Write` for upload).
    pub access: GitAccess,
}

/// Additional headers and expiry returned by an SSH LFS token issuer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SshLfsToken {
    /// HTTP headers the LFS client must send, for example `Authorization`.
    pub header: BTreeMap<String, String>,
    /// Optional RFC 3339 UTC expiry timestamp.
    pub expires_at: Option<String>,
}

/// Pluggable issuer for SSH `git-lfs-authenticate` responses.
#[async_trait]
pub trait SshLfsTokenIssuer: Send + Sync {
    /// Build credentials for an authorized SSH LFS session.
    async fn issue(&self, context: &SshLfsContext<'_>) -> Result<SshLfsToken, GitAuthOutcome>;
}

/// Default issuer that returns no extra headers.
#[derive(Clone, Copy, Debug, Default)]
pub struct AnonymousSshLfsTokenIssuer;

#[async_trait]
impl SshLfsTokenIssuer for AnonymousSshLfsTokenIssuer {
    async fn issue(&self, _context: &SshLfsContext<'_>) -> Result<SshLfsToken, GitAuthOutcome> {
        Ok(SshLfsToken::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::{HeaderMap, HeaderValue};

    fn basic(value: &str) -> HeaderValue {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value);
        HeaderValue::from_str(&format!("Basic {encoded}")).unwrap()
    }

    #[test]
    fn parses_basic_and_bearer_credentials() {
        let mut headers = HeaderMap::new();
        assert!(GitCredentials::parse_optional(&headers).unwrap().is_none());

        headers.insert(AUTHORIZATION, basic("user:pass"));
        let credentials = GitCredentials::parse_optional(&headers).unwrap().unwrap();
        assert_eq!(credentials.scheme(), AuthScheme::Basic);
        assert_eq!(credentials.username(), Some("user"));
        assert_eq!(credentials.token(), "pass");
        assert!(!format!("{credentials:?}").contains("pass"));
        assert!(format!("{credentials:?}").contains("[redacted]"));

        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer token-123"));
        let credentials = GitCredentials::parse_optional(&headers).unwrap().unwrap();
        assert_eq!(credentials.scheme(), AuthScheme::Bearer);
        assert_eq!(credentials.username(), None);
        assert_eq!(credentials.token(), "token-123");
        assert!(!format!("{credentials:?}").contains("token-123"));
    }

    #[test]
    fn rejects_malformed_credentials() {
        let cases: Vec<HeaderValue> = vec![
            HeaderValue::from_static("Basic"),
            HeaderValue::from_static("Basic !!!"),
            HeaderValue::from_static("Digest abc"),
            basic(":pass"),
            basic("user"),
            basic("user:"),
            basic("us\ner:pass"),
            HeaderValue::from_static("Bearer "),
            HeaderValue::from_static("Bearer has space"),
            HeaderValue::from_str(&format!("Bearer {}", "a".repeat(4097))).unwrap(),
        ];
        for value in cases {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, value);
            assert!(
                matches!(
                    GitCredentials::parse_optional(&headers),
                    Err(GitHttpError::Unauthorized)
                ),
                "unexpected result for {headers:?}"
            );
        }

        let mut duplicate = HeaderMap::new();
        duplicate.append(AUTHORIZATION, basic("a:b"));
        duplicate.append(AUTHORIZATION, basic("c:d"));
        assert!(matches!(
            GitCredentials::parse_optional(&duplicate),
            Err(GitHttpError::Unauthorized)
        ));
    }
}
