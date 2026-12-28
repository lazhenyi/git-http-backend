use crate::actix::error::GitHttpError;
use crate::actix::path::{decode_segment, validate_owner, validate_repo};
use actix_web::http::Method;
use uuid::Uuid;

/// Smart HTTP service selected by a route or query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitService {
    /// `git-upload-pack`
    UploadPack,
    /// `git-receive-pack`
    ReceivePack,
}

impl GitService {
    /// Subcommand name without the `git-` prefix.
    pub fn name(self) -> &'static str {
        match self {
            Self::UploadPack => "upload-pack",
            Self::ReceivePack => "receive-pack",
        }
    }

    /// Full service name used in `Content-Type` and `# service=`.
    pub fn service_name(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
        }
    }
}

/// Parsed HTTP endpoint below `/{owner}/{repo}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitEndpoint {
    /// `GET info/refs?service=...`
    InfoRefs {
        /// Requested smart HTTP service.
        service: GitService,
    },
    /// `POST git-upload-pack`
    UploadPack,
    /// `POST git-receive-pack`
    ReceivePack,
    /// Dumb HTTP `HEAD`
    DumbHead,
    /// Dumb HTTP `objects/info/<rest>`
    ObjectsInfo {
        /// Decoded path segments after `objects/info/`.
        rest: Vec<String>,
    },
    /// Dumb HTTP `objects/pack/<file>`
    ObjectsPack {
        /// Validated pack or index file name.
        file: String,
    },
    /// `POST info/lfs/objects/batch`
    LfsBatch,
    /// `GET|HEAD|PUT info/lfs/objects/{oid}`
    LfsObject {
        /// Validated SHA-256 object id.
        oid: String,
    },
    /// `GET info/lfs/locks`
    LfsLockList,
    /// `POST info/lfs/locks`
    LfsLockCreate,
    /// `POST info/lfs/locks/verify`
    LfsLockVerify,
    /// `POST info/lfs/locks/{id}/unlock`
    LfsLockUnlock {
        /// Canonical UUID string.
        id: String,
    },
}

/// Decoded route for one Git/LFS request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRoute {
    /// Decoded owner segment.
    pub owner: String,
    /// Decoded repository segment, preserving any `.git` suffix.
    pub repo: String,
    /// Decoded repository base path `/{owner}/{repo}`.
    pub base_path: String,
    /// Parsed endpoint.
    pub endpoint: GitEndpoint,
}

impl GitRoute {
    /// Parse a raw URI path and optional query using strict segment rules.
    pub fn parse(method: &Method, path: &str, query: Option<&str>) -> Result<Self, GitHttpError> {
        let segments: Vec<&str> = path.split('/').collect();
        if segments.first() != Some(&"") || segments.len() < 4 {
            return Err(GitHttpError::NotFound);
        }
        let owner_raw = segments[1];
        let repo_raw = segments[2];
        let tail = &segments[3..];

        let endpoint = match tail {
            ["info", "refs"] => {
                if *method != Method::GET {
                    return Err(GitHttpError::MethodNotAllowed("GET"));
                }
                let query = query.ok_or(GitHttpError::BadRequest)?;
                let service = query
                    .strip_prefix("service=")
                    .ok_or(GitHttpError::BadRequest)?;
                if service.is_empty() || service.contains(['&', '=']) {
                    return Err(GitHttpError::BadRequest);
                }
                let service = match service {
                    "git-upload-pack" => GitService::UploadPack,
                    "git-receive-pack" => GitService::ReceivePack,
                    _ => return Err(GitHttpError::UnsupportedService),
                };
                GitEndpoint::InfoRefs { service }
            }
            ["git-upload-pack"] => {
                if *method != Method::POST {
                    return Err(GitHttpError::MethodNotAllowed("POST"));
                }
                if query.is_some() {
                    return Err(GitHttpError::BadRequest);
                }
                GitEndpoint::UploadPack
            }
            ["git-receive-pack"] => {
                if *method != Method::POST {
                    return Err(GitHttpError::MethodNotAllowed("POST"));
                }
                if query.is_some() {
                    return Err(GitHttpError::BadRequest);
                }
                GitEndpoint::ReceivePack
            }
            ["HEAD"] => {
                require_dumb_method(method)?;
                reject_any_query(query)?;
                GitEndpoint::DumbHead
            }
            ["objects", "info", rest @ ..] if !rest.is_empty() => {
                require_dumb_method(method)?;
                reject_any_query(query)?;
                let mut decoded = Vec::with_capacity(rest.len());
                for raw in rest {
                    if raw.is_empty() {
                        return Err(GitHttpError::NotFound);
                    }
                    decoded.push(decode_segment(raw)?);
                }
                GitEndpoint::ObjectsInfo { rest: decoded }
            }
            ["objects", "pack", file] => {
                require_dumb_method(method)?;
                reject_any_query(query)?;
                let file = decode_segment(file)?;
                if !valid_pack_file(&file) {
                    return Err(GitHttpError::NotFound);
                }
                GitEndpoint::ObjectsPack { file }
            }
            ["info", "lfs", "objects", "batch"] => {
                if *method != Method::POST {
                    return Err(GitHttpError::MethodNotAllowed("POST"));
                }
                reject_any_query(query)?;
                GitEndpoint::LfsBatch
            }
            ["info", "lfs", "objects", oid] => {
                if !matches!(*method, Method::GET | Method::HEAD | Method::PUT) {
                    return Err(GitHttpError::MethodNotAllowed("GET, HEAD, PUT"));
                }
                reject_any_query(query)?;
                let oid = decode_segment(oid)?;
                if !crate::lfs::valid_oid(&oid) {
                    return Err(GitHttpError::BadRequest);
                }
                GitEndpoint::LfsObject { oid }
            }
            ["info", "lfs", "locks"] => match *method {
                Method::GET => GitEndpoint::LfsLockList,
                Method::POST => {
                    reject_any_query(query)?;
                    GitEndpoint::LfsLockCreate
                }
                _ => return Err(GitHttpError::MethodNotAllowed("GET, POST")),
            },
            ["info", "lfs", "locks", "verify"] => {
                if *method != Method::POST {
                    return Err(GitHttpError::MethodNotAllowed("POST"));
                }
                reject_any_query(query)?;
                GitEndpoint::LfsLockVerify
            }
            ["info", "lfs", "locks", id, "unlock"] => {
                if *method != Method::POST {
                    return Err(GitHttpError::MethodNotAllowed("POST"));
                }
                validate_unlock_query(query)?;
                let id = decode_segment(id)?;
                let id = Uuid::parse_str(&id)
                    .map_err(|_| GitHttpError::BadRequest)?
                    .to_string();
                GitEndpoint::LfsLockUnlock { id }
            }
            _ => return Err(GitHttpError::NotFound),
        };

        let owner = validate_owner(&decode_segment(owner_raw)?)?;
        let repo = validate_repo(&decode_segment(repo_raw)?)?;
        let base_path = format!("/{owner}/{repo}");
        Ok(Self {
            owner,
            repo,
            base_path,
            endpoint,
        })
    }

    /// Whether the endpoint belongs to `info/lfs/*`.
    pub fn is_lfs(&self) -> bool {
        matches!(
            self.endpoint,
            GitEndpoint::LfsBatch
                | GitEndpoint::LfsObject { .. }
                | GitEndpoint::LfsLockList
                | GitEndpoint::LfsLockCreate
                | GitEndpoint::LfsLockVerify
                | GitEndpoint::LfsLockUnlock { .. }
        )
    }

    /// Force flag from a pre-validated unlock query.
    pub fn unlock_query_force(&self, query: Option<&str>) -> bool {
        query.is_some_and(|query| {
            query
                .split('&')
                .any(|pair| matches!(pair, "force=true" | "force=1"))
        })
    }
}

fn require_dumb_method(method: &Method) -> Result<(), GitHttpError> {
    if matches!(*method, Method::GET | Method::HEAD) {
        Ok(())
    } else {
        Err(GitHttpError::MethodNotAllowed("GET, HEAD"))
    }
}

fn reject_any_query(query: Option<&str>) -> Result<(), GitHttpError> {
    if query.is_some() {
        return Err(GitHttpError::BadRequest);
    }
    Ok(())
}

fn validate_unlock_query(query: Option<&str>) -> Result<(), GitHttpError> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(());
    };
    if matches!(query, "force=true" | "force=1" | "force=false" | "force=0") {
        Ok(())
    } else {
        Err(GitHttpError::BadRequest)
    }
}

fn valid_pack_file(file: &str) -> bool {
    let Some(rest) = file.strip_prefix("pack-") else {
        return false;
    };
    let Some(hash) = rest
        .strip_suffix(".pack")
        .or_else(|| rest.strip_suffix(".idx"))
    else {
        return false;
    };
    (40..=64).contains(&hash.len())
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::Method;

    fn route(method: Method, path: &str, query: Option<&str>) -> Result<GitRoute, GitHttpError> {
        GitRoute::parse(&method, path, query)
    }

    #[test]
    fn parses_smart_http_routes_and_preserves_git_suffix() {
        let parsed = route(
            Method::GET,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-pack"),
        )
        .unwrap();
        assert_eq!(parsed.owner, "owner");
        assert_eq!(parsed.repo, "repo.git");
        assert_eq!(parsed.base_path, "/owner/repo.git");
        assert_eq!(
            parsed.endpoint,
            GitEndpoint::InfoRefs {
                service: GitService::UploadPack
            }
        );

        let parsed = route(
            Method::GET,
            "/owner/repo/info/refs",
            Some("service=git-receive-pack"),
        )
        .unwrap();
        assert_eq!(
            parsed.endpoint,
            GitEndpoint::InfoRefs {
                service: GitService::ReceivePack
            }
        );
        assert_eq!(
            route(Method::POST, "/o/r/git-upload-pack", None)
                .unwrap()
                .endpoint,
            GitEndpoint::UploadPack
        );
        assert_eq!(
            route(Method::POST, "/o/r/git-receive-pack", None)
                .unwrap()
                .endpoint,
            GitEndpoint::ReceivePack
        );
    }

    #[test]
    fn rejects_bad_info_refs_queries_and_methods() {
        assert_eq!(
            route(
                Method::POST,
                "/o/r/info/refs",
                Some("service=git-upload-pack")
            ),
            Err(GitHttpError::MethodNotAllowed("GET"))
        );
        assert_eq!(
            route(Method::GET, "/o/r/info/refs", None),
            Err(GitHttpError::BadRequest)
        );
        for query in [
            "service=",
            "foo=bar",
            "service=git-upload-pack&x=1",
            "service=git-upload-pack=",
            "service=git-upload-pack&",
        ] {
            assert_eq!(
                route(Method::GET, "/o/r/info/refs", Some(query)),
                Err(GitHttpError::BadRequest),
                "{query}"
            );
        }
        assert_eq!(
            route(Method::GET, "/o/r/info/refs", Some("service=git-archive")),
            Err(GitHttpError::UnsupportedService)
        );
        assert_eq!(
            route(Method::GET, "/o/r/git-upload-pack", None),
            Err(GitHttpError::MethodNotAllowed("POST"))
        );
        assert_eq!(
            route(Method::POST, "/o/r/git-receive-pack", Some("")),
            Err(GitHttpError::BadRequest)
        );
    }

    #[test]
    fn validates_dumb_and_path_traversal_routes() {
        assert_eq!(
            route(Method::GET, "/o/r/HEAD", None).unwrap().endpoint,
            GitEndpoint::DumbHead
        );
        assert_eq!(
            route(Method::HEAD, "/o/r/objects/info/packs", None)
                .unwrap()
                .endpoint,
            GitEndpoint::ObjectsInfo {
                rest: vec!["packs".to_owned()]
            }
        );
        assert_eq!(
            route(
                Method::GET,
                "/o/r/objects/pack/pack-0123456789abcdef0123456789abcdef01234567.pack",
                None
            )
            .unwrap()
            .endpoint,
            GitEndpoint::ObjectsPack {
                file: "pack-0123456789abcdef0123456789abcdef01234567.pack".to_owned()
            }
        );
        assert_eq!(
            route(Method::POST, "/o/r/HEAD", None),
            Err(GitHttpError::MethodNotAllowed("GET, HEAD"))
        );
        assert_eq!(
            route(Method::GET, "/o/r/HEAD", Some("x=1")),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::GET, "/o/r/objects/info/%2e%2e/secret", None),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::GET, "/o/r/objects/info/%2Fetc", None),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::GET, "/o/r/objects/pack/pack-xyz.pack", None),
            Err(GitHttpError::NotFound)
        );
        assert_eq!(
            route(Method::GET, "/o/r/objects/info/", None),
            Err(GitHttpError::NotFound)
        );
        assert_eq!(
            route(Method::GET, "/../r/HEAD", None),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::GET, "/o/r/unknown", None),
            Err(GitHttpError::NotFound)
        );
    }

    #[test]
    fn parses_lfs_routes_and_unlock_force_query() {
        let oid = "ab".repeat(32);
        assert_eq!(
            route(Method::POST, "/o/r/info/lfs/objects/batch", None)
                .unwrap()
                .endpoint,
            GitEndpoint::LfsBatch
        );
        assert_eq!(
            route(Method::PUT, &format!("/o/r/info/lfs/objects/{oid}"), None)
                .unwrap()
                .endpoint,
            GitEndpoint::LfsObject { oid: oid.clone() }
        );
        assert_eq!(
            route(Method::POST, &format!("/o/r/info/lfs/objects/{oid}"), None),
            Err(GitHttpError::MethodNotAllowed("GET, HEAD, PUT"))
        );
        assert_eq!(
            route(Method::GET, "/o/r/info/lfs/objects/bad", None),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::GET, "/o/r/info/lfs/locks", Some("limit=10"))
                .unwrap()
                .endpoint,
            GitEndpoint::LfsLockList
        );
        assert_eq!(
            route(Method::POST, "/o/r/info/lfs/locks", None)
                .unwrap()
                .endpoint,
            GitEndpoint::LfsLockCreate
        );
        assert_eq!(
            route(Method::POST, "/o/r/info/lfs/locks/verify", None)
                .unwrap()
                .endpoint,
            GitEndpoint::LfsLockVerify
        );
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let unlock = route(
            Method::POST,
            &format!("/o/r/info/lfs/locks/{id}/unlock"),
            Some("force=1"),
        )
        .unwrap();
        assert_eq!(
            unlock.endpoint,
            GitEndpoint::LfsLockUnlock { id: id.to_owned() }
        );
        assert!(unlock.unlock_query_force(Some("force=1")));
        assert!(!unlock.unlock_query_force(Some("force=false")));

        assert_eq!(
            route(
                Method::POST,
                &format!("/o/r/info/lfs/locks/{id}/unlock"),
                Some("force=true&other=1")
            ),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            route(Method::POST, "/o/r/info/lfs/locks/not-a-uuid/unlock", None),
            Err(GitHttpError::BadRequest)
        );
    }
}
