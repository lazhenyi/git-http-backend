//! HTTP Smart/dumb Git and Git LFS server with pluggable authentication,
//! authorization, and `OpenDAL` local LFS storage.
//!
//! Environment variables:
//! - `GIT_ROOT`: directory containing bare repositories (default: `repos`)
//! - `HTTP_ADDR`: listen address (default: `127.0.0.1:8080`)
//! - `GIT_TOKEN`: required HTTP token (default: `dev-token`)
//! - `LFS_DIR`: optional local directory for `OpenDAL` LFS storage
//! - `LFS_BASE_URL`: optional externally visible LFS base URL
//!
//! With the default token, reads work as `git` or any bearer token, while pushes
//! require the Basic username `admin`:
//!
//! `git clone http://git:dev-token@127.0.0.1:8080/test/test.git`
//! `git push http://admin:dev-token@127.0.0.1:8080/test/test.git HEAD:main`

use actix_web::{web, App, HttpServer};
use async_trait::async_trait;
use git_http_backend::auth::{
    GitAccess, GitAuthContext, GitAuthOutcome, GitAuthenticator, GitAuthorizationContext,
    GitAuthorizer, GitPrincipal,
};
use git_http_backend::config::GitHttpOptions;
use git_http_backend::lfs::OpenDalLfsStore;
use git_http_backend::{actix_git_router, GitConfig, GitHttpApp};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone)]
struct RootConfig {
    root: PathBuf,
}

#[async_trait]
impl GitConfig for RootConfig {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

struct TokenAuthenticator {
    token: String,
}

#[async_trait]
impl GitAuthenticator for TokenAuthenticator {
    async fn authenticate(&self, context: &GitAuthContext<'_>) -> GitAuthOutcome {
        let Some(credentials) = context.credentials else {
            return GitAuthOutcome::Unauthenticated;
        };
        if credentials.token() != self.token {
            return GitAuthOutcome::Unauthenticated;
        }
        let name = credentials.username().unwrap_or("token").to_owned();
        GitAuthOutcome::Allowed(GitPrincipal {
            id: format!("token:{name}"),
            name,
        })
    }
}

struct ReadOnlyGuests;

#[async_trait]
impl GitAuthorizer for ReadOnlyGuests {
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome {
        if context.access == GitAccess::Write && context.principal.name != "admin" {
            GitAuthOutcome::Forbidden
        } else {
            GitAuthOutcome::Allowed(context.principal.clone())
        }
    }
}

fn with_optional_opendal_lfs(
    app: GitHttpApp<RootConfig>,
    directory: Option<&Path>,
) -> Result<GitHttpApp<RootConfig>, Box<dyn std::error::Error>> {
    let Some(directory) = directory else {
        return Ok(app);
    };
    let store = OpenDalLfsStore::local(directory)?.with_prefix("git-lfs");
    Ok(app.with_lfs_store(Arc::new(store)))
}

#[actix_web::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::var("GIT_ROOT").unwrap_or_else(|_| "repos".to_owned()));
    let addr = std::env::var("HTTP_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let token = std::env::var("GIT_TOKEN").unwrap_or_else(|_| "dev-token".to_owned());
    let lfs_dir = std::env::var_os("LFS_DIR").map(PathBuf::from);
    let lfs_base_url = std::env::var("LFS_BASE_URL").ok();

    let app = GitHttpApp::new(RootConfig { root })
        .with_options(GitHttpOptions {
            lfs_base_url,
            ..GitHttpOptions::default()
        })
        .with_authenticator(Arc::new(TokenAuthenticator { token }))
        .with_authorizer(Arc::new(ReadOnlyGuests));
    let app = with_optional_opendal_lfs(app, lfs_dir.as_deref())?;
    app.validate()
        .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;

    let state = web::Data::new(app);
    println!("Git HTTP server listening on http://{addr}");
    HttpServer::new(move || {
        App::new()
            .app_data(state.clone())
            .configure(actix_git_router::<GitHttpApp<RootConfig>>)
    })
    .bind(&addr)?
    .run()
    .await?;
    Ok(())
}
