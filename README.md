# git-http-backend

Small Actix Web server and library that serves repositories over Git Smart HTTP, Git dumb HTTP, and Git LFS.

## Features

- Git Smart HTTP `info/refs`, `git-upload-pack`, and `git-receive-pack`, streamed to and from `git` without buffering whole request bodies.
- Protocol v0/v1/v2 advertisement handling, `Git-Protocol` validation, gzip request decoding, body size limits, idle timeouts, and request deadlines.
- Hardened dumb HTTP routes for `HEAD`, `objects/info/*`, and `objects/pack/*` with strict path validation and repository containment checks.
- Pluggable Basic/Bearer authentication and authorization with read/write access decisions.
- Git LFS batch, object download/upload, and file locking endpoints with a filesystem-backed store.
- Per-repository serialized pushes and an `after_push` hook receiving ref update outcomes.
- Configurable bind address and port for the bundled CLI server.

## Run the CLI server

```shell
cargo run --release --bin server -- -r 'e:' -p 80 -a 'localhost'
```

Create a repository under the configured root:

```shell
mkdir e:\test
git init --bare e:\test\test.git
git clone http://localhost/test/test.git
```

`--addr` and `--port` select the listen address; the server binds `{addr}:{port}`.

## Use as a library

Implement `GitConfig::rewrite` to map a repository base path to a filesystem path. `rewrite` receives the decoded, validated base path `/{owner}/{repo}` (including `.git` when present, without any endpoint suffix), for example `/test/test.git`. Handlers append validated relative static paths for dumb HTTP.

```rust,no_run
use std::path::PathBuf;
use async_trait::async_trait;
use actix_web::{web, App, HttpServer};
use git_http_backend::config::GitHttpOptions;
use git_http_backend::{actix_git_router, GitConfig, GitHttpApp};

struct MyConfig {
    root: PathBuf,
}

#[async_trait]
impl GitConfig for MyConfig {
    async fn rewrite(&self, path: String) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let config = GitHttpApp::new(MyConfig { root: PathBuf::from("repos") })
        .with_options(GitHttpOptions::default());
    let state = web::Data::new(config);
    HttpServer::new(move || {
        App::new()
            .app_data(state.clone())
            .configure(actix_git_router::<GitHttpApp<MyConfig>>)
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
```

### Authentication example

The default authenticator allows anonymous access. Implement `GitAuthenticator` to require credentials:

```rust,no_run
use async_trait::async_trait;
use git_http_backend::auth::{
    GitAuthContext, GitAuthOutcome, GitAuthenticator, GitPrincipal,
};

struct RequireLogin;

#[async_trait]
impl GitAuthenticator for RequireLogin {
    async fn authenticate(&self, context: &GitAuthContext<'_>) -> GitAuthOutcome {
        let Some(credentials) = context.credentials else {
            return GitAuthOutcome::Unauthenticated;
        };
        match credentials.token() {
            "valid-token" => GitAuthOutcome::Allowed(GitPrincipal {
                id: "user-1".to_owned(),
                name: credentials.username().unwrap_or("user").to_owned(),
            }),
            _ => GitAuthOutcome::Unauthenticated,
        }
    }
}
```

Attach it with `GitHttpApp::with_authenticator(Arc::new(RequireLogin))`. Return `GitAuthOutcome::Forbidden` for authenticated callers without access to the requested repository. Read endpoints require `GitAccess::Read`; receive-pack, LFS uploads, and lock write operations require `GitAccess::Write`.

### LFS storage and pushes

`FsLfsStore` stores objects under `<repo>/lfs/objects/<oid[0..2]>/<oid[2..4]>/<oid>` and locks in `<repo>/lfs/locks.json`. Uploads are streamed to a temporary file, verified for size and SHA-256, and atomically renamed into place. The default `FsLfsStore` and `PushLockManager` coordinate access inside one server process; deployments with multiple processes sharing a repository must provide a shared `LfsStore`/`PushLockManager` implementation.

Smart HTTP receive-pack requests acquire a per-repository push lock (waiting up to `GitHttpOptions::push_lock_wait`), then invoke `GitPushHooks::after_push` after the transfer with ref update outcomes. LFS batch downloads require read access and uploads require write access.

## Options

`GitHttpOptions` controls authentication realm, request body size, idle/request/advertisement timeouts, LFS batch/lock limits, optional LFS base URL, and push lock wait time. Every request validates the options; invalid configuration returns `500` and logs the reason.
