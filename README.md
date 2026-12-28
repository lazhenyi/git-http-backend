# git-http-backend

Small Actix Web server and library that serves repositories over Git Smart HTTP, Git dumb HTTP, Git LFS, and Git over SSH.

## Features

- Git Smart HTTP `info/refs`, `git-upload-pack`, and `git-receive-pack`, streamed to and from `git` without buffering whole request bodies.
- Git over SSH (`git-upload-pack`, `git-receive-pack`, and `git-upload-archive`) on a listener with its own address and port.
- Protocol v0/v1/v2 advertisement handling and the same `GIT_PROTOCOL` validation for HTTP and SSH.
- HTTP body size limits, idle timeouts, request deadlines, gzip request decoding, and process cleanup on disconnect.
- Hardened dumb HTTP routes for `HEAD`, `objects/info/*`, and `objects/pack/*` with strict path validation and repository containment checks.
- Pluggable authentication and authorization for HTTP Basic/Bearer credentials, SSH public keys, and every read/write access decision.
- Git LFS batch, object download/upload, file locking, and SSH `git-lfs-authenticate` responses.
- LFS storage through the common `LfsStore` trait: repository-local files by default, or local directories, S3, and arbitrary `OpenDAL` operators via `OpenDalLfsStore`.
- Per-repository serialized pushes and an `after_push` hook receiving ref update outcomes.
- Optional persistent OpenSSH host key, or an ephemeral Ed25519 key generated at startup.

## Run the CLI server

```shell
cargo run --release --bin server -- -r 'e:' -p 80 -a 'localhost' --ssh-port 2222
```

HTTP and SSH listen on separate addresses and ports:

- `--addr` / `--port` select the HTTP listener (defaults `0.0.0.0:80`).
- `--ssh-addr` / `--ssh-port` select the SSH listener (defaults `0.0.0.0:2222`).
- `--no-ssh` disables the SSH listener.

SSH uses system `authorized_keys` public-key authentication. When `--ssh-authorized-keys` is omitted, `~/.ssh/authorized_keys` is used (`$HOME` or `%USERPROFILE%`). `--ssh-username` defaults to `git`; pass an empty value to accept any non-empty username. `--ssh-host-key` loads a persistent OpenSSH private key; otherwise an ephemeral Ed25519 host key is generated per start.

Create a repository under the configured root:

```shell
mkdir e:\test
git init --bare e:\test\test.git
git clone http://localhost/test/test.git
git clone ssh://git@localhost:2222/test/test.git
```

Push and fetch over SSH use the normal `git` SSH transport; the server accepts `git-upload-pack`, `git-receive-pack`, `git-upload-archive`, and `git-lfs-authenticate <path> download|upload`. Shell and subsystem requests are rejected.

### LFS storage options

```shell
# Repository-local default (<repo>/lfs/...)
cargo run --release --bin server -- -r 'e:'

# OpenDAL local directory
cargo run --release --bin server -- -r 'e:' --lfs-local-dir 'e:\lfs-data' --lfs-prefix git-lfs

# OpenDAL S3 or S3-compatible storage
cargo run --release --bin server -- -r 'e:' \
  --lfs-s3-bucket my-bucket --lfs-s3-region us-east-1 \
  --lfs-s3-endpoint https://s3.example.test \
  --lfs-s3-access-key-id KEY --lfs-s3-secret-access-key SECRET
```

`--lfs-local-dir` and `--lfs-s3-bucket` are mutually exclusive. `--lfs-prefix` adds a key prefix inside either `OpenDAL` store. `--lfs-base-url` overrides the base URL advertised by HTTP LFS batch responses; `--ssh-lfs-base-url` overrides the HTTP base URL advertised by SSH `git-lfs-authenticate`. Both are required for clients to reach the HTTP LFS endpoint when the externally visible URL differs from the connected address.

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

### HTTP authentication and authorization

The default authenticator allows anonymous access. Implement `GitAuthenticator` to require credentials and `GitAuthorizer` to make per-request read/write decisions:

```rust,no_run
use std::sync::Arc;
use async_trait::async_trait;
use git_http_backend::auth::{
    GitAccess, GitAuthContext, GitAuthOutcome, GitAuthenticator, GitAuthorizationContext,
    GitAuthorizer, GitPrincipal,
};
use git_http_backend::config::GitHttpOptions;
use git_http_backend::{GitConfig, GitHttpApp};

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

struct ReadOnlyForGuests;

#[async_trait]
impl GitAuthorizer for ReadOnlyForGuests {
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome {
        if context.access == GitAccess::Write && context.principal.id == "anonymous" {
            GitAuthOutcome::Forbidden
        } else {
            GitAuthOutcome::Allowed(context.principal.clone())
        }
    }
}

fn build<C: GitConfig>(config: C) -> GitHttpApp<C> {
    GitHttpApp::new(config)
        .with_options(GitHttpOptions::default())
        .with_authenticator(Arc::new(RequireLogin))
        .with_authorizer(Arc::new(ReadOnlyForGuests))
}
```

Authentication runs first, then authorization with the resolved principal, route, and required `GitAccess` for both HTTP and SSH requests. Read endpoints require `GitAccess::Read`; receive-pack, LFS uploads, and lock write operations require `GitAccess::Write`. Returning `Unauthenticated` produces `401` with a `WWW-Authenticate` challenge, and `Forbidden` produces `403`.

### SSH authentication, authorization, and LFS tokens

SSH public-key authentication defaults to `SystemSshAuthenticator` reading the system `authorized_keys` file. Replace it with any `SshAuthenticator` (for example LDAP, database, or token-backed key lookup). Every SSH command is then checked by the same `GitAuthorizer`. `git-lfs-authenticate` calls a pluggable `SshLfsTokenIssuer` to attach the headers and expiry the LFS HTTP endpoint expects.

```rust,no_run
use std::collections::BTreeMap;
use std::sync::Arc;
use async_trait::async_trait;
use git_http_backend::auth::{
    GitAccess, GitAuthOutcome, GitAuthorizationContext, GitAuthorizer, GitPrincipal,
    SshAuthContext, SshAuthenticator, SshLfsContext, SshLfsToken, SshLfsTokenIssuer,
};
use git_http_backend::config::{GitHttpOptions, SshConfig};
use git_http_backend::ssh::SshServer;
use git_http_backend::{GitConfig, GitHttpApp};

struct DatabaseKeys;

#[async_trait]
impl SshAuthenticator for DatabaseKeys {
    async fn authenticate(&self, context: &SshAuthContext<'_>) -> GitAuthOutcome {
        let allowed = context.username == "git"
            && context.public_key.starts_with("ssh-ed25519 ")
            && !context.fingerprint.is_empty();
        if allowed {
            GitAuthOutcome::Allowed(GitPrincipal {
                id: context.fingerprint.to_owned(),
                name: context.username.to_owned(),
            })
        } else {
            GitAuthOutcome::Unauthenticated
        }
    }
}

struct AllowReads;

#[async_trait]
impl GitAuthorizer for AllowReads {
    async fn authorize(&self, context: &GitAuthorizationContext<'_>) -> GitAuthOutcome {
        if context.access == GitAccess::Write {
            GitAuthOutcome::Forbidden
        } else {
            GitAuthOutcome::Allowed(context.principal.clone())
        }
    }
}

struct LfsTokens;

#[async_trait]
impl SshLfsTokenIssuer for LfsTokens {
    async fn issue(&self, context: &SshLfsContext<'_>) -> Result<SshLfsToken, GitAuthOutcome> {
        let mut header = BTreeMap::new();
        header.insert(
            "Authorization".to_owned(),
            format!("Bearer lfs-{}", context.principal.name),
        );
        Ok(SshLfsToken {
            header,
            expires_at: Some("2030-01-01T00:00:00Z".to_owned()),
        })
    }
}

fn build<C: GitConfig + Clone + 'static>(config: C) -> GitHttpApp<C> {
    GitHttpApp::new(config)
        .with_options(GitHttpOptions::default())
        .with_ssh_config(SshConfig::default())
        .with_ssh_authenticator(Arc::new(DatabaseKeys))
        .with_authorizer(Arc::new(AllowReads))
        .with_ssh_lfs_token_issuer(Arc::new(LfsTokens))
}

async fn run_ssh<C: GitConfig + 'static>(app: GitHttpApp<C>) -> Result<(), Box<dyn std::error::Error>> {
    let server = SshServer::new(app)?;
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        if let Err(error) = server.run(shutdown_rx).await {
            eprintln!("SSH server stopped: {error}");
        }
    });
    Ok(())
}
```

The bundled `SystemSshAuthenticator` parses offered OpenSSH public keys and compares algorithm/key material against the configured `authorized_keys` file (ignoring comments). `git-lfs-authenticate` returns JSON `{ "href": ".../<owner>/<repo>/info/lfs", "header": {...}, "expires_at": "..." }`; the headers are supplied by the configured `SshLfsTokenIssuer` and are not logged.

### LFS storage

`FsLfsStore` is the default: it stores objects under `<repo>/lfs/objects/<oid[0..2]>/<oid[2..4]>/<oid>` and locks in `<repo>/lfs/locks.json`. Uploads stream to a temporary file, verify size and SHA-256, and atomically publish; failed uploads leave no visible partial object.

`OpenDalLfsStore` uses the same trait over any `OpenDAL` operator. Use `OpenDalLfsStore::local(directory)` for a shared local directory, `OpenDalLfsStore::s3(config)` for S3/S3-compatible storage, or `OpenDalLfsStore::from_operator(operator)` for any other `OpenDAL` backend:

```rust,no_run
use std::sync::Arc;
use git_http_backend::lfs::OpenDalLfsStore;
use git_http_backend::{GitConfig, GitHttpApp};

fn with_opendal_lfs<C: GitConfig>(config: C) -> Result<GitHttpApp<C>, Box<dyn std::error::Error>> {
    let store = OpenDalLfsStore::local("lfs-data")?;
    Ok(GitHttpApp::new(config).with_lfs_store(Arc::new(store)))
}
```

`OpenDalS3Config` supports bucket, optional region, custom endpoint, static credentials, root, and prefix; its `Debug` output redacts credentials. The built-in local `FsLfsStore`/`OpenDalLfsStore` and `PushLockManager` coordinate access inside one server process. Deployments with multiple processes sharing a repository or storage backend must provide a shared `LfsStore` and `PushLockManager` implementation (for example a database or lock service).

Smart HTTP and SSH receive-pack requests acquire a per-repository push lock (waiting up to `GitHttpOptions::push_lock_wait`), then invoke `GitPushHooks::after_push` after the transfer with ref update outcomes. Hook failures are logged and do not change an already-completed push response.

## Examples

Runnable examples live in `examples/`:

- `http_server.rs`: HTTP Smart/dumb Git and LFS server with a custom token authenticator/authorizer and optional `OpenDAL` local LFS storage.

  ```shell
  GIT_ROOT=repos LFS_DIR=lfs-data GIT_TOKEN=dev-token \
    cargo run --example http_server
  ```

- `ssh_server.rs`: Git over SSH with system `authorized_keys` authentication and a pluggable `git-lfs-authenticate` token issuer.

  ```shell
  GIT_ROOT=repos SSH_AUTHORIZED_KEYS="$HOME/.ssh/authorized_keys" \
    LFS_BASE_URL=http://127.0.0.1:8080 cargo run --example ssh_server
  ```

CI runs formatting, Clippy, example compilation, tests, and documentation tests on Linux and Windows in `.github/workflows/ci.yml`.

## Options

`GitHttpOptions` controls authentication realm, HTTP request body size, idle/request/advertisement timeouts, LFS batch/lock limits, optional HTTP LFS base URL, and push lock wait time. `SshConfig` controls the separate SSH bind address/port, host key, accepted username, authentication/inactivity/keepalive/command timeouts, channel and command limits, and optional SSH LFS base URL. `GitHttpApp::validate()` validates both; invalid configuration returns a startup error from the CLI or `500` from a library request and logs the reason.
