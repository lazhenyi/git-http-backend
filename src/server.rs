use actix_web::{web, App, HttpServer};
use clap::Parser;
use git_http_backend::actix::handler::ActixGitHttp;
use git_http_backend::actix_git_router;
use git_http_backend::config::{GitHttpConfig, GitHttpOptions, SshConfig};
use git_http_backend::lfs::{LfsStore, OpenDalLfsStore, OpenDalS3Config};
use git_http_backend::ssh::{SshServer, SystemSshAuthenticator};
use git_http_backend::GitHttpApp;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct ActixServerArgs {
    #[arg(short, long, default_value = "e:")]
    pub root: String,
    #[arg(short, long, default_value = "80")]
    pub port: u16,
    #[arg(short, long, default_value = "0.0.0.0")]
    pub addr: String,
    /// Disable the embedded SSH listener.
    #[arg(long)]
    pub no_ssh: bool,
    /// SSH listen address (separate from HTTP `--addr`).
    #[arg(long, default_value = "0.0.0.0")]
    pub ssh_addr: String,
    /// SSH listen port (separate from HTTP `--port`).
    #[arg(long, default_value_t = 2222)]
    pub ssh_port: u16,
    /// Optional OpenSSH private host key; an ephemeral Ed25519 key is generated when omitted.
    #[arg(long)]
    pub ssh_host_key: Option<PathBuf>,
    /// Accepted SSH username; an empty value accepts any username.
    #[arg(long, default_value = "git")]
    pub ssh_username: String,
    /// System authorized_keys file used for SSH public-key authentication.
    #[arg(long)]
    pub ssh_authorized_keys: Option<PathBuf>,
    /// Base HTTP URL advertised by `git-lfs-authenticate` over SSH.
    #[arg(long)]
    pub ssh_lfs_base_url: Option<String>,
    /// Base HTTP URL advertised by HTTP LFS batch responses.
    #[arg(long)]
    pub lfs_base_url: Option<String>,
    /// Store LFS objects and locks through OpenDAL rooted at this local directory.
    #[arg(long)]
    pub lfs_local_dir: Option<PathBuf>,
    /// Store LFS objects and locks in an S3 bucket through OpenDAL.
    #[arg(long)]
    pub lfs_s3_bucket: Option<String>,
    #[arg(long)]
    pub lfs_s3_region: Option<String>,
    #[arg(long)]
    pub lfs_s3_endpoint: Option<String>,
    #[arg(long)]
    pub lfs_s3_access_key_id: Option<String>,
    #[arg(long)]
    pub lfs_s3_secret_access_key: Option<String>,
    #[arg(long)]
    pub lfs_s3_session_token: Option<String>,
    #[arg(long)]
    pub lfs_s3_root: Option<String>,
    /// Optional OpenDAL key prefix for local or S3 LFS storage.
    #[arg(long)]
    pub lfs_prefix: Option<String>,
}

#[tokio::main]
pub async fn main() -> io::Result<()> {
    tracing_subscriber::fmt().init();
    let args = ActixServerArgs::parse();
    let root = PathBuf::from(&args.root);
    if !root.exists() {
        panic!("root path not exists");
    }
    let ssh_config = SshConfig {
        enabled: !args.no_ssh,
        addr: args.ssh_addr.clone(),
        port: args.ssh_port,
        host_key_path: args.ssh_host_key.clone(),
        username: (!args.ssh_username.is_empty()).then(|| args.ssh_username.clone()),
        lfs_base_url: args.ssh_lfs_base_url.clone(),
        ..SshConfig::default()
    };
    let options = GitHttpOptions {
        lfs_base_url: args.lfs_base_url.clone(),
        ..GitHttpOptions::default()
    };
    let http_config = ActixGitHttp {
        config: GitHttpConfig {
            root,
            port: args.port,
            addr: args.addr.clone(),
        },
    };
    let mut app = GitHttpApp::new(http_config)
        .with_options(options)
        .with_ssh_config(ssh_config);
    if let Some(path) = &args.ssh_authorized_keys {
        app = app.with_ssh_authenticator(Arc::new(SystemSshAuthenticator::new(path)));
    }
    if let Some(store) = build_lfs_store(&args)? {
        app = app.with_lfs_store(store);
    }
    app.validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;

    let ssh_server = if app.ssh_config.enabled {
        Some(SshServer::new(app.clone()).map_err(io::Error::other)?)
    } else {
        None
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let ssh_task = ssh_server.map(|server| {
        tokio::spawn(async move {
            if let Err(error) = server.run(shutdown_rx).await {
                tracing::error!(%error, "SSH server stopped with error");
            }
        })
    });

    let bind_addr = format!("{}:{}", app.config.config.addr, app.config.config.port);
    let http_app = app.clone();
    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(http_app.clone()))
            .wrap(actix_web::middleware::Logger::default())
            .configure(actix_git_router::<GitHttpApp<ActixGitHttp>>)
    })
    .bind(bind_addr)?
    .run();
    let result = server.await;
    let _ = shutdown_tx.send(true);
    if let Some(task) = ssh_task {
        task.abort();
        let _ = task.await;
    }
    result?;
    Ok(())
}

fn build_lfs_store(args: &ActixServerArgs) -> io::Result<Option<Arc<dyn LfsStore>>> {
    if args.lfs_local_dir.is_some() && args.lfs_s3_bucket.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--lfs-local-dir and --lfs-s3-bucket are mutually exclusive",
        ));
    }
    if let Some(bucket) = args.lfs_s3_bucket.clone() {
        let config = OpenDalS3Config {
            bucket,
            region: args.lfs_s3_region.clone(),
            endpoint: args.lfs_s3_endpoint.clone(),
            access_key_id: args.lfs_s3_access_key_id.clone(),
            secret_access_key: args.lfs_s3_secret_access_key.clone(),
            session_token: args.lfs_s3_session_token.clone(),
            root: args.lfs_s3_root.clone(),
            prefix: None,
        };
        let store = OpenDalLfsStore::s3(config).map_err(io::Error::other)?;
        let store = match args.lfs_prefix.clone() {
            Some(prefix) => store.with_prefix(prefix),
            None => store,
        };
        return Ok(Some(Arc::new(store)));
    }
    if let Some(directory) = args.lfs_local_dir.clone() {
        let store = OpenDalLfsStore::local(directory).map_err(io::Error::other)?;
        let store = match args.lfs_prefix.clone() {
            Some(prefix) => store.with_prefix(prefix),
            None => store,
        };
        return Ok(Some(Arc::new(store)));
    }
    Ok(None)
}
