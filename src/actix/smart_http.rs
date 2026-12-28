use crate::actix::body::{BodyLimits, RequestBody};
use crate::actix::error::{GitHttpError, GitProtocol};
use crate::actix::process::{start_transfer, ReceiveHookConfig, TransferRequest, TransferResponse};
use crate::actix::route::{GitRoute, GitService};
use crate::auth::GitPrincipal;
use crate::config::GitHttpOptions;
use crate::GitConfig;
use actix_web::http::header::{CACHE_CONTROL, CONTENT_TYPE, PRAGMA, VARY};
use actix_web::web::{self, Bytes};
use actix_web::{HttpResponse, HttpResponseBuilder};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;
use tracing::{error, warn};

/// Resolve the configured repository path and validate it is a git directory.
pub(crate) async fn resolve_repository<T: GitConfig>(
    state: &T,
    route: &GitRoute,
) -> Result<PathBuf, GitHttpError> {
    let rewritten = state.rewrite(route.base_path.clone()).await;
    let canonical = tokio::fs::canonicalize(&rewritten)
        .await
        .map_err(|_| GitHttpError::NotFound)?;
    let head = tokio::fs::metadata(canonical.join("HEAD"))
        .await
        .map_err(|_| GitHttpError::NotFound)?;
    if !head.is_file() {
        return Err(GitHttpError::NotFound);
    }
    for directory in ["objects", "refs"] {
        let metadata = tokio::fs::metadata(canonical.join(directory))
            .await
            .map_err(|_| GitHttpError::NotFound)?;
        if !metadata.is_dir() {
            return Err(GitHttpError::NotFound);
        }
    }
    Ok(canonical)
}

/// Require `[core] bare = true` for receive-pack pushes.
pub(crate) async fn require_bare_repository(repo_path: &Path) -> Result<(), GitHttpError> {
    let contents = tokio::fs::read(repo_path.join("config"))
        .await
        .map_err(|_| GitHttpError::Forbidden)?;
    let text = String::from_utf8(contents).map_err(|_| GitHttpError::Forbidden)?;
    let mut section: Option<String> = None;
    let mut bare: Option<bool> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(inner) = line
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
        {
            section = Some(inner.trim().to_ascii_lowercase());
            continue;
        }
        if section.as_deref() != Some("core") {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(GitHttpError::Forbidden);
        };
        if key.trim().eq_ignore_ascii_case("bare") {
            let value = value
                .split(['#', ';'])
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match value.as_str() {
                "true" => bare = Some(true),
                "false" => bare = Some(false),
                _ => return Err(GitHttpError::Forbidden),
            }
        }
    }
    if bare == Some(true) {
        Ok(())
    } else {
        Err(GitHttpError::Forbidden)
    }
}

fn smart_builder(
    mut builder: HttpResponseBuilder,
    content_type: &'static str,
) -> HttpResponseBuilder {
    builder.insert_header((CONTENT_TYPE, content_type));
    builder.insert_header((CACHE_CONTROL, "no-cache, no-store, max-age=0"));
    builder.insert_header((PRAGMA, "no-cache"));
    builder.insert_header((VARY, "Git-Protocol, Authorization, Accept"));
    builder.insert_header(("X-Content-Type-Options", "nosniff"));
    builder
}

fn advertisement_content_type(service: GitService) -> &'static str {
    match service {
        GitService::UploadPack => "application/x-git-upload-pack-advertisement",
        GitService::ReceivePack => "application/x-git-receive-pack-advertisement",
    }
}

fn result_content_type(service: GitService) -> &'static str {
    match service {
        GitService::UploadPack => "application/x-git-upload-pack-result",
        GitService::ReceivePack => "application/x-git-receive-pack-result",
    }
}

fn pkt_line(payload: &str) -> Vec<u8> {
    format!("{:04x}{}", payload.len() + 4, payload).into_bytes()
}

fn service_header(service: GitService) -> Vec<u8> {
    let mut header = pkt_line(&format!("# service=git-{}\n", service.name()));
    header.extend_from_slice(b"0000");
    header
}

/// Normalize an advertisement for the requested protocol version.
pub(crate) fn normalize_advertisement(
    raw: &[u8],
    service: GitService,
    version: Option<u8>,
) -> Vec<u8> {
    let header = service_header(service);
    let body: &[u8] = if raw.starts_with(&header) {
        &raw[header.len()..]
    } else {
        raw
    };
    if version == Some(2) && body.starts_with(b"000eversion 2\n") {
        return body.to_vec();
    }
    let mut output = Vec::with_capacity(header.len() + body.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(body);
    output
}

fn tail_for_log(bytes: &[u8]) -> String {
    let start = bytes.len().saturating_sub(2048);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

async fn advertise_refs(
    repo_path: &Path,
    service: GitService,
    protocol_raw: Option<&str>,
    timeout: std::time::Duration,
) -> Result<Vec<u8>, GitHttpError> {
    let mut command = Command::new("git");
    command
        .arg(service.name())
        .arg("--stateless-rpc")
        .arg("--advertise-refs")
        .arg(".")
        .current_dir(repo_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(raw) = protocol_raw {
        command.env("GIT_PROTOCOL", raw);
    } else {
        command.env_remove("GIT_PROTOCOL");
    }
    let child = command.spawn().map_err(|spawn_error| {
        error!(error = %spawn_error, "failed to start git {}", service.name());
        GitHttpError::Internal
    })?;
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Err(_) => {
            warn!(service = service.name(), "git advertisement timed out");
            Err(GitHttpError::RequestTimeout)
        }
        Ok(Err(wait_error)) => {
            error!(error = %wait_error, "failed waiting for git advertisement");
            Err(GitHttpError::BadGateway)
        }
        Ok(Ok(output)) => {
            if output.status.success() {
                Ok(output.stdout)
            } else {
                warn!(
                    service = service.name(),
                    status = ?output.status.code(),
                    stderr = %tail_for_log(&output.stderr),
                    "git advertisement failed"
                );
                Err(GitHttpError::BadGateway)
            }
        }
    }
}

/// Serve `info/refs` advertisement.
pub(crate) async fn handle_info_refs(
    repo_path: &Path,
    service: GitService,
    protocol: &GitProtocol,
    options: &GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let raw = advertise_refs(
        repo_path,
        service,
        protocol.raw.as_deref(),
        options.advertise_timeout,
    )
    .await?;
    let body = normalize_advertisement(&raw, service, protocol.version);
    Ok(
        smart_builder(HttpResponse::Ok(), advertisement_content_type(service))
            .body(Bytes::from(body)),
    )
}

fn transfer_response(response: TransferResponse, service: GitService) -> HttpResponse {
    match response {
        TransferResponse::Stream(stream) => {
            smart_builder(HttpResponse::Ok(), result_content_type(service)).streaming(stream)
        }
        TransferResponse::Empty => {
            smart_builder(HttpResponse::Ok(), result_content_type(service)).body(Bytes::new())
        }
    }
}

/// Serve `POST git-upload-pack`.
pub(crate) async fn handle_upload_pack(
    payload: web::Payload,
    repo_path: PathBuf,
    protocol: &GitProtocol,
    gzip: bool,
    options: &GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let input = RequestBody::open(
        payload,
        gzip,
        BodyLimits {
            max_bytes: options.max_request_body_bytes,
            idle_timeout: options.body_idle_timeout,
        },
    );
    let response = start_transfer(TransferRequest {
        repo_path,
        service: GitService::UploadPack,
        protocol_raw: protocol.raw.clone(),
        input,
        request_timeout: options.request_timeout,
        receive: None,
    })
    .await?;
    Ok(transfer_response(response, GitService::UploadPack))
}

/// Serve `POST git-receive-pack` with push serialization and after-push hooks.
pub(crate) async fn handle_receive_pack<T: GitConfig>(
    state: &T,
    payload: web::Payload,
    repo_path: PathBuf,
    route: &GitRoute,
    principal: GitPrincipal,
    protocol: &GitProtocol,
    gzip: bool,
) -> Result<HttpResponse, GitHttpError> {
    let options = state.options();
    require_bare_repository(&repo_path).await?;
    let key = repo_path.to_string_lossy().into_owned();
    let lock_guard = state
        .push_locks()
        .acquire(&key, options.push_lock_wait)
        .await
        .map_err(|_| GitHttpError::PushBusy)?;
    let input = RequestBody::open(
        payload,
        gzip,
        BodyLimits {
            max_bytes: options.max_request_body_bytes,
            idle_timeout: options.body_idle_timeout,
        },
    );
    let receive = ReceiveHookConfig {
        hooks: state.push_hooks(),
        owner: route.owner.clone(),
        repository: route.repo.clone(),
        repo_path: repo_path.clone(),
        principal,
        _lock_guard: lock_guard,
    };
    let response = start_transfer(TransferRequest {
        repo_path,
        service: GitService::ReceivePack,
        protocol_raw: protocol.raw.clone(),
        input,
        request_timeout: options.request_timeout,
        receive: Some(receive),
    })
    .await?;
    Ok(transfer_response(response, GitService::ReceivePack))
}
