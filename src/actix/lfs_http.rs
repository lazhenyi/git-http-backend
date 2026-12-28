use crate::actix::body::{BodyLimits, InputError, RequestBody};
use crate::actix::dispatch::authorize;
use crate::actix::error::{
    content_length, has_request_body, reject_content_encoding, reject_oversized,
    require_exact_content_type, require_media_type, GitHttpError,
};
use crate::actix::route::{GitEndpoint, GitRoute};
use crate::actix::smart_http::resolve_repository;
use crate::auth::GitAccess;
use crate::lfs::{
    encode_segment, parse_lock_create_path, parse_lock_list_query, parse_lock_unlock,
    parse_lock_verify, LfsAction, LfsActions, LfsBatchObject, LfsBatchRequest, LfsBatchResponse,
    LfsLockCollectionJson, LfsLockConflictJson, LfsLockCreate, LfsLockFilter, LfsLockJson,
    LfsLockListJson, LfsLockPage, LfsLockResponseJson, LfsRepo, LfsStoreError, LfsStoredObject,
    LfsUnlock, LFS_JSON_MEDIA_TYPE, LFS_OBJECT_MEDIA_TYPE,
};
use crate::GitConfig;
use actix_web::body::{BodySize, MessageBody};
use actix_web::http::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use actix_web::http::{Method, StatusCode};
use actix_web::web::{self, Bytes};
use actix_web::{HttpRequest, HttpResponse, HttpResponseBuilder};
use futures_util::StreamExt;
use serde::Serialize;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tracing::{error, warn};

fn input_error_to_http(error: InputError) -> GitHttpError {
    match error {
        InputError::TooLarge => GitHttpError::PayloadTooLarge,
        InputError::Timeout => GitHttpError::BodyTimeout,
        InputError::Invalid => GitHttpError::BadRequest,
    }
}

fn store_error_to_http(error: LfsStoreError) -> GitHttpError {
    match error {
        LfsStoreError::NotFound => GitHttpError::NotFound,
        LfsStoreError::OidMismatch { .. } | LfsStoreError::SizeMismatch { .. } => {
            GitHttpError::UnprocessableEntity
        }
        LfsStoreError::PayloadTooLarge { .. } => GitHttpError::PayloadTooLarge,
        LfsStoreError::Io(io_error) => {
            if let Some(input_error) = InputError::from_io_error(&io_error) {
                input_error_to_http(input_error)
            } else {
                error!(error = %io_error, "LFS storage I/O error");
                GitHttpError::Internal
            }
        }
        LfsStoreError::Other(message) => {
            error!(error = %message, "LFS storage error");
            GitHttpError::Internal
        }
    }
}

fn json_response(
    mut builder: HttpResponseBuilder,
    value: &impl Serialize,
) -> Result<HttpResponse, GitHttpError> {
    let bytes = serde_json::to_vec(value).map_err(|serialize_error| {
        error!(error = %serialize_error, "failed serializing LFS response");
        GitHttpError::Internal
    })?;
    Ok(builder
        .insert_header((CONTENT_TYPE, LFS_JSON_MEDIA_TYPE))
        .insert_header(("X-Content-Type-Options", "nosniff"))
        .body(Bytes::from(bytes)))
}

async fn read_bounded_body(
    payload: web::Payload,
    headers: &HeaderMap,
    limit: u64,
    idle_timeout: Duration,
) -> Result<Bytes, GitHttpError> {
    let declared = content_length(headers)?;
    if let Some(declared) = declared {
        if declared > limit {
            reject_oversized(payload, declared, limit).await?;
            return Err(GitHttpError::PayloadTooLarge);
        }
    }
    let body = RequestBody::open(
        payload,
        false,
        BodyLimits {
            max_bytes: limit,
            idle_timeout,
        },
    );
    body.read_all().await.map_err(input_error_to_http)
}

fn small_body_limit(options: &crate::config::GitHttpOptions) -> u64 {
    (options.lfs_batch_max_bytes as u64).min(options.max_request_body_bytes)
}

fn lfs_repo(route: &GitRoute, path: std::path::PathBuf) -> LfsRepo {
    LfsRepo {
        owner: route.owner.clone(),
        name: route.repo.clone(),
        base_path: route.base_path.clone(),
        path,
    }
}

fn object_headers() -> Vec<(&'static str, HeaderValue)> {
    vec![
        (
            "Content-Type",
            HeaderValue::from_static(LFS_OBJECT_MEDIA_TYPE),
        ),
        (
            "Cache-Control",
            HeaderValue::from_static("private, max-age=31536000, immutable"),
        ),
        (
            "X-Content-Type-Options",
            HeaderValue::from_static("nosniff"),
        ),
    ]
}

struct SizedStreamBody {
    body: crate::lfs::LfsByteStream,
    size: u64,
}

impl MessageBody for SizedStreamBody {
    type Error = std::io::Error;

    fn size(&self) -> BodySize {
        BodySize::Sized(self.size)
    }

    fn poll_next(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Bytes, Self::Error>>> {
        self.get_mut().body.as_mut().poll_next(cx)
    }
}

fn object_head_response(size: u64) -> HttpResponse {
    let mut builder = HttpResponse::Ok();
    for (name, value) in object_headers() {
        builder.insert_header((name, value));
    }
    let body: crate::lfs::LfsByteStream = Box::pin(futures_util::stream::empty());
    builder.body(SizedStreamBody { body, size })
}

fn object_get_response(size: u64, body: crate::lfs::LfsByteStream) -> HttpResponse {
    let mut builder = HttpResponse::Ok();
    for (name, value) in object_headers() {
        builder.insert_header((name, value));
    }
    let body: crate::lfs::LfsByteStream = Box::pin(body.map(|item| {
        if let Err(stream_error) = &item {
            warn!(error = %stream_error, "LFS object stream failed");
        }
        item
    }));
    builder.body(SizedStreamBody { body, size })
}

fn lock_collection(page: LfsLockPage) -> LfsLockCollectionJson {
    LfsLockCollectionJson {
        locks: page.locks.iter().map(LfsLockJson::from).collect(),
        next_cursor: page.next_cursor,
    }
}

async fn handle_batch<T: GitConfig>(
    req: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    require_media_type(headers, LFS_JSON_MEDIA_TYPE)?;
    reject_content_encoding(headers)?;
    let body = read_bounded_body(
        payload,
        headers,
        small_body_limit(options),
        options.body_idle_timeout,
    )
    .await?;
    let batch = LfsBatchRequest::parse(&body, options.lfs_batch_max_objects)?;
    let access = match batch.operation {
        crate::lfs::LfsOperation::Download => GitAccess::Read,
        crate::lfs::LfsOperation::Upload => GitAccess::Write,
    };
    let _principal = authorize(state, route, headers, access).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    let store = state.lfs_store();
    let base = match options.lfs_base_url.as_deref() {
        Some(base) => base.trim_end_matches('/').to_owned(),
        None => {
            let connection = req.connection_info();
            let scheme = connection.scheme().to_owned();
            let host = connection.host().to_owned();
            format!("{scheme}://{host}")
        }
    };
    let encoded_owner = encode_segment(&route.owner);
    let encoded_repo = encode_segment(&route.repo);
    let mut responses = Vec::with_capacity(batch.objects.len());
    for spec in batch.objects {
        let stat = store.stat(&repo, &spec.oid).await;
        match stat {
            Err(stat_error) => {
                warn!(oid = %spec.oid, error = ?stat_error, "LFS stat failed");
                responses.push(LfsBatchObject::failure(
                    spec.oid,
                    spec.size_bytes,
                    500,
                    "Storage unavailable",
                ));
            }
            Ok(Some(stored_size)) => match batch.operation {
                crate::lfs::LfsOperation::Download => {
                    let href = format!(
                        "{base}/{encoded_owner}/{encoded_repo}/info/lfs/objects/{}",
                        spec.oid
                    );
                    responses.push(LfsBatchObject::success(
                        spec.oid,
                        stored_size,
                        Some(LfsActions {
                            download: Some(LfsAction::new(href)),
                            upload: None,
                        }),
                    ));
                }
                crate::lfs::LfsOperation::Upload => {
                    responses.push(LfsBatchObject::success(spec.oid, stored_size, None));
                }
            },
            Ok(None) => match batch.operation {
                crate::lfs::LfsOperation::Download => {
                    responses.push(LfsBatchObject::failure(
                        spec.oid,
                        spec.size_bytes,
                        404,
                        "Object does not exist",
                    ));
                }
                crate::lfs::LfsOperation::Upload => {
                    let href = format!(
                        "{base}/{encoded_owner}/{encoded_repo}/info/lfs/objects/{}",
                        spec.oid
                    );
                    responses.push(LfsBatchObject::success(
                        spec.oid,
                        spec.size_bytes,
                        Some(LfsActions {
                            download: None,
                            upload: Some(LfsAction::new(href)),
                        }),
                    ));
                }
            },
        }
    }
    json_response(HttpResponse::Ok(), &LfsBatchResponse::new(responses))
}

async fn handle_object<T: GitConfig>(
    req: &HttpRequest,
    state: &T,
    route: &GitRoute,
    oid: &str,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    let _principal = authorize(state, route, headers, GitAccess::Read).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    let store = state.lfs_store();
    if req.method() == Method::HEAD {
        match store.stat(&repo, oid).await {
            Ok(Some(size)) => Ok(object_head_response(size)),
            Ok(None) | Err(LfsStoreError::NotFound) => Err(GitHttpError::NotFound),
            Err(stat_error) => Err(store_error_to_http(stat_error)),
        }
    } else {
        match store.stat(&repo, oid).await {
            Ok(Some(_)) => {}
            Ok(None) | Err(LfsStoreError::NotFound) => return Err(GitHttpError::NotFound),
            Err(stat_error) => return Err(store_error_to_http(stat_error)),
        }
        match store.get(&repo, oid).await {
            Ok(Some(read)) => Ok(object_get_response(read.size, read.body)),
            Ok(None) | Err(LfsStoreError::NotFound) => Err(GitHttpError::NotFound),
            Err(get_error) => Err(store_error_to_http(get_error)),
        }
    }
}

async fn handle_object_put<T: GitConfig>(
    req: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
    oid: &str,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    require_exact_content_type(headers, LFS_OBJECT_MEDIA_TYPE)?;
    reject_content_encoding(headers)?;
    let declared = content_length(headers)?.ok_or(GitHttpError::LengthRequired)?;
    if declared > options.max_request_body_bytes {
        reject_oversized(payload, declared, options.max_request_body_bytes).await?;
        return Err(GitHttpError::PayloadTooLarge);
    }
    let _principal = authorize(state, route, headers, GitAccess::Write).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    let input = RequestBody::open(
        payload,
        false,
        BodyLimits {
            max_bytes: options.max_request_body_bytes,
            idle_timeout: options.body_idle_timeout,
        },
    );
    let store = state.lfs_store();
    match store
        .put(&repo, oid, declared, input.into_byte_stream())
        .await
    {
        Ok(size) => json_response(
            HttpResponse::Ok(),
            &LfsStoredObject {
                oid: oid.to_owned(),
                size,
            },
        ),
        Err(error) => Err(store_error_to_http(error)),
    }
}

async fn handle_lock_list<T: GitConfig>(
    req: &HttpRequest,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let query = parse_lock_list_query(req.uri().query(), options.lfs_lock_max_limit)?;
    let _principal = authorize(state, route, req.headers(), GitAccess::Read).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    let filter = LfsLockFilter {
        path: query.path,
        cursor: query.cursor,
        limit: query.limit.unwrap_or(options.lfs_lock_max_limit),
    };
    match state.lfs_store().list_locks(&repo, &filter).await {
        Ok(page) => json_response(HttpResponse::Ok(), &lock_collection(page)),
        Err(error) => Err(store_error_to_http(error)),
    }
}

async fn handle_lock_create<T: GitConfig>(
    req: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    require_media_type(headers, LFS_JSON_MEDIA_TYPE)?;
    reject_content_encoding(headers)?;
    let body = read_bounded_body(
        payload,
        headers,
        small_body_limit(options),
        options.body_idle_timeout,
    )
    .await?;
    let path = parse_lock_create_path(&body)?;
    let principal = authorize(state, route, headers, GitAccess::Write).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    match state
        .lfs_store()
        .create_lock(&repo, &principal, &path)
        .await
    {
        Ok(LfsLockCreate::Created(lock)) => json_response(
            HttpResponse::build(StatusCode::CREATED),
            &LfsLockResponseJson {
                lock: LfsLockJson::from(&lock),
            },
        ),
        Ok(LfsLockCreate::AlreadyOwned(lock)) => json_response(
            HttpResponse::Ok(),
            &LfsLockResponseJson {
                lock: LfsLockJson::from(&lock),
            },
        ),
        Ok(LfsLockCreate::Conflict(lock)) => json_response(
            HttpResponse::build(StatusCode::CONFLICT),
            &LfsLockConflictJson {
                lock: LfsLockJson::from(&lock),
                message: "lock already exists".to_owned(),
            },
        ),
        Err(error) => Err(store_error_to_http(error)),
    }
}

async fn handle_lock_verify<T: GitConfig>(
    req: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    require_media_type(headers, LFS_JSON_MEDIA_TYPE)?;
    reject_content_encoding(headers)?;
    let body = read_bounded_body(
        payload,
        headers,
        small_body_limit(options),
        options.body_idle_timeout,
    )
    .await?;
    let request = parse_lock_verify(&body, options.lfs_lock_max_limit)?;
    let principal = authorize(state, route, headers, GitAccess::Write).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    let filter = LfsLockFilter {
        path: None,
        cursor: request.cursor,
        limit: request.limit.unwrap_or(options.lfs_lock_max_limit),
    };
    match state.lfs_store().list_locks(&repo, &filter).await {
        Ok(page) => {
            let mut ours = Vec::new();
            let mut theirs = Vec::new();
            for lock in &page.locks {
                if lock.owner.id == principal.id {
                    ours.push(LfsLockJson::from(lock));
                } else {
                    theirs.push(LfsLockJson::from(lock));
                }
            }
            json_response(
                HttpResponse::Ok(),
                &LfsLockListJson {
                    ours,
                    theirs,
                    next_cursor: page.next_cursor,
                },
            )
        }
        Err(error) => Err(store_error_to_http(error)),
    }
}

async fn handle_lock_unlock<T: GitConfig>(
    req: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &crate::config::GitHttpOptions,
    id: &str,
) -> Result<HttpResponse, GitHttpError> {
    let headers = req.headers();
    reject_content_encoding(headers)?;
    let body = read_bounded_body(
        payload,
        headers,
        small_body_limit(options),
        options.body_idle_timeout,
    )
    .await?;
    let body_force = if body.iter().all(u8::is_ascii_whitespace) {
        false
    } else {
        require_media_type(headers, LFS_JSON_MEDIA_TYPE)?;
        parse_lock_unlock(&body)?
    };
    let force = body_force || route.unlock_query_force(req.uri().query());
    let principal = authorize(state, route, headers, GitAccess::Write).await?;
    let repo_path = resolve_repository(state, route).await?;
    let repo = lfs_repo(route, repo_path);
    match state.lfs_store().unlock(&repo, &principal, id, force).await {
        Ok(LfsUnlock::Deleted(lock)) => json_response(
            HttpResponse::Ok(),
            &LfsLockResponseJson {
                lock: LfsLockJson::from(&lock),
            },
        ),
        Ok(LfsUnlock::NotFound) => Err(GitHttpError::NotFound),
        Ok(LfsUnlock::Forbidden) => Err(GitHttpError::Forbidden),
        Err(error) => Err(store_error_to_http(error)),
    }
}

/// Dispatch all LFS endpoints, including pre-auth batch/lock body parsing.
pub(crate) async fn handle_lfs<T: GitConfig>(
    req: HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
) -> Result<HttpResponse, GitHttpError> {
    let options = state.options();
    if matches!(req.method(), &Method::GET | &Method::HEAD) && has_request_body(req.headers())? {
        return Err(GitHttpError::BadRequest);
    }
    match route.endpoint.clone() {
        GitEndpoint::LfsBatch => handle_batch(&req, payload, state, route, &options).await,
        GitEndpoint::LfsObject { oid } => {
            if req.method() == Method::PUT {
                handle_object_put(&req, payload, state, route, &options, &oid).await
            } else {
                handle_object(&req, state, route, &oid).await
            }
        }
        GitEndpoint::LfsLockList => handle_lock_list(&req, state, route, &options).await,
        GitEndpoint::LfsLockCreate => {
            handle_lock_create(&req, payload, state, route, &options).await
        }
        GitEndpoint::LfsLockVerify => {
            handle_lock_verify(&req, payload, state, route, &options).await
        }
        GitEndpoint::LfsLockUnlock { id } => {
            handle_lock_unlock(&req, payload, state, route, &options, &id).await
        }
        _ => Err(GitHttpError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_errors_map_to_protocol_statuses() {
        assert_eq!(
            store_error_to_http(LfsStoreError::OidMismatch {
                expected: "a".to_owned(),
                actual: "b".to_owned(),
            }),
            GitHttpError::UnprocessableEntity
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::SizeMismatch {
                expected: 1,
                actual: 2,
            }),
            GitHttpError::UnprocessableEntity
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::PayloadTooLarge { limit: 1 }),
            GitHttpError::PayloadTooLarge
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::NotFound),
            GitHttpError::NotFound
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::Io(InputError::TooLarge.to_io_error())),
            GitHttpError::PayloadTooLarge
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::Io(InputError::Timeout.to_io_error())),
            GitHttpError::BodyTimeout
        );
        assert_eq!(
            store_error_to_http(LfsStoreError::Io(InputError::Invalid.to_io_error())),
            GitHttpError::BadRequest
        );
    }
}
