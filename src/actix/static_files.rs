use crate::actix::error::GitHttpError;
use crate::actix::route::GitEndpoint;
use actix_files::NamedFile;
use actix_web::http::header::{
    HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_TYPE, EXPIRES, PRAGMA,
};
use actix_web::HttpRequest;
use actix_web::HttpResponse;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
enum StaticKind {
    Text,
    Pack,
    Index,
}

fn static_content_type(kind: StaticKind) -> &'static str {
    match kind {
        StaticKind::Text => "text/plain; charset=utf-8",
        StaticKind::Pack => "application/x-git-packed-objects",
        StaticKind::Index => "application/x-git-packed-objects-toc",
    }
}

/// Serve a validated dumb HTTP repository file.
pub(crate) async fn serve_dumb(
    request: &HttpRequest,
    repo_path: &Path,
    endpoint: &GitEndpoint,
) -> Result<HttpResponse, GitHttpError> {
    let (candidate, kind): (PathBuf, StaticKind) = match endpoint {
        GitEndpoint::DumbHead => (repo_path.join("HEAD"), StaticKind::Text),
        GitEndpoint::ObjectsInfo { rest } if !rest.is_empty() => {
            let mut path = repo_path.join("objects").join("info");
            for segment in rest {
                path.push(segment);
            }
            (path, StaticKind::Text)
        }
        GitEndpoint::ObjectsPack { file } => {
            let kind = if file.ends_with(".idx") {
                StaticKind::Index
            } else {
                StaticKind::Pack
            };
            (repo_path.join("objects").join("pack").join(file), kind)
        }
        _ => return Err(GitHttpError::NotFound),
    };

    let canonical_repo = tokio::fs::canonicalize(repo_path)
        .await
        .map_err(|_| GitHttpError::NotFound)?;
    let canonical_target = tokio::fs::canonicalize(&candidate)
        .await
        .map_err(|_| GitHttpError::NotFound)?;
    if !canonical_target.starts_with(&canonical_repo) {
        return Err(GitHttpError::NotFound);
    }
    let metadata = tokio::fs::metadata(&canonical_target)
        .await
        .map_err(|_| GitHttpError::NotFound)?;
    if !metadata.is_file() {
        return Err(GitHttpError::NotFound);
    }

    let named = NamedFile::open_async(&canonical_target)
        .await
        .map_err(|_| GitHttpError::NotFound)?
        .use_last_modified(true)
        .disable_content_disposition();
    let mut response = named.into_response(request);
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(static_content_type(kind)),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    match kind {
        StaticKind::Text => {
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("no-cache, no-store, max-age=0, must-revalidate"),
            );
            headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
            headers.insert(
                EXPIRES,
                HeaderValue::from_static("Fri, 01 Jan 1980 00:00:00 GMT"),
            );
        }
        StaticKind::Pack | StaticKind::Index => {
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
        }
    }
    Ok(response)
}
