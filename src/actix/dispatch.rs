use crate::actix::error::{
    content_length, error_response, has_request_body, parse_git_protocol, reject_oversized,
    require_exact_content_type, smart_content_encoding, GitHttpError,
};
use crate::actix::lfs_http::handle_lfs;
use crate::actix::route::{GitEndpoint, GitRoute, GitService};
use crate::actix::smart_http::{
    handle_info_refs, handle_receive_pack, handle_upload_pack, resolve_repository,
};
use crate::actix::static_files::serve_dumb;
use crate::auth::{
    GitAccess, GitAuthContext, GitAuthOutcome, GitAuthorizationContext, GitCredentials,
    GitPrincipal,
};
use crate::config::GitHttpOptions;
use crate::GitConfig;
use actix_web::http::header::HeaderMap;
use actix_web::http::Method;
use actix_web::web;
use actix_web::{HttpRequest, HttpResponse};
use tracing::error;

fn looks_like_lfs(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    parts.len() >= 5 && parts[3] == "info" && parts[4] == "lfs"
}

fn access_for_service(service: GitService) -> GitAccess {
    match service {
        GitService::UploadPack => GitAccess::Read,
        GitService::ReceivePack => GitAccess::Write,
    }
}

/// Parse credentials and invoke the configured authenticator.
pub(crate) async fn authorize<T: GitConfig>(
    state: &T,
    route: &GitRoute,
    headers: &HeaderMap,
    access: GitAccess,
) -> Result<GitPrincipal, GitHttpError> {
    let credentials = GitCredentials::parse_optional(headers)?;
    let context = GitAuthContext {
        route,
        access,
        credentials: credentials.as_ref(),
    };
    match state.authenticator().authenticate(&context).await {
        GitAuthOutcome::Allowed(principal) => {
            let authorization = GitAuthorizationContext {
                principal: &principal,
                route,
                access,
            };
            match state.authorizer().authorize(&authorization).await {
                GitAuthOutcome::Allowed(principal) => Ok(principal),
                GitAuthOutcome::Unauthenticated => Err(GitHttpError::Unauthorized),
                GitAuthOutcome::Forbidden => Err(GitHttpError::Forbidden),
            }
        }
        GitAuthOutcome::Unauthenticated => Err(GitHttpError::Unauthorized),
        GitAuthOutcome::Forbidden => Err(GitHttpError::Forbidden),
    }
}

async fn dispatch_smart_post<T: GitConfig>(
    request: &HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    service: GitService,
    options: &GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    let headers = request.headers();
    let expected_content_type = match service {
        GitService::UploadPack => "application/x-git-upload-pack-request",
        GitService::ReceivePack => "application/x-git-receive-pack-request",
    };
    require_exact_content_type(headers, expected_content_type)?;
    let gzip = smart_content_encoding(headers)?.unwrap_or(false);
    if let Some(declared) = content_length(headers)? {
        if declared > options.max_request_body_bytes {
            reject_oversized(payload, declared, options.max_request_body_bytes).await?;
            return Err(GitHttpError::PayloadTooLarge);
        }
    }
    let protocol = parse_git_protocol(headers)?;
    let principal = authorize(state, route, headers, access_for_service(service)).await?;
    let repo_path = resolve_repository(state, route).await?;
    match service {
        GitService::UploadPack => {
            handle_upload_pack(payload, repo_path, &protocol, gzip, options).await
        }
        GitService::ReceivePack => {
            handle_receive_pack(state, payload, repo_path, route, principal, &protocol, gzip).await
        }
    }
}

async fn dispatch_route<T: GitConfig>(
    request: HttpRequest,
    payload: web::Payload,
    state: &T,
    route: &GitRoute,
    options: &GitHttpOptions,
) -> Result<HttpResponse, GitHttpError> {
    if route.is_lfs() {
        return handle_lfs(request, payload, state, route).await;
    }

    let headers = request.headers();
    if (request.method() == Method::GET || request.method() == Method::HEAD)
        && has_request_body(headers)?
    {
        return Err(GitHttpError::BadRequest);
    }

    match &route.endpoint {
        GitEndpoint::InfoRefs { service } => {
            let protocol = parse_git_protocol(headers)?;
            let _principal = authorize(state, route, headers, access_for_service(*service)).await?;
            let repo_path = resolve_repository(state, route).await?;
            handle_info_refs(&repo_path, *service, &protocol, options).await
        }
        GitEndpoint::UploadPack => {
            dispatch_smart_post(
                &request,
                payload,
                state,
                route,
                GitService::UploadPack,
                options,
            )
            .await
        }
        GitEndpoint::ReceivePack => {
            dispatch_smart_post(
                &request,
                payload,
                state,
                route,
                GitService::ReceivePack,
                options,
            )
            .await
        }
        GitEndpoint::DumbHead
        | GitEndpoint::ObjectsInfo { .. }
        | GitEndpoint::ObjectsPack { .. } => {
            let _principal = authorize(state, route, headers, GitAccess::Read).await?;
            let repo_path = resolve_repository(state, route).await?;
            serve_dumb(&request, &repo_path, &route.endpoint).await
        }
        _ => Err(GitHttpError::NotFound),
    }
}

/// Unified Actix handler for smart HTTP, dumb HTTP, and LFS routes.
pub async fn git_http<T: GitConfig>(
    request: HttpRequest,
    payload: web::Payload,
    state: web::Data<T>,
) -> HttpResponse {
    let options = state.options();
    let lfs_hint = looks_like_lfs(request.uri().path());
    if let Err(validation_error) = options.validate() {
        error!(error = %validation_error, "invalid git HTTP options");
        return error_response(GitHttpError::Internal, lfs_hint, &options.auth_realm);
    }
    let route = match GitRoute::parse(
        request.method(),
        request.uri().path(),
        request.uri().query(),
    ) {
        Ok(route) => route,
        Err(error) => return error_response(error, lfs_hint, &options.auth_realm),
    };
    let lfs = route.is_lfs();
    let result = dispatch_route(request, payload, state.as_ref(), &route, &options).await;
    match result {
        Ok(response) => response,
        Err(error) => {
            if matches!(error, GitHttpError::Internal | GitHttpError::BadGateway) {
                error!(?error, "git HTTP request failed");
            }
            let lfs = lfs || lfs_hint;
            error_response(error, lfs, &options.auth_realm)
        }
    }
}
