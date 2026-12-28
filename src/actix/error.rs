use actix_web::http::header::{self, HeaderMap, HeaderValue};
use actix_web::http::StatusCode;
use actix_web::web;
use actix_web::{HttpResponse, ResponseError};
use futures_util::StreamExt;
use std::time::Duration;

/// Stable error categories returned by the Git HTTP backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHttpError {
    /// 400
    BadRequest,
    /// 401
    Unauthorized,
    /// 403
    Forbidden,
    /// 404
    NotFound,
    /// 405 with an `Allow` value
    MethodNotAllowed(&'static str),
    /// 403 for an unknown smart HTTP service
    UnsupportedService,
    /// 415
    UnsupportedMediaType,
    /// 411
    LengthRequired,
    /// 422
    UnprocessableEntity,
    /// 413
    PayloadTooLarge,
    /// 408
    BodyTimeout,
    /// 504
    RequestTimeout,
    /// 503
    PushBusy,
    /// 502
    BadGateway,
    /// 500
    Internal,
}

impl GitHttpError {
    /// HTTP status code for this error.
    pub fn status(self) -> StatusCode {
        match self {
            Self::BadRequest => StatusCode::BAD_REQUEST,
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden | Self::UnsupportedService => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed(_) => StatusCode::METHOD_NOT_ALLOWED,
            Self::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::LengthRequired => StatusCode::LENGTH_REQUIRED,
            Self::UnprocessableEntity => StatusCode::UNPROCESSABLE_ENTITY,
            Self::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BodyTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::RequestTimeout => StatusCode::GATEWAY_TIMEOUT,
            Self::PushBusy => StatusCode::SERVICE_UNAVAILABLE,
            Self::BadGateway => StatusCode::BAD_GATEWAY,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Stable client-facing message without internal details.
    pub fn message(self) -> &'static str {
        match self {
            Self::BadRequest => "Bad Request",
            Self::Unauthorized => "Unauthorized",
            Self::Forbidden => "Forbidden",
            Self::NotFound => "Not Found",
            Self::MethodNotAllowed(_) => "Method Not Allowed",
            Self::UnsupportedService => "Unsupported service",
            Self::UnsupportedMediaType => "Unsupported Media Type",
            Self::LengthRequired => "Length Required",
            Self::UnprocessableEntity => "Unprocessable Entity",
            Self::PayloadTooLarge => "Payload Too Large",
            Self::BodyTimeout => "Request Timeout",
            Self::RequestTimeout => "Gateway Timeout",
            Self::PushBusy => "Service Unavailable",
            Self::BadGateway => "Bad Gateway",
            Self::Internal => "Internal Server Error",
        }
    }
}

impl std::fmt::Display for GitHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for GitHttpError {}

impl ResponseError for GitHttpError {
    fn status_code(&self) -> StatusCode {
        self.status()
    }

    fn error_response(&self) -> HttpResponse {
        error_response(*self, false, "git-http-backend")
    }
}

/// Build a uniform error response for git/dumb/LFS routes.
pub fn error_response(error: GitHttpError, lfs: bool, auth_realm: &str) -> HttpResponse {
    let status = error.status();
    let mut builder = HttpResponse::build(status);
    builder.insert_header((header::CACHE_CONTROL, "no-store"));
    builder.insert_header((header::X_CONTENT_TYPE_OPTIONS, "nosniff"));
    if matches!(error, GitHttpError::Unauthorized) {
        if let Ok(value) =
            HeaderValue::from_str(&format!("Basic realm=\"{auth_realm}\", charset=\"UTF-8\""))
        {
            builder.insert_header((header::WWW_AUTHENTICATE, value));
        }
    }
    if let GitHttpError::MethodNotAllowed(allow) = error {
        builder.insert_header((header::ALLOW, allow));
    }
    if matches!(error, GitHttpError::PushBusy) {
        builder.insert_header((header::RETRY_AFTER, "1"));
    }
    if lfs {
        let body = serde_json::json!({ "message": error.message() }).to_string();
        builder
            .content_type("application/vnd.git-lfs+json; charset=utf-8")
            .body(body)
    } else {
        builder
            .content_type("text/plain; charset=utf-8")
            .body(error.message())
    }
}

/// Read a header that must occur at most once and be valid UTF-8.
pub fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> Result<Option<&'a str>, GitHttpError> {
    let mut values = headers.get_all(name);
    let value = values.next();
    if values.next().is_some() {
        return Err(GitHttpError::BadRequest);
    }
    value
        .map(|value| value.to_str().map_err(|_| GitHttpError::BadRequest))
        .transpose()
}

/// Parse a strict decimal `Content-Length` header.
pub fn content_length(headers: &HeaderMap) -> Result<Option<u64>, GitHttpError> {
    let Some(value) = single_header(headers, header::CONTENT_LENGTH.as_str())? else {
        return Ok(None);
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GitHttpError::BadRequest);
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| GitHttpError::BadRequest)
}

/// Whether a request advertises a non-empty body.
pub fn has_request_body(headers: &HeaderMap) -> Result<bool, GitHttpError> {
    Ok(content_length(headers)?.is_some_and(|length| length > 0)
        || headers.contains_key(header::TRANSFER_ENCODING))
}

/// Require a media type, ignoring optional parameters and case.
pub fn require_media_type(headers: &HeaderMap, expected: &'static str) -> Result<(), GitHttpError> {
    let value = single_header(headers, header::CONTENT_TYPE.as_str())?
        .ok_or(GitHttpError::UnsupportedMediaType)?;
    let actual = value.split(';').next().unwrap_or_default().trim();
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(GitHttpError::UnsupportedMediaType)
    }
}

/// Smart HTTP Content-Type check: trim and compare exactly.
pub fn require_exact_content_type(headers: &HeaderMap, expected: &str) -> Result<(), GitHttpError> {
    let value = single_header(headers, header::CONTENT_TYPE.as_str())?
        .ok_or(GitHttpError::UnsupportedMediaType)?;
    if value.trim() == expected {
        Ok(())
    } else {
        Err(GitHttpError::UnsupportedMediaType)
    }
}

/// Reject any `Content-Encoding` other than absent or `identity`.
pub fn reject_content_encoding(headers: &HeaderMap) -> Result<(), GitHttpError> {
    match single_header(headers, header::CONTENT_ENCODING.as_str())? {
        None => Ok(()),
        Some(value) if value.trim().eq_ignore_ascii_case("identity") => Ok(()),
        _ => Err(GitHttpError::UnsupportedMediaType),
    }
}

/// Return allowed smart HTTP request encodings.
pub fn smart_content_encoding(headers: &HeaderMap) -> Result<Option<bool>, GitHttpError> {
    match single_header(headers, header::CONTENT_ENCODING.as_str())? {
        None => Ok(None),
        Some(value) if value.trim().eq_ignore_ascii_case("identity") => Ok(None),
        Some(value) if value.trim().eq_ignore_ascii_case("gzip") => Ok(Some(true)),
        _ => Err(GitHttpError::UnsupportedMediaType),
    }
}

/// Parsed `Git-Protocol` header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GitProtocol {
    /// Validated raw header value when present.
    pub raw: Option<String>,
    /// Requested protocol version when specified.
    pub version: Option<u8>,
}

/// Parse and validate `Git-Protocol`.
pub fn parse_git_protocol(headers: &HeaderMap) -> Result<GitProtocol, GitHttpError> {
    let Some(value) = single_header(headers, "git-protocol")? else {
        return Ok(GitProtocol::default());
    };
    if value.len() > 256 || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(GitHttpError::BadRequest);
    }
    let mut version = None;
    for parameter in value.split(':') {
        if let Some(number) = parameter.strip_prefix("version=") {
            if version.is_some() || !matches!(number, "0" | "1" | "2") {
                return Err(GitHttpError::BadRequest);
            }
            version = Some(number.as_bytes()[0] - b'0');
        }
    }
    Ok(GitProtocol {
        raw: Some(value.to_owned()),
        version,
    })
}

/// Reject an oversized declared body while briefly draining small over-limit bodies.
pub async fn reject_oversized(
    mut payload: web::Payload,
    declared: u64,
    limit: u64,
) -> Result<(), GitHttpError> {
    if declared <= limit {
        return Ok(());
    }
    let drain_budget: usize = 64 * 1024;
    let mut drained = 0usize;
    while drained < drain_budget {
        match tokio::time::timeout(Duration::from_millis(200), payload.next()).await {
            Ok(Some(Ok(chunk))) => {
                if drained + chunk.len() > drain_budget {
                    break;
                }
                drained += chunk.len();
            }
            _ => break,
        }
    }
    Err(GitHttpError::PayloadTooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::HeaderName;
    use actix_web::ResponseError;

    #[test]
    fn header_helpers_enforce_single_values_and_media_types() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_header(&headers, "x-test"), Ok(None));
        headers.insert(
            HeaderName::from_static("x-test"),
            HeaderValue::from_static("a"),
        );
        assert_eq!(single_header(&headers, "x-test"), Ok(Some("a")));
        headers.append(
            HeaderName::from_static("x-test"),
            HeaderValue::from_static("b"),
        );
        assert_eq!(
            single_header(&headers, "x-test"),
            Err(GitHttpError::BadRequest)
        );

        let mut length_headers = HeaderMap::new();
        assert_eq!(content_length(&length_headers), Ok(None));
        length_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        assert_eq!(content_length(&length_headers), Ok(Some(42)));
        assert!(has_request_body(&length_headers).unwrap());
        length_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert!(!has_request_body(&length_headers).unwrap());
        length_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("5"));
        assert!(has_request_body(&length_headers).unwrap());
        length_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("-1"));
        assert_eq!(
            content_length(&length_headers),
            Err(GitHttpError::BadRequest)
        );
        length_headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("+1"));
        assert_eq!(
            content_length(&length_headers),
            Err(GitHttpError::BadRequest)
        );

        let mut transfer_headers = HeaderMap::new();
        transfer_headers.insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert!(has_request_body(&transfer_headers).unwrap());

        let mut media = HeaderMap::new();
        media.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(" application/x-git-upload-pack-request "),
        );
        assert_eq!(
            require_exact_content_type(&media, "application/x-git-upload-pack-request"),
            Ok(())
        );
        assert_eq!(
            require_exact_content_type(&media, "application/x-git-receive-pack-request"),
            Err(GitHttpError::UnsupportedMediaType)
        );
        media.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.git-lfs+json; charset=utf-8"),
        );
        assert_eq!(
            require_media_type(&media, "application/vnd.git-lfs+json"),
            Ok(())
        );
        assert_eq!(
            require_media_type(&media, "application/json"),
            Err(GitHttpError::UnsupportedMediaType)
        );
    }

    #[test]
    fn parses_git_protocol_and_encodings() {
        let mut headers = HeaderMap::new();
        assert_eq!(parse_git_protocol(&headers).unwrap().version, None);
        headers.insert(
            HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2:agent=test"),
        );
        let protocol = parse_git_protocol(&headers).unwrap();
        assert_eq!(protocol.version, Some(2));
        assert_eq!(protocol.raw.as_deref(), Some("version=2:agent=test"));
        headers.insert(
            HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=2:version=1"),
        );
        assert_eq!(parse_git_protocol(&headers), Err(GitHttpError::BadRequest));
        headers.insert(
            HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=3"),
        );
        assert_eq!(parse_git_protocol(&headers), Err(GitHttpError::BadRequest));
        headers.insert(
            HeaderName::from_static("git-protocol"),
            HeaderValue::from_str(&"x".repeat(257)).unwrap(),
        );
        assert_eq!(parse_git_protocol(&headers), Err(GitHttpError::BadRequest));
        headers.insert(
            HeaderName::from_static("git-protocol"),
            HeaderValue::from_static("version=1 version=2"),
        );
        assert_eq!(parse_git_protocol(&headers), Err(GitHttpError::BadRequest));

        let mut encoding = HeaderMap::new();
        assert_eq!(reject_content_encoding(&encoding), Ok(()));
        encoding.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        assert_eq!(reject_content_encoding(&encoding), Ok(()));
        assert_eq!(smart_content_encoding(&encoding), Ok(None));
        encoding.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(smart_content_encoding(&encoding), Ok(Some(true)));
        assert_eq!(
            reject_content_encoding(&encoding),
            Err(GitHttpError::UnsupportedMediaType)
        );
        encoding.insert(header::CONTENT_ENCODING, HeaderValue::from_static("br"));
        assert_eq!(
            smart_content_encoding(&encoding),
            Err(GitHttpError::UnsupportedMediaType)
        );
    }

    #[actix_web::test]
    async fn error_responses_have_stable_headers_and_bodies() {
        let response = error_response(GitHttpError::Unauthorized, false, "realm");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            &HeaderValue::from_static("Basic realm=\"realm\", charset=\"UTF-8\"")
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            &HeaderValue::from_static("no-store")
        );
        assert_eq!(
            response.headers().get("x-content-type-options").unwrap(),
            &HeaderValue::from_static("nosniff")
        );
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap();
        assert_eq!(&body[..], b"Unauthorized");

        let response = error_response(GitHttpError::MethodNotAllowed("GET, HEAD"), false, "realm");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response.headers().get(header::ALLOW).unwrap(),
            &HeaderValue::from_static("GET, HEAD")
        );

        let response = error_response(GitHttpError::PushBusy, false, "realm");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get(header::RETRY_AFTER).unwrap(),
            &HeaderValue::from_static("1")
        );

        let response = error_response(GitHttpError::Forbidden, true, "realm");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            &HeaderValue::from_static("application/vnd.git-lfs+json; charset=utf-8")
        );
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["message"], "Forbidden");

        let response = error_response(GitHttpError::UnsupportedService, false, "realm");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            GitHttpError::UnsupportedService.status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            GitHttpError::BodyTimeout.status_code(),
            StatusCode::REQUEST_TIMEOUT
        );
        assert_eq!(
            GitHttpError::RequestTimeout.status_code(),
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(
            GitHttpError::BadGateway.status_code(),
            StatusCode::BAD_GATEWAY
        );
    }
}
