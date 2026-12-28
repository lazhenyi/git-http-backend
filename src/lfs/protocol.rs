use crate::actix::error::GitHttpError;
use crate::actix::path::percent_decode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Git LFS JSON media type.
pub const LFS_JSON_MEDIA_TYPE: &str = "application/vnd.git-lfs+json";
/// Git LFS object media type.
pub const LFS_OBJECT_MEDIA_TYPE: &str = "application/octet-stream";

const MAX_LOCK_PATH_BYTES: usize = 1024;
const MAX_LOCK_QUERY_BYTES: usize = 2048;
const MAX_LOCK_QUERY_VALUE_BYTES: usize = 1024;
const MAX_LOCK_CURSOR_BYTES: usize = 64;
const MAX_LOCK_CURSOR_OFFSET: u64 = 1_000_000_000;

/// LFS batch operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LfsOperation {
    /// Download objects.
    Download,
    /// Upload objects.
    Upload,
}

/// Validated batch object specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsObjectSpec {
    /// Object id.
    pub oid: String,
    /// Object size in bytes.
    pub size_bytes: u64,
}

/// Parsed LFS batch request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LfsBatchRequest {
    /// Batch operation.
    pub operation: LfsOperation,
    /// Objects in request order.
    pub objects: Vec<LfsObjectSpec>,
}

impl LfsBatchRequest {
    /// Parse and validate a batch JSON body.
    pub fn parse(body: &[u8], max_objects: usize) -> Result<Self, GitHttpError> {
        let raw: RawBatchRequest =
            serde_json::from_slice(body).map_err(|_| GitHttpError::BadRequest)?;
        let operation = match raw.operation.as_str() {
            "download" => LfsOperation::Download,
            "upload" => LfsOperation::Upload,
            _ => return Err(GitHttpError::UnprocessableEntity),
        };
        if raw
            .transfers
            .as_ref()
            .is_some_and(|transfers| !transfers.iter().any(|name| name == "basic"))
        {
            return Err(GitHttpError::UnprocessableEntity);
        }
        if raw
            .hash_algo
            .as_deref()
            .is_some_and(|name| name != "sha256")
        {
            return Err(GitHttpError::UnprocessableEntity);
        }
        if raw.r#ref.as_ref().is_some_and(|reference| {
            reference.name.len() > 1024 || reference.name.chars().any(char::is_control)
        }) {
            return Err(GitHttpError::BadRequest);
        }
        if raw.objects.is_empty() || raw.objects.len() > max_objects {
            return Err(GitHttpError::UnprocessableEntity);
        }
        let mut seen = HashSet::with_capacity(raw.objects.len());
        let mut objects = Vec::with_capacity(raw.objects.len());
        for object in raw.objects {
            if !valid_oid(&object.oid)
                || object.size > i64::MAX as u64
                || !seen.insert(object.oid.clone())
            {
                return Err(GitHttpError::UnprocessableEntity);
            }
            objects.push(LfsObjectSpec {
                oid: object.oid,
                size_bytes: object.size,
            });
        }
        Ok(Self { operation, objects })
    }
}

#[derive(Deserialize)]
struct RawBatchRequest {
    operation: String,
    #[serde(default)]
    transfers: Option<Vec<String>>,
    #[serde(default)]
    hash_algo: Option<String>,
    #[serde(default, rename = "ref")]
    r#ref: Option<RawReference>,
    objects: Vec<RawObject>,
}

#[derive(Deserialize)]
struct RawReference {
    #[serde(default)]
    name: String,
}

#[derive(Deserialize)]
struct RawObject {
    oid: String,
    size: u64,
}

/// LFS batch HTTP response.
#[derive(Debug, Clone, Serialize)]
pub struct LfsBatchResponse {
    /// Always `basic`.
    pub transfer: String,
    /// Always `sha256`.
    pub hash_algo: String,
    /// Per-object responses in request order.
    pub objects: Vec<LfsBatchObject>,
}

impl LfsBatchResponse {
    /// Build a `basic`/`sha256` response.
    pub fn new(objects: Vec<LfsBatchObject>) -> Self {
        Self {
            transfer: "basic".to_owned(),
            hash_algo: "sha256".to_owned(),
            objects,
        }
    }
}

/// Per-object batch response.
#[derive(Debug, Clone, Serialize)]
pub struct LfsBatchObject {
    /// Object id.
    pub oid: String,
    /// Object size.
    pub size: u64,
    /// Authentication marker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
    /// Available actions.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<LfsActions>,
    /// Per-object error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<LfsObjectError>,
}

impl LfsBatchObject {
    /// Successful object entry.
    pub fn success(oid: String, size: u64, actions: Option<LfsActions>) -> Self {
        Self {
            oid,
            size,
            authenticated: Some(true),
            actions,
            error: None,
        }
    }

    /// Failed object entry.
    pub fn failure(oid: String, size: u64, code: u16, message: impl Into<String>) -> Self {
        Self {
            oid,
            size,
            authenticated: None,
            actions: None,
            error: Some(LfsObjectError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Download/upload actions for one object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsActions {
    /// Download action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<LfsAction>,
    /// Upload action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<LfsAction>,
}

/// Action href and optional headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsAction {
    /// Absolute action URL.
    pub href: String,
    /// Optional headers; omitted when empty.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub header: BTreeMap<String, String>,
}

impl LfsAction {
    /// Create an action without additional headers.
    pub fn new(href: String) -> Self {
        Self {
            href,
            header: BTreeMap::new(),
        }
    }
}

/// Object error in a batch response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsObjectError {
    /// LFS object error code.
    pub code: u16,
    /// Human-readable message.
    pub message: String,
}

/// Upload completion JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsStoredObject {
    /// Verified object id.
    pub oid: String,
    /// Verified size.
    pub size: u64,
}

/// Lock owner JSON shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockOwnerJson {
    /// Owner display name.
    pub name: String,
}

/// Lock JSON shape returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockJson {
    /// Lock id.
    pub id: String,
    /// Locked path.
    pub path: String,
    /// Lock owner.
    pub owner: LfsLockOwnerJson,
    /// Lock timestamp.
    pub locked_at: String,
}

impl From<&crate::lfs::LfsLock> for LfsLockJson {
    fn from(lock: &crate::lfs::LfsLock) -> Self {
        Self {
            id: lock.id.clone(),
            path: lock.path.clone(),
            owner: LfsLockOwnerJson {
                name: lock.owner.name.clone(),
            },
            locked_at: lock.locked_at.clone(),
        }
    }
}

/// Single-lock response wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockResponseJson {
    /// Lock value.
    pub lock: LfsLockJson,
}

/// Conflict response with message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockConflictJson {
    /// Existing lock.
    pub lock: LfsLockJson,
    /// Conflict message.
    pub message: String,
}

/// Verify response split by owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockListJson {
    /// Locks owned by the caller.
    pub ours: Vec<LfsLockJson>,
    /// Locks owned by others.
    pub theirs: Vec<LfsLockJson>,
    /// Next page cursor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Lock list response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LfsLockCollectionJson {
    /// Locks in this page.
    pub locks: Vec<LfsLockJson>,
    /// Next page cursor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// Parsed GET locks query.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LfsLockListQuery {
    /// Exact path filter.
    pub path: Option<String>,
    /// Offset cursor.
    pub cursor: Option<String>,
    /// Normalized page limit.
    pub limit: Option<usize>,
}

/// Parsed verify lock body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LfsLockVerifyRequest {
    /// Offset cursor.
    pub cursor: Option<String>,
    /// Normalized page limit.
    pub limit: Option<usize>,
}

/// Check strict lowercase 64-character SHA-256 object id.
pub fn valid_oid(oid: &str) -> bool {
    oid.len() == 64
        && oid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

/// Percent-encode one URL path segment, preserving RFC 3986 unreserved bytes.
pub fn encode_segment(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            encoded.push(byte as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            encoded.push('%');
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    encoded
}

#[derive(Deserialize)]
struct RawLockCreate {
    path: String,
    #[serde(default, rename = "ref")]
    _reference: Option<RawLockRef>,
}

#[derive(Deserialize)]
struct RawLockVerify {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
    #[serde(default, rename = "ref")]
    _reference: Option<RawLockRef>,
}

#[derive(Deserialize)]
struct RawLockUnlock {
    #[serde(default)]
    force: bool,
    #[serde(default, rename = "ref")]
    _reference: Option<RawLockRef>,
}

#[derive(Deserialize)]
struct RawLockRef {
    #[serde(default)]
    _name: String,
}

/// Parse a lock creation body and normalize its path.
pub fn parse_lock_create_path(body: &[u8]) -> Result<String, GitHttpError> {
    let raw: RawLockCreate = serde_json::from_slice(body).map_err(|_| GitHttpError::BadRequest)?;
    normalize_lock_path(&raw.path)
}

/// Parse a lock verify body; whitespace-only bodies use defaults.
pub fn parse_lock_verify(
    body: &[u8],
    max_limit: usize,
) -> Result<LfsLockVerifyRequest, GitHttpError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(LfsLockVerifyRequest::default());
    }
    let raw: RawLockVerify = serde_json::from_slice(body).map_err(|_| GitHttpError::BadRequest)?;
    let cursor = raw.cursor.as_deref().map(parse_lock_cursor).transpose()?;
    let limit = raw
        .limit
        .map(|limit| limit.clamp(1, max_limit as u64) as usize);
    Ok(LfsLockVerifyRequest { cursor, limit })
}

/// Parse an unlock body into its force flag; whitespace-only bodies mean false.
pub fn parse_lock_unlock(body: &[u8]) -> Result<bool, GitHttpError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(false);
    }
    let raw: RawLockUnlock = serde_json::from_slice(body).map_err(|_| GitHttpError::BadRequest)?;
    Ok(raw.force)
}

/// Parse and validate GET locks query parameters.
pub fn parse_lock_list_query(
    query: Option<&str>,
    max_limit: usize,
) -> Result<LfsLockListQuery, GitHttpError> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(LfsLockListQuery::default());
    };
    if query.len() > MAX_LOCK_QUERY_BYTES {
        return Err(GitHttpError::BadRequest);
    }
    let mut parsed = LfsLockListQuery::default();
    let mut seen = HashSet::new();
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err(GitHttpError::BadRequest);
        };
        if value.len() > MAX_LOCK_QUERY_VALUE_BYTES
            || value.chars().any(char::is_control)
            || !seen.insert(key)
        {
            return Err(GitHttpError::BadRequest);
        }
        match key {
            "path" => {
                let decoded = decode_query_value(value)?;
                parsed.path = Some(normalize_lock_path(&decoded)?);
            }
            "cursor" => {
                let decoded = decode_query_value(value)?;
                parsed.cursor = Some(parse_lock_cursor(&decoded)?);
            }
            "limit" => {
                let decoded = decode_query_value(value)?;
                parsed.limit = Some(parse_limit_digits(&decoded, max_limit)?);
            }
            "refspec" => {
                let decoded = decode_query_value(value)?;
                validate_refspec(&decoded)?;
            }
            _ => return Err(GitHttpError::BadRequest),
        }
    }
    Ok(parsed)
}

fn decode_query_value(value: &str) -> Result<String, GitHttpError> {
    let decoded = percent_decode(value)?;
    String::from_utf8(decoded).map_err(|_| GitHttpError::BadRequest)
}

fn normalize_lock_path(raw: &str) -> Result<String, GitHttpError> {
    let path = raw.trim();
    if path.is_empty()
        || path.len() > MAX_LOCK_PATH_BYTES
        || path.starts_with('/')
        || path.split('/').any(|part| part == "..")
        || path.chars().any(|ch| ch.is_control() || ch == '\\')
    {
        return Err(GitHttpError::BadRequest);
    }
    Ok(path.to_owned())
}

fn parse_lock_cursor(value: &str) -> Result<String, GitHttpError> {
    if value.is_empty()
        || value.len() > MAX_LOCK_CURSOR_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(GitHttpError::BadRequest);
    }
    let offset = value.parse::<u64>().map_err(|_| GitHttpError::BadRequest)?;
    if offset > MAX_LOCK_CURSOR_OFFSET {
        return Err(GitHttpError::BadRequest);
    }
    Ok(value.to_owned())
}

fn parse_limit_digits(value: &str, max_limit: usize) -> Result<usize, GitHttpError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(GitHttpError::BadRequest);
    }
    let mut parsed = 0usize;
    for byte in value.bytes() {
        parsed = parsed
            .saturating_mul(10)
            .saturating_add(usize::from(byte - b'0'));
    }
    Ok(parsed.clamp(1, max_limit))
}

fn validate_refspec(refspec: &str) -> Result<(), GitHttpError> {
    if refspec.len() > MAX_LOCK_PATH_BYTES || refspec.chars().any(char::is_control) {
        return Err(GitHttpError::BadRequest);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::GitPrincipal;
    use crate::lfs::LfsLock;

    fn oid(ch: char) -> String {
        ch.to_string().repeat(64)
    }

    #[test]
    fn batch_parser_validates_protocol_fields() {
        let valid = format!(
            r#"{{"operation":"download","transfers":["basic"],"hash_algo":"sha256","ref":{{"name":"refs/heads/main"}},"objects":[{{"oid":"{}","size":12}}]}}"#,
            oid('a')
        );
        let parsed = LfsBatchRequest::parse(valid.as_bytes(), 10).unwrap();
        assert_eq!(parsed.operation, LfsOperation::Download);
        assert_eq!(parsed.objects.len(), 1);
        assert_eq!(parsed.objects[0].oid, oid('a'));
        assert_eq!(parsed.objects[0].size_bytes, 12);

        let upload = format!(
            r#"{{"operation":"upload","objects":[{{"oid":"{}","size":0}}]}}"#,
            oid('b')
        );
        assert_eq!(
            LfsBatchRequest::parse(upload.as_bytes(), 10)
                .unwrap()
                .operation,
            LfsOperation::Upload
        );

        assert_eq!(
            LfsBatchRequest::parse(b"not json", 10),
            Err(GitHttpError::BadRequest)
        );
        let unknown_operation = format!(
            r#"{{"operation":"delete","objects":[{{"oid":"{}","size":1}}]}}"#,
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(unknown_operation.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
        let no_basic = format!(
            r#"{{"operation":"download","transfers":["tus"],"objects":[{{"oid":"{}","size":1}}]}}"#,
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(no_basic.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
        let bad_hash = format!(
            r#"{{"operation":"download","hash_algo":"sha1","objects":[{{"oid":"{}","size":1}}]}}"#,
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(bad_hash.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
        let bad_ref = format!(
            r#"{{"operation":"download","ref":{{"name":"bad\nref"}},"objects":[{{"oid":"{}","size":1}}]}}"#,
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(bad_ref.as_bytes(), 10),
            Err(GitHttpError::BadRequest)
        );
        let long_ref = format!(
            r#"{{"operation":"download","ref":{{"name":"{}"}},"objects":[{{"oid":"{}","size":1}}]}}"#,
            "r".repeat(1025),
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(long_ref.as_bytes(), 10),
            Err(GitHttpError::BadRequest)
        );
        let empty_objects = r#"{"operation":"download","objects":[]}"#;
        assert_eq!(
            LfsBatchRequest::parse(empty_objects.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
        let too_many = format!(
            r#"{{"operation":"download","objects":[{{"oid":"{}","size":1}},{{"oid":"{}","size":2}}]}}"#,
            oid('a'),
            oid('b')
        );
        assert_eq!(
            LfsBatchRequest::parse(too_many.as_bytes(), 1),
            Err(GitHttpError::UnprocessableEntity)
        );
        let duplicate = format!(
            r#"{{"operation":"download","objects":[{{"oid":"{}","size":1}},{{"oid":"{}","size":2}}]}}"#,
            oid('a'),
            oid('a')
        );
        assert_eq!(
            LfsBatchRequest::parse(duplicate.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
        for bad_oid in [oid('A'), "a".repeat(63)] {
            let body =
                format!(r#"{{"operation":"download","objects":[{{"oid":"{bad_oid}","size":1}}]}}"#);
            assert_eq!(
                LfsBatchRequest::parse(body.as_bytes(), 10),
                Err(GitHttpError::UnprocessableEntity)
            );
        }
        let huge = format!(
            r#"{{"operation":"download","objects":[{{"oid":"{}","size":{}}}]}}"#,
            oid('a'),
            i64::MAX as u64 + 1
        );
        assert_eq!(
            LfsBatchRequest::parse(huge.as_bytes(), 10),
            Err(GitHttpError::UnprocessableEntity)
        );
    }

    #[test]
    fn batch_response_omits_absent_fields_and_keeps_order() {
        let mut response = LfsBatchResponse::new(Vec::new());
        response.objects.push(LfsBatchObject::success(
            oid('a'),
            12,
            Some(LfsActions {
                download: Some(LfsAction::new("http://example.com/objects/a".to_owned())),
                upload: None,
            }),
        ));
        response.objects.push(LfsBatchObject::failure(
            oid('b'),
            34,
            404,
            "Object does not exist",
        ));
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["transfer"], "basic");
        assert_eq!(json["hash_algo"], "sha256");
        assert_eq!(json["objects"][0]["oid"], oid('a'));
        assert_eq!(json["objects"][0]["authenticated"], true);
        assert_eq!(
            json["objects"][0]["actions"]["download"]["href"],
            "http://example.com/objects/a"
        );
        assert!(json["objects"][0]["actions"]["download"]
            .get("header")
            .is_none());
        assert!(json["objects"][0].get("error").is_none());
        assert!(json["objects"][1].get("actions").is_none());
        assert_eq!(json["objects"][1]["error"]["code"], 404);
        assert_eq!(
            json["objects"][1]["error"]["message"],
            "Object does not exist"
        );
    }

    #[test]
    fn encodes_segments_and_serializes_lock_json() {
        assert_eq!(encode_segment("a b/c?d"), "a%20b%2Fc%3Fd");
        assert_eq!(encode_segment("safe-._~09AZ"), "safe-._~09AZ");
        assert_eq!(encode_segment("é"), "%C3%A9");

        let lock = LfsLock {
            id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            path: "dir/file.bin".to_owned(),
            owner: GitPrincipal {
                id: "internal-id".to_owned(),
                name: "alice".to_owned(),
            },
            locked_at: "2026-12-28T08:00:00Z".to_owned(),
        };
        let json = serde_json::to_value(LfsLockJson::from(&lock)).unwrap();
        assert_eq!(json["id"], lock.id);
        assert_eq!(json["path"], "dir/file.bin");
        assert_eq!(json["owner"]["name"], "alice");
        assert!(json["owner"].get("id").is_none());
        assert_eq!(json["locked_at"], "2026-12-28T08:00:00Z");
    }

    #[test]
    fn lock_create_verify_unlock_parsers_enforce_bounds() {
        assert_eq!(
            parse_lock_create_path(br#"{"path":"  dir/file  "}"#).unwrap(),
            "dir/file"
        );
        for body in [
            br#"{"path":""}"#.as_slice(),
            br#"{"path":"/abs"}"#.as_slice(),
            br#"{"path":"a/../b"}"#.as_slice(),
            br#"{"path":"a\\b"}"#.as_slice(),
            br#"{"path":"a\nb"}"#.as_slice(),
            b"not json",
        ] {
            assert_eq!(
                parse_lock_create_path(body),
                Err(GitHttpError::BadRequest),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        let long_path = format!(r#"{{"path":"{}"}}"#, "a".repeat(1025));
        assert_eq!(
            parse_lock_create_path(long_path.as_bytes()),
            Err(GitHttpError::BadRequest)
        );

        assert_eq!(
            parse_lock_verify(b" \n", 10).unwrap(),
            LfsLockVerifyRequest::default()
        );
        let verify = parse_lock_verify(br#"{"cursor":"0","limit":0}"#, 10).unwrap();
        assert_eq!(verify.cursor.as_deref(), Some("0"));
        assert_eq!(verify.limit, Some(1));
        let verify = parse_lock_verify(br#"{"limit":500}"#, 10).unwrap();
        assert_eq!(verify.limit, Some(10));
        for body in [
            br#"{"cursor":""}"#.as_slice(),
            br#"{"cursor":"x"}"#.as_slice(),
            br#"{"limit":-1}"#.as_slice(),
            br#"{"limit":"x"}"#.as_slice(),
            b"not json",
        ] {
            assert_eq!(
                parse_lock_verify(body, 10),
                Err(GitHttpError::BadRequest),
                "{}",
                String::from_utf8_lossy(body)
            );
        }

        assert!(!parse_lock_unlock(b"  \r\n").unwrap());
        assert!(parse_lock_unlock(br#"{"force":true}"#).unwrap());
        assert!(!parse_lock_unlock(br#"{"force":false}"#).unwrap());
        assert_eq!(
            parse_lock_unlock(br#"{"force":"yes"}"#),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            parse_lock_unlock(b"not json"),
            Err(GitHttpError::BadRequest)
        );
    }

    #[test]
    fn lock_list_query_validation_and_clamping() {
        assert_eq!(
            parse_lock_list_query(None, 100).unwrap(),
            LfsLockListQuery::default()
        );
        assert_eq!(
            parse_lock_list_query(Some(""), 100).unwrap(),
            LfsLockListQuery::default()
        );
        let parsed = parse_lock_list_query(
            Some("path=dir%2Ffile&cursor=10&limit=500&refspec=refs/heads/main"),
            100,
        )
        .unwrap();
        assert_eq!(parsed.path.as_deref(), Some("dir/file"));
        assert_eq!(parsed.cursor.as_deref(), Some("10"));
        assert_eq!(parsed.limit, Some(100));
        assert_eq!(
            parse_lock_list_query(Some("limit=0"), 100).unwrap().limit,
            Some(1)
        );

        for query in [
            "foo=bar",
            "limit",
            "limit=",
            "cursor=",
            "limit=1&limit=2",
            "path=%2e%2e%2fsecret",
            "path=a%5Cb",
            "path=",
            "cursor=1000000001",
            "limit=abc",
            "path=%GG",
        ] {
            assert_eq!(
                parse_lock_list_query(Some(query), 100),
                Err(GitHttpError::BadRequest),
                "{query}"
            );
        }
        let long_value = format!("path={}", "a".repeat(1025));
        assert_eq!(
            parse_lock_list_query(Some(&long_value), 100),
            Err(GitHttpError::BadRequest)
        );
        let long_query = format!("path={}&x={}", "a".repeat(1000), "b".repeat(1100));
        assert_eq!(
            parse_lock_list_query(Some(&long_query), 100),
            Err(GitHttpError::BadRequest)
        );
    }
}
