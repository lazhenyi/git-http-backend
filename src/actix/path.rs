use crate::actix::error::GitHttpError;

/// Percent-decode one path segment once and reject path or control smuggling.
pub fn decode_segment(segment: &str) -> Result<String, GitHttpError> {
    let bytes = percent_decode(segment)?;
    let text = String::from_utf8(bytes).map_err(|_| GitHttpError::BadRequest)?;
    if text.is_empty()
        || matches!(text.as_str(), "." | "..")
        || text
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\') || ch == '\0')
    {
        return Err(GitHttpError::BadRequest);
    }
    Ok(text)
}

/// Minimal strict percent-decoding; invalid or truncated escapes are rejected.
pub fn percent_decode(value: &str) -> Result<Vec<u8>, GitHttpError> {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(GitHttpError::BadRequest);
            }
            let high = hex(bytes[index + 1]).ok_or(GitHttpError::BadRequest)?;
            let low = hex(bytes[index + 2]).ok_or(GitHttpError::BadRequest)?;
            output.push((high << 4) | low);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    Ok(output)
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Validate an owner name against the strict Git transport rules.
pub fn validate_owner(owner: &str) -> Result<String, GitHttpError> {
    if owner.trim().is_empty()
        || owner.len() > 32
        || !owner
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(GitHttpError::BadRequest);
    }
    Ok(owner.to_owned())
}

/// Validate a repository segment, stripping `.git` only for validation.
pub fn validate_repo(repository: &str) -> Result<String, GitHttpError> {
    let checked = repository.strip_suffix(".git").unwrap_or(repository);
    if checked.trim().is_empty()
        || checked.len() > 255
        || matches!(checked, "." | "..")
        || checked
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(GitHttpError::BadRequest);
    }
    Ok(repository.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decodes_exactly_once_and_rejects_bad_escapes() {
        assert_eq!(decode_segment("repo%2Egit").unwrap(), "repo.git");
        assert_eq!(percent_decode("a%20b").unwrap(), b"a b");
        for bad in [
            "%", "%2", "%GG", "a%zz", "%2e%2e", "%2F", "%5C", "%00", "%0a",
        ] {
            assert_eq!(decode_segment(bad), Err(GitHttpError::BadRequest), "{bad}");
        }
        for bad in ["", ".", ".."] {
            assert_eq!(
                decode_segment(bad),
                Err(GitHttpError::BadRequest),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn validates_owner_and_repository_segments() {
        assert_eq!(validate_owner("owner_1-a").unwrap(), "owner_1-a");
        assert_eq!(validate_owner(" owner "), Err(GitHttpError::BadRequest));
        assert_eq!(
            validate_owner(&"a".repeat(33)),
            Err(GitHttpError::BadRequest)
        );
        for bad in ["", "  ", "a.b", "a/b", "a\\b", "owner name"] {
            assert_eq!(
                validate_owner(bad),
                Err(GitHttpError::BadRequest),
                "{bad:?}"
            );
        }

        assert_eq!(validate_repo("repo.git").unwrap(), "repo.git");
        assert_eq!(validate_repo("repo").unwrap(), "repo");
        assert_eq!(validate_repo(".git"), Err(GitHttpError::BadRequest));
        assert_eq!(validate_repo(".."), Err(GitHttpError::BadRequest));
        assert_eq!(validate_repo("a/b"), Err(GitHttpError::BadRequest));
        assert_eq!(validate_repo("a\\b"), Err(GitHttpError::BadRequest));
        assert_eq!(validate_repo("a\u{7f}"), Err(GitHttpError::BadRequest));
        assert_eq!(validate_repo(&"a".repeat(255)), Ok("a".repeat(255)));
        assert_eq!(
            validate_repo(&"a".repeat(256)),
            Err(GitHttpError::BadRequest)
        );
        assert_eq!(
            validate_repo(&format!("{}.git", "a".repeat(256))),
            Err(GitHttpError::BadRequest)
        );
    }
}
