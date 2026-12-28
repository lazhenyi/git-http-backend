use super::SshError;
use crate::actix::path::{validate_owner, validate_repo};
use crate::auth::GitAccess;

/// Git service invoked through an SSH exec request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GitOperation {
    UploadPack,
    ReceivePack,
    UploadArchive,
}

impl GitOperation {
    pub fn git_arg(self) -> &'static str {
        match self {
            Self::UploadPack => "upload-pack",
            Self::ReceivePack => "receive-pack",
            Self::UploadArchive => "upload-archive",
        }
    }

    pub fn service_name(self) -> &'static str {
        match self {
            Self::UploadPack => "git-upload-pack",
            Self::ReceivePack => "git-receive-pack",
            Self::UploadArchive => "git-upload-archive",
        }
    }

    pub fn access(self) -> GitAccess {
        match self {
            Self::ReceivePack => GitAccess::Write,
            Self::UploadPack | Self::UploadArchive => GitAccess::Read,
        }
    }
}

/// LFS operation requested by `git-lfs-authenticate`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LfsOperation {
    Download,
    Upload,
}

impl LfsOperation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Upload => "upload",
        }
    }

    pub fn access(self) -> GitAccess {
        match self {
            Self::Download => GitAccess::Read,
            Self::Upload => GitAccess::Write,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitCommand {
    pub operation: GitOperation,
    pub owner: String,
    /// Decoded repository segment, preserving a trailing `.git` when supplied.
    pub repository: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LfsAuthenticateCommand {
    pub owner: String,
    /// Decoded repository segment, preserving a trailing `.git` when supplied.
    pub repository: String,
    pub operation: LfsOperation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshCommand {
    Git(GitCommand),
    LfsAuthenticate(LfsAuthenticateCommand),
}

impl SshCommand {
    pub fn parse(data: &[u8]) -> Result<Self, SshError> {
        let text = command_text(data)?;
        let words = split_words(text)?;
        match words.first().map(String::as_str) {
            Some("git-lfs-authenticate") => {
                LfsAuthenticateCommand::from_words(&words).map(Self::LfsAuthenticate)
            }
            _ => GitCommand::from_words(&words).map(Self::Git),
        }
    }
}

impl GitCommand {
    fn from_words(words: &[String]) -> Result<Self, SshError> {
        let (service, path) = match words {
            [service, path] => (service.as_str(), path.as_str()),
            [git, service, path] if git == "git" => {
                let service = match service.as_str() {
                    "upload-pack" => "git-upload-pack",
                    "receive-pack" => "git-receive-pack",
                    "upload-archive" => "git-upload-archive",
                    _ => return Err(SshError::InvalidCommand),
                };
                (service, path.as_str())
            }
            _ => return Err(SshError::InvalidCommand),
        };
        let operation = match service {
            "git-upload-pack" => GitOperation::UploadPack,
            "git-receive-pack" => GitOperation::ReceivePack,
            "git-upload-archive" => GitOperation::UploadArchive,
            _ => return Err(SshError::InvalidCommand),
        };
        let (owner, repository) = parse_repository_path(path)?;
        Ok(Self {
            operation,
            owner,
            repository,
        })
    }
}

impl LfsAuthenticateCommand {
    fn from_words(words: &[String]) -> Result<Self, SshError> {
        let [command, path, operation] = words else {
            return Err(SshError::InvalidCommand);
        };
        if command != "git-lfs-authenticate" {
            return Err(SshError::InvalidCommand);
        }
        let operation = match operation.as_str() {
            "download" => LfsOperation::Download,
            "upload" => LfsOperation::Upload,
            _ => return Err(SshError::InvalidCommand),
        };
        let (owner, repository) = parse_repository_path(path)?;
        Ok(Self {
            owner,
            repository,
            operation,
        })
    }
}

fn command_text(data: &[u8]) -> Result<&str, SshError> {
    let text = std::str::from_utf8(data).map_err(|_| SshError::InvalidCommand)?;
    if text.is_empty() || text.chars().any(char::is_control) {
        return Err(SshError::InvalidCommand);
    }
    Ok(text)
}

fn parse_repository_path(path: &str) -> Result<(String, String), SshError> {
    let path = path.strip_prefix('/').unwrap_or(path);
    let (owner, repository) = path.split_once('/').ok_or(SshError::InvalidCommand)?;
    if repository.contains('/') {
        return Err(SshError::InvalidCommand);
    }
    let owner = validate_owner(owner).map_err(|_| SshError::InvalidCommand)?;
    let repository = validate_repo(repository).map_err(|_| SshError::InvalidCommand)?;
    Ok((owner, repository))
}

fn split_words(command: &str) -> Result<Vec<String>, SshError> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut started = false;
    for character in command.chars() {
        if escaped {
            word.push(character);
            escaped = false;
        } else if quote == Some('\'') {
            if character == '\'' {
                quote = None;
            } else {
                word.push(character);
            }
        } else if character == '\\' {
            escaped = true;
            started = true;
        } else if let Some(quote_character) = quote {
            if character == quote_character {
                quote = None;
            } else if matches!(character, '$' | '`') {
                return Err(SshError::InvalidCommand);
            } else {
                word.push(character);
            }
        } else if matches!(character, '\'' | '"') {
            quote = Some(character);
            started = true;
        } else if character.is_whitespace() {
            if started {
                words.push(std::mem::take(&mut word));
                started = false;
            }
        } else if matches!(
            character,
            ';' | '|' | '&' | '<' | '>' | '$' | '`' | '(' | ')'
        ) {
            return Err(SshError::InvalidCommand);
        } else {
            word.push(character);
            started = true;
        }
        if words.len() > 3 {
            return Err(SshError::InvalidCommand);
        }
    }
    if escaped || quote.is_some() {
        return Err(SshError::InvalidCommand);
    }
    if started {
        words.push(word);
    }
    if words.is_empty() || words.len() > 3 {
        return Err(SshError::InvalidCommand);
    }
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_and_lfs_commands_with_quoting_and_dot_git() {
        for text in [
            "git-upload-pack 'owner/repo.git'",
            "git upload-pack /owner/repo.git",
            "git-upload-pack \"owner/repo.git\"",
        ] {
            let parsed = SshCommand::parse(text.as_bytes()).unwrap();
            assert_eq!(
                parsed,
                SshCommand::Git(GitCommand {
                    operation: GitOperation::UploadPack,
                    owner: "owner".to_owned(),
                    repository: "repo.git".to_owned(),
                })
            );
        }
        let receive = SshCommand::parse(b"git-receive-pack 'owner/repo.git'").unwrap();
        assert!(matches!(
            receive,
            SshCommand::Git(GitCommand {
                operation: GitOperation::ReceivePack,
                ..
            })
        ));
        let archive = SshCommand::parse(b"git upload-archive owner/repo").unwrap();
        assert!(matches!(
            archive,
            SshCommand::Git(GitCommand {
                operation: GitOperation::UploadArchive,
                ..
            })
        ));
        let lfs = SshCommand::parse(b"git-lfs-authenticate owner/repo.git upload").unwrap();
        assert_eq!(
            lfs,
            SshCommand::LfsAuthenticate(LfsAuthenticateCommand {
                owner: "owner".to_owned(),
                repository: "repo.git".to_owned(),
                operation: LfsOperation::Upload,
            })
        );
    }

    #[test]
    fn rejects_shell_injection_traversal_and_bad_lfs_operations() {
        for text in [
            "sh -c id",
            "git-upload-pack --strict owner/repo",
            "git-upload-pack owner/repo;id",
            "git-upload-pack 'owner/../repo'",
            "git-upload-pack 'owner/..'",
            "git-upload-pack //owner/repo",
            "git-upload-pack 'owner/repo",
            "git-upload-pack \"owner/$(id)\"",
            "git-upload-pack owner/repo\n",
            "git-upload-pack 'owner/'",
            "git-lfs-authenticate owner/repo sync",
            "git-lfs-authenticate owner/repo",
            "git-lfs-authenticate owner/repo upload extra",
        ] {
            assert!(SshCommand::parse(text.as_bytes()).is_err(), "{text}");
        }
    }
}
