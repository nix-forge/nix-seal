//! What can go wrong with a file. A message never holds file content.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

/// Why a file operation was refused.
#[derive(Debug)]
pub enum Error {
    /// The operating system reported a failure.
    Io {
        /// What was attempted, as a verb: "open", "write".
        operation: &'static str,
        /// The file or directory.
        path: PathBuf,
        /// The report of the operating system.
        source: io::Error,
    },
    /// A symbolic link stands where a file is expected.
    Symlink(PathBuf),
    /// A directory, device, pipe or socket stands where a file is expected.
    NotAFile(PathBuf),
    /// Something else, maybe a symbolic link, stands where a directory is
    /// expected.
    NotADirectory(PathBuf),
    /// The file is larger than the caller allows.
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit in bytes.
        max: usize,
    },
    /// The path is not absolute, or contains `..`.
    NotAbsolute(PathBuf),
    /// Neither root nor the running user owns the file or directory.
    ForeignOwner {
        /// The file or directory.
        path: PathBuf,
        /// Its numeric owner.
        owner: u32,
    },
    /// Another user can read or write a file that must be private.
    Exposed {
        /// The file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// Another user can write to the directory.
    WritableByOthers {
        /// The directory.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// A private file has a second name somewhere.
    Linked(PathBuf),
    /// The file exists and must not be replaced.
    Exists(PathBuf),
    /// No random name could be made for a temporary file.
    Random(seal_core::Error),
}

impl Error {
    /// Whether the file or a directory above it is missing.
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == io::ErrorKind::NotFound)
    }

    /// For `map_err`: attaches the operation and path to a system error.
    pub(crate) fn io<E: Into<io::Error>>(
        operation: &'static str,
        path: &Path,
    ) -> impl FnOnce(E) -> Self {
        move |source| Self::Io {
            operation,
            path: path.to_owned(),
            source: source.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io {
                operation,
                path,
                source,
            } => write!(f, "cannot {operation} {}: {source}", path.display()),
            Self::Symlink(path) => {
                write!(
                    f,
                    "{} is a symbolic link; refusing to follow it",
                    path.display()
                )
            }
            Self::NotAFile(path) => write!(f, "{} is not a regular file", path.display()),
            Self::NotADirectory(path) => {
                write!(
                    f,
                    "{} is not a directory; symbolic links are refused",
                    path.display()
                )
            }
            Self::TooLarge { path, max } => {
                write!(f, "{} is larger than {max} bytes", path.display())
            }
            Self::NotAbsolute(path) => {
                write!(f, "{} is not an absolute path without '..'", path.display())
            }
            Self::ForeignOwner { path, owner } => write!(
                f,
                "{} belongs to user {owner}, not to root or the running user",
                path.display()
            ),
            Self::Exposed { path, mode } => write!(
                f,
                "other users can access {} (mode {mode:04o}); run chmod go= on it",
                path.display()
            ),
            Self::WritableByOthers { path, mode } => write!(
                f,
                "other users can write to the directory {} (mode {mode:04o})",
                path.display()
            ),
            Self::Linked(path) => write!(
                f,
                "{} has a second name (hard link); a private file must have one",
                path.display()
            ),
            Self::Exists(path) => write!(f, "{} exists already", path.display()),
            Self::Random(error) => write!(f, "cannot make a temporary file name: {error}"),
        }
    }
}

/// The message holds the cause already, so there is no `source`.
impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io;
    use std::path::{Path, PathBuf};

    use super::Error;

    #[test]
    fn messages_are_distinct_and_name_the_path() {
        let path = || PathBuf::from("/the/path");
        let io = |operation, code| Error::Io {
            operation,
            path: path(),
            source: io::Error::from_raw_os_error(code),
        };
        let errors = [
            io("open", 13),
            io("write", 13),
            io("open", 5),
            Error::Symlink(path()),
            Error::NotAFile(path()),
            Error::NotADirectory(path()),
            Error::TooLarge {
                path: path(),
                max: 7,
            },
            Error::NotAbsolute(path()),
            Error::ForeignOwner {
                path: path(),
                owner: 7,
            },
            Error::Exposed {
                path: path(),
                mode: 0o644,
            },
            Error::WritableByOthers {
                path: path(),
                mode: 0o777,
            },
            Error::Linked(path()),
            Error::Exists(path()),
        ];
        let texts: BTreeSet<String> = errors.iter().map(Error::to_string).collect();
        assert_eq!(texts.len(), errors.len());
        assert!(texts.iter().all(|text| text.contains("/the/path")));
        assert!(
            Error::Random(seal_core::Error::Crypto)
                .to_string()
                .contains("temporary")
        );
        let missing = Error::io("open", Path::new("x"))(io::Error::from(io::ErrorKind::NotFound));
        assert!(missing.is_not_found());
        assert!(errors.iter().all(|error| !error.is_not_found()));
    }
}
