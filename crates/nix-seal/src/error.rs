//! The one error type: what happened, and what to do about it.

use std::fmt;

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// A message for the user. It never contains a secret value.
#[derive(Debug)]
pub(crate) struct Error {
    what: String,
    next: Option<String>,
}

impl Error {
    pub(crate) fn new(what: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            next: None,
        }
    }

    /// Say what to do next: a command, or a sentence that contains one.
    pub(crate) fn next(self, next: impl Into<String>) -> Self {
        Self {
            next: Some(next.into()),
            ..self
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what)?;
        match &self.next {
            Some(next) => write!(f, "\nNext: {next}"),
            None => Ok(()),
        }
    }
}

impl From<seal_core::Error> for Error {
    fn from(error: seal_core::Error) -> Self {
        Self::new(error.to_string())
    }
}

impl From<seal_fs::Error> for Error {
    fn from(error: seal_fs::Error) -> Self {
        Self::new(error.to_string())
    }
}

/// Adds the subject to an error of a library.
pub(crate) trait Context<T> {
    fn about(self, subject: impl fmt::Display) -> Result<T>;
}

impl<T, E: fmt::Display> Context<T> for std::result::Result<T, E> {
    fn about(self, subject: impl fmt::Display) -> Result<T> {
        self.map_err(|error| Error::new(format!("{subject}: {error}")))
    }
}
