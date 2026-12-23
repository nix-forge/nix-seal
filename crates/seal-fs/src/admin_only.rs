//! File operations that only the admin CLI uses. Nothing here runs as root on a
//! target, so an audit of `nix-seal-activate` can skip this file.

use std::path::Path;

use rustix::fs::{AtFlags, CWD};
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::file::{read_bounded, write_with};

/// Like [`read_bounded`], but a missing file gives `None`.
///
/// # Errors
/// The same as [`read_bounded`], except for a missing file.
pub fn read_optional(path: &Path, max: usize) -> Result<Option<Vec<u8>>> {
    match read_bounded(path, max) {
        Err(error) if error.is_not_found() => Ok(None),
        result => result.map(Some),
    }
}

/// Create or replace a file. After a crash it has the old or the new content,
/// complete. A symbolic link is replaced, not followed.
///
/// # Errors
/// Reports a refusal of the operating system, for example a missing directory.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_with(path, bytes, mode, |dir, from, to| dir.rename(from, dir, to))
}

/// Delete a file. A missing file is fine.
///
/// # Errors
/// Refuses a directory.
pub fn remove(path: &Path) -> Result<()> {
    match rustix::fs::unlinkat(CWD, path, AtFlags::empty()) {
        Err(Errno::NOENT) => Ok(()),
        result => result.map_err(Error::io("delete", path)),
    }
}

#[cfg(test)]
mod tests;
