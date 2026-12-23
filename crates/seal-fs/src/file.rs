//! Files named by a path: keys and the public inputs of an activation.
//!
//! Directories in such a path may be symbolic links, for example `~/.config`. The
//! last component may not.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags};
use rustix::io::Errno;
use seal_core::Secret;

use crate::dir::Dir;
use crate::error::{Error, Result};

/// Read a file of at most `max` bytes.
///
/// # Errors
/// Refuses a symbolic link, anything that is not a regular file, and a larger
/// file.
pub fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_into(&mut bytes, &open(CWD, path, path)?, path, max)?;
    Ok(bytes)
}

/// Read a private file, such as a key.
///
/// # Errors
/// Like [`read_bounded`]. Also refuses a file that belongs to another user than
/// root and the running one, that others can access, or that has a second name.
pub fn read_private(path: &Path, max: usize) -> Result<Secret> {
    let file = open(CWD, path, path)?;
    let data = file.metadata().map_err(Error::io("inspect", path))?;
    let path_buf = || path.to_owned();
    if ![0, rustix::process::geteuid().as_raw()].contains(&data.uid()) {
        return Err(Error::ForeignOwner {
            path: path_buf(),
            owner: data.uid(),
        });
    }
    if data.mode() & 0o077 != 0 {
        return Err(Error::Exposed {
            path: path_buf(),
            mode: data.mode() & 0o7777,
        });
    }
    if data.nlink() != 1 {
        return Err(Error::Linked(path_buf()));
    }
    read_secret(&file, path, max)
}

/// Create a file that must not exist. After a crash it is complete or missing.
///
/// # Errors
/// Gives [`Error::Exists`] if the name is taken, also by a dangling link.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_with(path, bytes, mode, Dir::rename_new)
}

/// Write under a temporary name, then let `publish` move the file to its own.
pub(crate) fn write_with(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    publish: impl FnOnce(&Dir, &str, &OsStr) -> Result<()>,
) -> Result<()> {
    let (dir, name) = split(path)?;
    let temporary = temporary_name()?;
    let written = dir
        .create_file(&temporary, bytes, None, mode)
        .and_then(|file| file.sync_all().map_err(Error::io("sync", path)))
        .and_then(|()| publish(&dir, &temporary, name));
    if written.is_err() {
        // The first error says more than a failure to clean up after it.
        drop(dir.remove_all(&temporary));
    }
    written?;
    dir.sync()
}

/// Create a directory and all missing ones above it. New directories get `mode`
/// whatever the umask is; existing ones stay as they are.
///
/// # Errors
/// Refuses a path with something else than a directory in it.
pub fn create_dirs(path: &Path, mode: u32) -> Result<()> {
    match Dir::open_linked(path) {
        Err(error) if error.is_not_found() => {}
        result => return result.map(drop),
    }
    if let Some(parent) = path.parent() {
        create_dirs(parent, mode)?;
    }
    let (dir, name) = split(path)?;
    match dir.make_child(name) {
        Ok(new) => new.set_mode(mode),
        // Another process was faster, or this is a link to nowhere.
        Err(Error::Exists(_)) => dir.child(name).map(drop),
        Err(error) => Err(error),
    }
}

/// Open a regular file for reading. `NONBLOCK` keeps a pipe from hanging the
/// program before it is recognised.
pub(crate) fn open(base: BorrowedFd<'_>, name: &Path, path: &Path) -> Result<File> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(base, name, flags, Mode::empty()) {
        Err(Errno::LOOP) => return Err(Error::Symlink(path.to_owned())),
        result => File::from(result.map_err(Error::io("open", path))?),
    };
    let data = file.metadata().map_err(Error::io("inspect", path))?;
    if !data.is_file() {
        return Err(Error::NotAFile(path.to_owned()));
    }
    Ok(file)
}

/// Read a whole file whose content is secret.
pub(crate) fn read_secret(file: &File, path: &Path, max: usize) -> Result<Secret> {
    let mut bytes = Vec::new();
    let result = read_into(&mut bytes, file, path, max);
    // Wrapped before looking at the result, so that a partial read is wiped too.
    let secret = Secret::new(bytes);
    result.map(|()| secret)
}

/// Read a whole file into `bytes`. The buffer is allocated once, one byte larger
/// than the limit: the reported size of a file can change or, in `/proc`, be 0.
fn read_into(bytes: &mut Vec<u8>, file: &File, path: &Path, max: usize) -> Result<()> {
    *bytes = vec![0; max.saturating_add(1)];
    let len = fill(file, bytes).map_err(Error::io("read", path))?;
    if len > max {
        return Err(Error::TooLarge {
            path: path.to_owned(),
            max,
        });
    }
    bytes.truncate(len);
    Ok(())
}

/// Read until the end of the file or of the buffer.
fn fill(mut file: &File, buffer: &mut [u8]) -> io::Result<usize> {
    let mut len = 0_usize;
    while let Some(rest) = buffer.get_mut(len..).filter(|rest| !rest.is_empty()) {
        match file.read(rest) {
            Ok(0) => break,
            Ok(count) => len = len.saturating_add(count),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(len)
}

/// Open the directory of `path` and give the last component.
fn split(path: &Path) -> Result<(Dir, &OsStr)> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::NotAFile(path.to_owned()))?;
    let dir = Dir::open_linked(path.parent().unwrap_or(Path::new("")))?;
    Ok((dir, name))
}

/// Not guessable, and never the name left behind by a crash.
fn temporary_name() -> Result<String> {
    let text = seal_core::random_text(16).map_err(Error::Random)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "this random text is a public file name"
    )]
    let letters = text.expose().iter().copied().map(char::from);
    Ok(format!(".nix-seal-{}", letters.collect::<String>()))
}

#[cfg(test)]
mod tests;
