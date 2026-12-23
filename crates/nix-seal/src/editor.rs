//! Edit a value in the user's editor. The plaintext is in a private directory in
//! memory for that time.

use rustix::io::Errno;
use rustix::process::{Pid, test_kill_process};
use seal_core::{MAX_SECRET, Secret, SecretName};
use seal_fs::Dir;

use crate::context::Environment;
use crate::error::{Error, Result};
use crate::process;

const PREFIX: &str = "nix-seal-edit-";

/// A directory with mode 0700 that is deleted on drop, with everything that an
/// editor left in it.
struct PrivateDir {
    parent: Dir,
    name: String,
}

impl PrivateDir {
    fn create(environment: &Environment) -> Result<Self> {
        for path in &environment.private_dirs {
            let Ok(parent) = Dir::open(path) else {
                continue;
            };
            if is_in_memory(&parent) {
                remove_leftovers(&parent)?;
                let name = format!("{PREFIX}{}", std::process::id());
                parent.remove_all(&name)?;
                parent.make_child(&name)?;
                return Ok(Self { parent, name });
            }
        }
        Err(Error::new("found no directory in memory for the plaintext")
            .next("use a pipe or the prompt instead: nix-seal set NAME"))
    }

    /// Leave the text to the user, under a name that no later run deletes.
    fn keep(&self, file: &str) -> Result<Error> {
        let kept = format!("nix-seal-kept-{}", std::process::id());
        self.parent.rename(&self.name, &self.parent, &kept)?;
        // Nothing with the old name is left for `drop`.
        let dir = self.parent.path().join(kept);
        Ok(Error::new(format!(
            "the text is larger than {MAX_SECRET} bytes; nothing was changed. Your text is still \
             in {}",
            dir.join(file).display()
        ))
        .next(format!(
            "copy what you need, then delete it: rm -r {}",
            dir.display()
        )))
    }

    fn remove(&self) -> Result<()> {
        let path = self.parent.path().join(&self.name);
        self.parent.remove_all(&self.name).map_err(|error| {
            Error::from(error).next(format!("delete the plaintext: rm -r {}", path.display()))
        })
    }
}

/// Delete the directories of editing processes that were killed.
fn remove_leftovers(parent: &Dir) -> Result<()> {
    for name in parent.names()? {
        let pid = name.to_str().and_then(|name| name.strip_prefix(PREFIX));
        let pid = pid.and_then(|pid| Pid::from_raw(pid.parse().ok()?));
        if pid.is_some_and(|pid| test_kill_process(pid) == Err(Errno::SRCH)) {
            match parent.remove_all(&name) {
                // In /dev/shm it may belong to another user.
                Ok(()) | Err(_) => {}
            }
        }
    }
    Ok(())
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            crate::terminal::say(error);
        }
    }
}

#[cfg(target_os = "linux")]
fn is_in_memory(dir: &Dir) -> bool {
    const TMPFS_MAGIC: rustix::fs::FsWord = 0x0102_1994;
    rustix::fs::fstatfs(dir).is_ok_and(|data| data.f_type == TMPFS_MAGIC)
}

/// macOS has no such directory for users. `$TMPDIR` is private, but on disk.
#[cfg(not(target_os = "linux"))]
fn is_in_memory(_: &Dir) -> bool {
    crate::terminal::say("Warning: the plaintext is on disk in $TMPDIR while you edit.");
    true
}

/// Let the user change a value. Gives `None` if it stayed the same.
#[expect(
    clippy::disallowed_methods,
    reason = "writes and compares the plaintext file"
)]
pub(crate) fn edit(
    environment: &Environment,
    name: &SecretName,
    old: Option<&Secret>,
) -> Result<Option<Secret>> {
    let dir = PrivateDir::create(environment)?;
    let old = old.map(Secret::expose).unwrap_or_default();
    // The real name lets the editor recognise the file type.
    let file_name = name.as_str().rsplit('/').next().unwrap_or("value");
    let file = dir.parent.path().join(&dir.name).join(file_name);
    seal_fs::write_new(&file, old, 0o600)?;
    process::run_editor(&environment.editor, &file)?;
    let new = match seal_fs::read_bounded(&file, MAX_SECRET) {
        Err(seal_fs::Error::TooLarge { .. }) => return Err(dir.keep(file_name)?),
        result => Secret::new(result?),
    };
    dir.remove()?;
    if new.matches(old) {
        return Ok(None);
    }
    Ok(Some(without_added_line_end(new, old)))
}

/// Editors end the last line. Drop that line end from a value of one line, such
/// as a password, unless it was there before. A text of several lines, such as a
/// private key, needs it.
#[expect(clippy::disallowed_methods, reason = "looks at the line ends")]
fn without_added_line_end(new: Secret, old: &[u8]) -> Secret {
    match new.expose() {
        [line @ .., b'\n'] if !line.contains(&b'\n') && !old.ends_with(b"\n") => {
            Secret::new(line.to_vec())
        }
        _ => new,
    }
}
