//! An open directory. Everything below it is reached relative to its
//! descriptor, one name at a time, so nobody can redirect an operation by
//! replacing a directory with a link.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, Permissions};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, CWD, Mode, OFlags, RenameFlags};
use rustix::io::Errno;
use seal_core::Secret;

use crate::error::{Error, Result};
use crate::file::{open, read_secret};

/// Never through a link. Search permission is enough to pass through a directory. Other users have
/// just that on the root of the system secrets.
#[cfg(target_os = "linux")]
const SEARCH: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW);
/// `O_EXEC`, which gives `O_SEARCH` together with `O_DIRECTORY`; `rustix` has no
/// name for it.
#[cfg(target_os = "macos")]
const SEARCH: OFlags = OFlags::from_bits_retain(0x4000_0000).union(OFlags::NOFOLLOW);

/// macOS ships `/private/var/run` as `root:daemon` with mode 0775.
const ROOT_GROUP_MAY_WRITE: bool = cfg!(target_os = "macos");

/// An open directory and the path it was opened by, which is only used in
/// messages.
#[derive(Debug)]
pub struct Dir {
    file: File,
    path: PathBuf,
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Dir {
    /// Open the directory at `path`.
    ///
    /// # Errors
    /// Refuses a symbolic link.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with(path, OFlags::NOFOLLOW)
    }

    /// Like [`Self::open`], but `path` itself may be a symbolic link too.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn open_linked(path: &Path) -> Result<Self> {
        Self::open_with(path, OFlags::empty())
    }

    fn open_with(path: &Path, links: OFlags) -> Result<Self> {
        // The parent of `file` is written as an empty path.
        let name = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        open_dir(CWD, name, path, OFlags::RDONLY | links)
    }

    /// Open the directory at an absolute path in which nobody but root and the
    /// running user can replace anything.
    ///
    /// # Errors
    /// Refuses a symbolic link anywhere in the path, and a directory that
    /// belongs to another user or is writable by others. Above the last
    /// directory, a sticky one like `/tmp` is accepted, because there others
    /// cannot replace what is not theirs.
    pub fn open_trusted(path: &Path) -> Result<Self> {
        let invalid = || Error::NotAbsolute(path.to_owned());
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(invalid());
        }
        let mut dir = open_dir(CWD, Path::new("/"), Path::new("/"), SEARCH)?;
        // Whoever owns `/` controls the machine. This is root, except in a user
        // namespace such as a Nix build, where root has no number of its own.
        let machine_owner = dir.metadata()?.uid();
        for component in components {
            let Component::Normal(name) = component else {
                return Err(invalid());
            };
            dir = open_dir(dir.as_fd(), Path::new(name), &dir.path.join(name), SEARCH)?;
            dir.check_owner(machine_owner)?;
            if dir.metadata()?.mode() & 0o1000 == 0 {
                dir.check_writers(ROOT_GROUP_MAY_WRITE)?;
            }
        }
        let dir = open_dir(dir.as_fd(), Path::new("."), path, OFlags::RDONLY)?;
        dir.check_writers(false)?;
        Ok(dir)
    }

    /// Open the directory `name` inside this one.
    ///
    /// # Errors
    /// Refuses a symbolic link.
    pub fn child(&self, name: impl AsRef<OsStr>) -> Result<Self> {
        let name = Path::new(name.as_ref());
        open_dir(
            self.as_fd(),
            name,
            &self.path.join(name),
            OFlags::RDONLY | OFlags::NOFOLLOW,
        )
    }

    /// Create the directory `name` with mode 0700.
    ///
    /// # Errors
    /// Gives [`Error::Exists`] if the name is taken.
    pub fn make_child(&self, name: impl AsRef<OsStr>) -> Result<Self> {
        let path = self.path.join(name.as_ref());
        match rustix::fs::mkdirat(self, name.as_ref(), Mode::RWXU) {
            Err(Errno::EXIST) => return Err(Error::Exists(path)),
            result => result.map_err(Error::io("create directory", &path))?,
        }
        self.child(name)
    }

    /// Open the directory `name`, creating it with mode 0700 if it is missing.
    ///
    /// # Errors
    /// Refuses an existing directory that another user owns or can write to.
    pub fn child_or_make(&self, name: impl AsRef<OsStr>) -> Result<Self> {
        let dir = match self.make_child(name.as_ref()) {
            Err(Error::Exists(_)) => self.child(name)?,
            result => result?,
        };
        dir.check_owner(0)?;
        dir.check_writers(false)?;
        Ok(dir)
    }

    /// The path this directory was opened by.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Owner, mode and so on of the directory itself.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn metadata(&self) -> Result<Metadata> {
        self.file
            .metadata()
            .map_err(Error::io("inspect", &self.path))
    }

    /// Set the permission bits, if they differ.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn set_mode(&self, mode: u32) -> Result<()> {
        set_mode(&self.file, &self.path, mode)
    }

    /// Wait until no other process holds this directory. The lock ends when the
    /// directory is closed, however the process ends. There is no lock file that
    /// could stay behind, and users who may not list the directory cannot take
    /// the lock.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn lock(&self) -> Result<()> {
        self.file.lock().map_err(Error::io("lock", &self.path))
    }

    /// Everything in this directory.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn names(&self) -> Result<Vec<OsString>> {
        let list = || -> rustix::io::Result<Vec<OsString>> {
            rustix::fs::Dir::read_from(self)?
                .map(|entry| Ok(OsStr::from_bytes(entry?.file_name().to_bytes()).to_owned()))
                .filter(|name| !matches!(name, Ok(name) if name == "." || name == ".."))
                .collect()
        };
        list().map_err(Error::io("list", &self.path))
    }

    /// Whether the file `name` has exactly this content, owner (user and group)
    /// and mode.
    ///
    /// # Errors
    /// Reports a missing or unreadable file, and refuses anything that is not a
    /// regular file.
    pub fn file_is(
        &self,
        name: impl AsRef<OsStr>,
        content: &Secret,
        owner: (u32, u32),
        mode: u32,
    ) -> Result<bool> {
        let path = self.path.join(name.as_ref());
        let file = open(self.as_fd(), Path::new(name.as_ref()), &path)?;
        let data = file.metadata().map_err(Error::io("inspect", &path))?;
        if (data.uid(), data.gid(), data.mode() & 0o7777) != (owner.0, owner.1, mode) {
            return Ok(false);
        }
        #[expect(clippy::disallowed_methods, reason = "compares in constant time")]
        let content = content.expose();
        match read_secret(&file, &path, content.len()) {
            Ok(found) => Ok(found.matches(content)),
            Err(Error::TooLarge { .. }) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Create the file `name`: private at first, then with its content, then
    /// with its owner and, last, its mode.
    ///
    /// # Errors
    /// Gives [`Error::Exists`] if the name is taken. After other errors an
    /// incomplete file with mode 0600 may remain.
    pub fn create_file(
        &self,
        name: impl AsRef<OsStr>,
        bytes: &[u8],
        owner: Option<(u32, u32)>,
        mode: u32,
    ) -> Result<File> {
        let path = self.path.join(name.as_ref());
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let mut file = match rustix::fs::openat(self, name.as_ref(), flags, Mode::RUSR | Mode::WUSR)
        {
            Err(Errno::EXIST) => return Err(Error::Exists(path)),
            result => File::from(result.map_err(Error::io("create", &path))?),
        };
        file.write_all(bytes).map_err(Error::io("write", &path))?;
        if let Some((user, group)) = owner {
            let now = file.metadata().map_err(Error::io("inspect", &path))?;
            // macOS refuses even a change to the same owner to normal users.
            if (now.uid(), now.gid()) != (user, group) {
                fchown(&file, Some(user), Some(group))
                    .map_err(Error::io("change the owner of", &path))?;
            }
        }
        set_mode(&file, &path, mode)?;
        Ok(file)
    }

    /// Where the symbolic link `name` points, or `None` if it is missing.
    ///
    /// # Errors
    /// Refuses anything that is not a symbolic link.
    pub fn read_link(&self, name: impl AsRef<OsStr>) -> Result<Option<OsString>> {
        match rustix::fs::readlinkat(self, name.as_ref(), Vec::new()) {
            Ok(target) => Ok(Some(OsStr::from_bytes(target.as_bytes()).to_owned())),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(Error::io(
                "read the symbolic link",
                &self.path.join(name.as_ref()),
            )(error)),
        }
    }

    /// Create a symbolic link.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn make_link(&self, name: impl AsRef<OsStr>, target: &str) -> Result<()> {
        rustix::fs::symlinkat(target, self, name.as_ref())
            .map_err(Error::io("create the link", &self.path.join(name.as_ref())))
    }

    /// Move `from` in this directory to `to` in `target`, replacing it.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn rename(
        &self,
        from: impl AsRef<OsStr>,
        target: &Self,
        to: impl AsRef<OsStr>,
    ) -> Result<()> {
        rustix::fs::renameat(self, from.as_ref(), target, to.as_ref())
            .map_err(Error::io("replace", &target.path.join(to.as_ref())))
    }

    /// Like [`Self::rename`] within this directory, but never replaces.
    pub(crate) fn rename_new(&self, from: &str, to: &OsStr) -> Result<()> {
        let path = self.path.join(to);
        match rustix::fs::renameat_with(self, from, self, to, RenameFlags::NOREPLACE) {
            Err(Errno::EXIST) => Err(Error::Exists(path)),
            result => result.map_err(Error::io("create", &path)),
        }
    }

    /// Delete `name` with everything in it. A missing name is fine.
    ///
    /// # Errors
    /// Reports a refusal of the operating system.
    pub fn remove_all(&self, name: impl AsRef<OsStr>) -> Result<()> {
        let flags = match self.child(name.as_ref()) {
            Ok(dir) => {
                for inner in dir.names()? {
                    dir.remove_all(inner)?;
                }
                AtFlags::REMOVEDIR
            }
            Err(Error::NotADirectory(_)) => AtFlags::empty(),
            Err(error) if error.is_not_found() => return Ok(()),
            Err(error) => return Err(error),
        };
        rustix::fs::unlinkat(self, name.as_ref(), flags)
            .map_err(Error::io("delete", &self.path.join(name.as_ref())))
    }

    /// Write the directory to disk, so that renames in it survive a power cut.
    pub(crate) fn sync(&self) -> Result<()> {
        self.file.sync_all().map_err(Error::io("sync", &self.path))
    }

    fn check_owner(&self, machine_owner: u32) -> Result<()> {
        let owner = self.metadata()?.uid();
        if [0, machine_owner, rustix::process::geteuid().as_raw()].contains(&owner) {
            return Ok(());
        }
        Err(Error::ForeignOwner {
            path: self.path.clone(),
            owner,
        })
    }

    fn check_writers(&self, root_group: bool) -> Result<()> {
        let data = self.metadata()?;
        let others = if root_group && data.uid() == 0 {
            0o002
        } else {
            0o022
        };
        if data.mode() & others == 0 {
            return Ok(());
        }
        Err(Error::WritableByOthers {
            path: self.path.clone(),
            mode: data.mode() & 0o7777,
        })
    }
}

fn open_dir(base: BorrowedFd<'_>, name: &Path, path: &Path, access: OFlags) -> Result<Dir> {
    let flags = access | OFlags::DIRECTORY | OFlags::CLOEXEC;
    match rustix::fs::openat(base, name, flags, Mode::empty()) {
        // Linux and macOS report a link here in different ways.
        Err(Errno::NOTDIR | Errno::LOOP) => Err(Error::NotADirectory(path.to_owned())),
        result => Ok(Dir {
            file: File::from(result.map_err(Error::io("open directory", path))?),
            path: path.to_owned(),
        }),
    }
}

fn set_mode(file: &File, path: &Path, mode: u32) -> Result<()> {
    let set = || -> io::Result<()> {
        if file.metadata()?.mode() & 0o7777 == mode {
            return Ok(());
        }
        file.set_permissions(Permissions::from_mode(mode))
    };
    set().map_err(Error::io("change the mode of", path))
}

#[cfg(test)]
mod tests;
