//! Mounts the RAM disk for the secrets of a system.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags, StatxAttributes, StatxFlags};
use rustix::mount::MountFlags;
use seal_fs::Dir;

use crate::error::{Error, Result};

/// The size has room for two generations of one instance and one of the other,
/// each at most [`crate::load::MAX_TOTAL`].
const OPTIONS: &std::ffi::CStr = c"noswap,mode=0751,size=16m";
const MODE: u32 = 0o751;
const MOUNTINFO: &str = "/proc/self/mountinfo";
/// Far longer than any line that this module makes.
const MAX_LINE: u64 = 64 * 1024;

/// Mount a tmpfs at `path` unless a fitting one is there.
///
/// An existing mount is never replaced or covered, because that would hide the
/// secrets that services are using. Its size is not compared: that is only a limit.
pub(crate) fn mount(path: &Path) -> Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(seal_fs::Error::NotAbsolute(path.to_owned()).into());
    };
    let parent = Dir::open_trusted(parent)?;
    let mut dir = parent.child_or_make(name)?;
    if !Mounted::of(&dir)?.is_root {
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        rustix::mount::mount("nix-seal", path, "tmpfs", flags, Some(OPTIONS)).map_err(
            |reason| Error::Mount {
                path: path.to_owned(),
                reason: reason.into(),
            },
        )?;
        // Opened again, because the first one is the directory below the mount.
        dir = parent.child_or_make(name)?;
    }
    // Also after mounting, so that the result is known and not assumed.
    let mounted = Mounted::of(&dir)?;
    let line = read_mountinfo(mounted.id).map_err(|source| seal_fs::Error::Io {
        operation: "read",
        path: MOUNTINFO.into(),
        source,
    })?;
    let mut problem = problem(&line);
    let mode = dir.metadata().map(|data| permissions(&data))?;
    if mode != MODE {
        problem = problem.or(Some(format!("mode {mode:04o} instead of {MODE:04o}")));
    }
    match problem {
        None => Ok(()),
        Some(problem) => Err(Error::MountOptions {
            path: path.to_owned(),
            problem,
        }),
    }
}

fn permissions(data: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::MetadataExt::mode(data) & 0o7777
}

/// The mount that an open directory belongs to.
struct Mounted {
    id: u64,
    is_root: bool,
}

impl Mounted {
    /// Asks about the open directory and not about its path. The number is the
    /// first field in `/proc/self/mountinfo`.
    fn of(dir: &Dir) -> Result<Self> {
        let data = rustix::fs::statx(dir, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID).map_err(
            |error| seal_fs::Error::Io {
                operation: "find the mount of",
                path: dir.path().to_owned(),
                source: error.into(),
            },
        )?;
        Ok(Self {
            id: data.stx_mnt_id,
            is_root: data.stx_attributes.contains(StatxAttributes::MOUNT_ROOT),
        })
    }
}

fn read_mountinfo(id: u64) -> io::Result<String> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC;
    let table = File::from(rustix::fs::open(MOUNTINFO, flags, Mode::empty())?);
    find_line(BufReader::new(table), id)
}

/// The line of one mount, or "" if there is none. Neither the size of the table
/// nor a long line is an error: any user can add many mounts with FUSE, and must
/// not be able to stop the delivery that way.
fn find_line(mut table: impl BufRead, id: u64) -> io::Result<String> {
    let start = format!("{id} ");
    loop {
        let mut line = Vec::new();
        table.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)?;
        if line.is_empty() || line.starts_with(start.as_bytes()) {
            return String::from_utf8(line).map_err(io::Error::other);
        }
        // The rest of a long line must not be taken for a line of its own.
        if !line.ends_with(b"\n") {
            table.skip_until(b'\n')?;
        }
    }
}

/// Why the mount on this line may not hold secrets. `statfs` cannot tell: it does
/// not report `noswap`.
fn problem(line: &str) -> Option<String> {
    // ID PARENT DEVICE ROOT PATH OPTIONS [TAG]... - TYPE SOURCE OPTIONS
    let Some((mount, system)) = line.trim_end().split_once(" - ") else {
        return Some(format!("not listed in {MOUNTINFO}"));
    };
    let kind = system.split(' ').next().unwrap_or("");
    if kind != "tmpfs" {
        return Some(format!("file system {kind} instead of tmpfs"));
    }
    let has = |options: Option<&str>, wanted: &str| {
        options.is_some_and(|options| options.split(',').any(|option| option == wanted))
    };
    let mount = mount.split(' ').nth(5);
    let missing = ["rw", "nosuid", "nodev", "noexec"]
        .into_iter()
        .find(|option| !has(mount, option))
        .or((!has(system.split(' ').nth(2), "noswap")).then_some("noswap"));
    missing.map(|option| format!("option {option} is missing"))
}

#[cfg(test)]
mod tests;
