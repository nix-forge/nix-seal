//! Puts files in place, all or nothing.
//!
//! `ROOT/INSTANCE` is a symbolic link to `ROOT/.gen/INSTANCE-NUMBER`. A new
//! generation is written beside the current one, in a directory with mode 0700,
//! and gets in use by replacing the link. Whatever happens before that leaves
//! the current generation as it is, and the next run deletes the rest.
//!
//! Nothing is synced to disk: after a power cut a RAM disk is empty anyway.

use std::collections::BTreeSet;
use std::path::Path;

use seal_fs::{Dir, Result};

use crate::error::{self, Error};
use crate::load::File;

const GENERATIONS: &str = ".gen";
/// Lets an owner other than root reach its file, but not list the others.
const DIRECTORY_MODE: u32 = 0o751;

/// The place of one document's files. Locked while this value exists.
pub(crate) struct Instance<'d> {
    root: Dir,
    generations: Dir,
    name: &'d str,
}

/// Where the link of an instance points.
struct Current {
    number: u64,
    /// `None` if the link points to something that is not a generation. Then
    /// every file counts as changed.
    dir: Option<Dir>,
}

impl<'d> Instance<'d> {
    /// Wait for other runs on this root, then prepare it.
    pub(crate) fn open(root: &Path, name: &'d str) -> error::Result<Self> {
        let root = Dir::open_trusted(root)?;
        check_memory(&root)?;
        root.lock()?;
        let generations = root.child_or_make(GENERATIONS)?;
        generations.set_mode(DIRECTORY_MODE)?;
        Ok(Self {
            root,
            generations,
            name,
        })
    }

    /// Make `files` the content of the instance. Gives the files that changed,
    /// or none if this is the first generation, because then nothing uses them.
    pub(crate) fn deliver<'f>(&self, files: &'f [File<'d>]) -> Result<Vec<&'f File<'d>>> {
        let current = self.current()?;
        let number = current.as_ref().map(|current| current.number);
        // Before writing: remains of killed runs could fill the RAM disk.
        self.delete_all_except(number)?;
        let in_use = current.as_ref().and_then(|current| current.dir.as_ref());
        let changed: Vec<_> = files
            .iter()
            .filter(|file| !in_use.is_some_and(|dir| holds(dir, file)))
            .collect();
        let same_count = in_use.is_some_and(|dir| count(dir).is_ok_and(|n| n == files.len()));
        if changed.is_empty() && same_count {
            return Ok(changed);
        }

        let next = number.unwrap_or(0).checked_add(1).unwrap_or(1);
        let written = self.write(next, files).and_then(|()| self.switch(next));
        if written.is_err() {
            // The first error says more than a failure to clean up after it.
            drop(self.delete_all_except(number));
        }
        written?;
        // From here on the new files are in use, so this must not hide `changed`.
        if let Err(error) = self.delete_all_except(Some(next)) {
            crate::warn(&Error::OldGeneration(error));
        }
        Ok(if current.is_some() {
            changed
        } else {
            Vec::new()
        })
    }

    fn current(&self) -> Result<Option<Current>> {
        let Some(target) = self.root.read_link(self.name)? else {
            return Ok(None);
        };
        // The link is never followed: only its text says which one is current.
        let number = target
            .to_str()
            .and_then(|target| target.strip_prefix(GENERATIONS)?.strip_prefix('/'))
            .and_then(|name| self.number(name));
        let dir = number.and_then(|number| self.generations.child(self.directory(number)).ok());
        Ok(Some(Current {
            number: number.unwrap_or(0),
            dir,
        }))
    }

    fn directory(&self, number: u64) -> String {
        format!("{}-{number}", self.name)
    }

    /// The number of a generation directory of this instance, in the only form
    /// [`Self::directory`] writes.
    fn number(&self, directory: &str) -> Option<u64> {
        let number = directory.rsplit('-').next()?.parse().ok()?;
        (self.directory(number) == directory).then_some(number)
    }

    /// Delete the generations of this instance, and links that were not used.
    fn delete_all_except(&self, number: Option<u64>) -> Result<()> {
        let keep = number.map(|number| self.directory(number));
        for name in self.generations.names()? {
            // Instance names have no `-`, so this is not the start of another one.
            let is_ours = name.to_str().and_then(|name| name.split_once('-'));
            if is_ours.is_some_and(|(instance, _)| instance == self.name)
                && name.to_str() != keep.as_deref()
            {
                self.generations.remove_all(&name)?;
            }
        }
        Ok(())
    }

    fn write(&self, number: u64, files: &[File<'_>]) -> Result<()> {
        let generation = self.generations.make_child(self.directory(number))?;
        for file in files {
            let (dir, name) = descend(&generation, &file.path, |dir, name| {
                let next = dir.child_or_make(name)?;
                next.set_mode(DIRECTORY_MODE).map(|()| next)
            })?;
            #[expect(
                clippy::disallowed_methods,
                reason = "the only place that writes values"
            )]
            let content = file.content.expose();
            dir.create_file(name, content, Some(file.owner), file.entry.mode)?;
        }
        // Until here nobody else can enter it.
        generation.set_mode(DIRECTORY_MODE)
    }

    /// Replace the link in one step. It is made among the generations, where a
    /// killed run leaves it for [`Self::delete_all_except`].
    fn switch(&self, number: u64) -> Result<()> {
        let directory = self.directory(number);
        let link = format!("{directory}.link");
        self.generations
            .make_link(&link, &format!("{GENERATIONS}/{directory}"))?;
        self.generations.rename(&link, &self.root, self.name)
    }
}

/// The output of `apply`: each unit once, and no reload of a restarted unit.
pub(crate) fn actions(changed: &[&File<'_>]) -> String {
    let restart: BTreeSet<_> = changed
        .iter()
        .flat_map(|file| &file.entry.restart)
        .collect();
    let reload: BTreeSet<_> = changed.iter().flat_map(|file| &file.entry.reload).collect();
    let reload = reload.difference(&restart);
    let restart = restart.iter().map(|unit| format!("restart {unit}\n"));
    restart
        .chain(reload.map(|unit| format!("reload {unit}\n")))
        .collect()
}

/// Whether `generation` has `file` with the same content, owner, group and mode.
/// Any error means no: a damaged generation is replaced and never in the way.
fn holds(generation: &Dir, file: &File<'_>) -> bool {
    descend(generation, &file.path, |dir, name| dir.child(name))
        .and_then(|(dir, name)| dir.file_is(name, &file.content, file.owner, file.entry.mode))
        .unwrap_or(false)
}

/// Go through the directories of a relative path with `step`. Gives the last
/// directory and the name in it.
fn descend<'p>(
    generation: &Dir,
    path: &'p str,
    step: impl Fn(&Dir, &str) -> Result<Dir>,
) -> Result<(Dir, &'p str)> {
    let (above, name) = path.rsplit_once('/').unwrap_or((".", path));
    let mut above = above.split('/');
    let mut dir = step(generation, above.next().unwrap_or("."))?;
    for directory in above {
        dir = step(&dir, directory)?;
    }
    Ok((dir, name))
}

/// Number of files below `dir`, to notice removed entries.
fn count(dir: &Dir) -> Result<usize> {
    let mut files = 0_usize;
    for name in dir.names()? {
        files = files.saturating_add(match dir.child(name) {
            Ok(inner) => count(&inner)?,
            Err(seal_fs::Error::NotADirectory(_)) => 1,
            Err(error) => return Err(error),
        });
    }
    Ok(files)
}

/// Plaintext on a disk outlives the machine, so it never gets there.
#[cfg(target_os = "linux")]
fn check_memory(root: &Dir) -> error::Result<()> {
    const TMPFS: rustix::fs::FsWord = 0x0102_1994;
    const RAMFS: rustix::fs::FsWord = 0x8584_58f6;
    let system = rustix::fs::fstatfs(root).map_err(|error| seal_fs::Error::Io {
        operation: "find the file system of",
        path: root.path().to_owned(),
        source: error.into(),
    })?;
    if [TMPFS, RAMFS].contains(&system.f_type) {
        Ok(())
    } else {
        Err(Error::NotInMemory(root.path().to_owned()))
    }
}

/// Only a warning, because Home Manager alone cannot mount a RAM disk.
#[cfg(target_os = "macos")]
fn check_memory(root: &Dir) -> error::Result<()> {
    let system = rustix::fs::fstatfs(root).map_err(|error| seal_fs::Error::Io {
        operation: "find the file system of",
        path: root.path().to_owned(),
        source: error.into(),
    })?;
    let name = system.f_fstypename.iter().map(|c| c.cast_unsigned());
    if !name.take(6).eq(*b"tmpfs\0") {
        crate::warn(&Error::OnDisk(root.path().to_owned()));
    }
    Ok(())
}
