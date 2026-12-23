//! The file `~/.config/nix-seal/known.json`: reading, locking and writing it.
//! What it means is decided in the module above.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use seal_core::{Digest, RepositoryId};
use seal_fs::Dir;
use serde::{Deserialize, Serialize};

use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::repository::Repository;
use crate::text;

const MAX_FILE: usize = 16 * 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Known {
    /// Which repository a directory held. One that was reached through a link
    /// is here twice: a link can later lead somewhere else.
    pub(super) directories: BTreeMap<String, RepositoryId>,
    pub(super) repositories: BTreeMap<RepositoryId, Seen>,
}

/// The last state of a repository that was written or accepted here.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seen {
    /// Its admins, targets, grants and recovery key, as [`super::rights`] writes
    /// them.
    pub(super) rights: BTreeSet<String>,
    /// The highest number ever seen, also after an older state was accepted.
    pub(super) serial: u64,
    /// Hash of its `seal.json`.
    pub(super) sha512: Digest,
    /// Signing keys of those of its admins that were accepted.
    pub(super) signers: BTreeSet<Digest>,
}

/// The names of a directory: as the user gave it, and without links.
pub(crate) struct Place {
    pub(super) given: String,
    pub(crate) real: String,
}

impl Place {
    pub(super) fn of(context: &Context, dir: &Path) -> Result<Self> {
        let given = context.environment.absolute(dir);
        let real = canonical(dir)?;
        // For the system, `link/..` is next to the place that the link leads to.
        if !canonical(&given).is_ok_and(|found| found == real) {
            return Err(Error::new(format!(
                "{} has '..' after a link, perhaps the one to the working directory, so it can \
                 mean two directories",
                dir.display()
            ))
            .next(format!("use: --dir {}", text::quote(&real))));
        }
        let given = utf8(given)?;
        Ok(Self { given, real })
    }
}

/// One spelling for each directory. Only for comparisons: files are never opened
/// by this path.
pub(crate) fn canonical(dir: &Path) -> Result<String> {
    #[expect(clippy::disallowed_methods, reason = "the path is compared, not used")]
    let path = std::fs::canonicalize(dir).about(dir.display())?;
    utf8(path)
}

fn utf8(path: PathBuf) -> Result<String> {
    let text = path.into_os_string().into_string();
    text.or(Err(Error::new("the path of the repository is not UTF-8")))
}

impl Known {
    /// Without HOME, as in a build sandbox, nothing was seen before.
    pub(super) fn load_if_home(context: &Context) -> Result<Self> {
        path(context).map_or_else(|_| Ok(Self::default()), |path| Self::load(&path))
    }

    /// Damage is an error: an empty record would accept what this file prevents.
    fn load(path: &Path) -> Result<Self> {
        let Some(bytes) = seal_fs::read_optional(path, MAX_FILE)? else {
            return Ok(Self::default());
        };
        let known = serde_json::from_slice(&bytes).about(path.display());
        known.map_err(|error: Error| {
            error.next(format!(
                "restore it from a backup, or delete it and compare the signer when asked: rm {}",
                text::quote(&path.display().to_string())
            ))
        })
    }

    fn encode(&self, path: &Path) -> Result<Vec<u8>> {
        serde_json::to_vec_pretty(self).about(path.display())
    }
}

/// The record while nobody else can change it. What is decided with it stays
/// true until it is saved, also if a command in another clone runs.
pub(crate) struct Record {
    pub(super) known: Known,
    pub(crate) place: Place,
    path: PathBuf,
    _lock: Dir,
}

impl Record {
    /// Wait for other commands, then read the record. For the repository in `dir`.
    pub(crate) fn open(context: &Context, dir: &Path) -> Result<Self> {
        let place = Place::of(context, dir)?;
        let path = path(context)?;
        let parent = path.parent().unwrap_or(Path::new("/"));
        seal_fs::create_dirs(parent, 0o700)?;
        // Its lock would wait for the one on the repository, which is ours.
        if canonical(parent)? == place.real {
            return Err(Error::new(format!(
                "{} holds the settings of this program, so it cannot be a repository",
                place.real
            ))
            .next("choose another --dir"));
        }
        // Some keep their configuration elsewhere, behind a link.
        let lock = Dir::open_linked(parent)?;
        lock.lock()?;
        Ok(Self {
            known: Known::load(&path)?,
            place,
            path,
            _lock: lock,
        })
    }

    /// Refuse to sign over a state that is no longer the last one: while a
    /// command waits for a value or an editor, a change in another clone can
    /// remove a reader.
    pub(crate) fn refuse_outdated(&self, repository: &Repository) -> Result<()> {
        let id = &repository.manifest.repository;
        let seen = self.known.repositories.get(id);
        if seen.is_none_or(|seen| seen.sha512 == repository.sha512) {
            return Ok(());
        }
        Err(Error::new(
            "this repository was changed in another directory meanwhile; nothing was saved",
        )
        .next("bring this directory up to date with Git, then run the command again"))
    }

    /// Make this state the last one seen. Gives the highest number seen.
    pub(crate) fn save(self, repository: &Repository) -> Result<u64> {
        let mut known = self.known;
        let before = known.encode(&self.path)?;
        let manifest = &repository.manifest;
        let old = known.repositories.remove(&manifest.repository);
        let (highest, mut signers) =
            old.map_or_else(Default::default, |old| (old.serial, old.signers));
        signers.insert(repository.signer_fingerprint);
        signers.retain(|key| manifest.admins.values().any(|admin| admin.signing == *key));
        let highest = highest.max(manifest.serial);
        let seen = Seen {
            rights: super::rights(manifest),
            serial: highest,
            sha512: repository.sha512,
            signers,
        };
        known.repositories.insert(manifest.repository, seen);
        for name in [self.place.given, self.place.real] {
            known.directories.insert(name, manifest.repository);
        }
        let after = known.encode(&self.path)?;
        if after != before {
            seal_fs::write_atomic(&self.path, &after, 0o600)?;
        }
        Ok(highest)
    }
}

fn path(context: &Context) -> Result<PathBuf> {
    context.environment.user_file("known.json")
}
