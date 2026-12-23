//! Which secrets directory a command works on.
//!
//! `secrets/` holds one directory for each owner. They share nothing: each has
//! its own keys, signature and recovery code. A command takes the one that this
//! computer has an admin key for. That is only a choice of a path. Whether the
//! directory is genuine is decided later, by `repository` and `known`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use seal_core::{MAX_MANIFEST, PartyName, RepositoryId};

use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::known::canonical;
use crate::repository::MANIFEST;
use crate::text;

const PARENT: &str = "secrets";

impl Context {
    /// The existing secrets directory.
    pub(crate) fn dir(&self) -> Result<PathBuf> {
        if let Some(dir) = self.args.value("dir") {
            return if has_manifest(Path::new(dir))? {
                Ok(dir.into())
            } else {
                Err(
                    Error::new(format!("there is no {MANIFEST} in {dir}")).next(format!(
                        "nix-seal init --dir {}, or leave --dir out",
                        text::quote(dir)
                    )),
                )
            };
        }
        let parent = self.find_parent()?.ok_or_else(|| {
            Error::new(format!(
                "there is no {PARENT}/OWNER/{MANIFEST} here or in a parent directory"
            ))
            .next("go to your repository, or start with: nix-seal init")
        })?;
        let all = owners(&parent)?;
        let own: Vec<PathBuf> = all.iter().filter(|dir| self.owns(dir)).cloned().collect();
        let (found, next) = if own.is_empty() {
            (all, "; for secrets of your own: nix-seal init")
        } else {
            (own, "")
        };
        if let [dir] = found.as_slice() {
            return Ok(dir.clone());
        }
        Err(Error::new(format!(
            "this can mean the secrets of several owners: {}",
            text::list(found.iter().map(|dir| dir.display()))
        ))
        .next(format!("choose one with: --dir DIR{next}")))
    }

    /// The directory for `init` to create.
    pub(crate) fn new_dir(&self) -> Result<PathBuf> {
        let owner = self.args.names().first();
        let dir = if let Some(dir) = self.args.value("dir") {
            if owner.is_some() {
                return Err(
                    Error::new("OWNER and --dir exclude each other").next("nix-seal help init")
                );
            }
            dir.into()
        } else {
            let parent = self.find_parent()?.filter(|dir| self.is_same_tree(dir));
            if let Some(parent) = &parent
                && let Some(own) = owners(parent)?.iter().find(|dir| self.owns(dir))
            {
                return Err(is_set_up(own).next("nix-seal target add NAME --local"));
            }
            parent.unwrap_or(PARENT.into()).join(self.owner_name()?)
        };
        if has_manifest(&dir)? {
            return Err(is_set_up(&dir).next(
                "if it is yours, make this computer an admin with: nix-seal recover\n  \
                 if it is somebody else's, choose another name: nix-seal init OWNER",
            ));
        }
        Ok(dir)
    }

    /// Whether a directory is in the Git work tree that the user is in. A new
    /// owner does not belong to a repository that only happens to be around it.
    fn is_same_tree(&self, dir: &Path) -> bool {
        let top = git_top(&self.environment.real_dir);
        // Without links, because one can lead into the repository from outside.
        top.is_none_or(|top| canonical(dir).is_ok_and(|dir| Path::new(&dir).starts_with(top)))
    }

    /// The nearest `flake.nix` above a secrets directory. If there is none, the
    /// user is perhaps in a part of the repository that has one. Never one inside
    /// `secrets/`: Nix code does not belong there, and nobody looks for it there.
    pub(crate) fn find_flake(&self, dir: &Path) -> Result<PathBuf> {
        let real = PathBuf::from(canonical(dir)?);
        let mut parents = real.ancestors().skip(1);
        let top = parents.find(|dir| !dir.ends_with(PARENT)).unwrap_or(&real);
        let here = &self.environment.real_dir;
        let below = here.ancestors().take_while(|dir| *dir != top);
        let below = below.filter(|dir| {
            dir.strip_prefix(top)
                .is_ok_and(|rest| !rest.starts_with(PARENT))
        });
        let is_flake = |dir: &&Path| dir.join("flake.nix").symlink_metadata().is_ok();
        // Outside the Git work tree last: the secrets can be a submodule.
        let is_inside = |dir: &&Path| git_top(top).is_none_or(|tree| dir.starts_with(tree));
        let above = top.ancestors();
        let inside = above.take_while(is_inside);
        let found = inside.chain(below).chain(above).find(is_flake);
        found.map(Path::to_owned).ok_or_else(|| {
            Error::new(format!(
                "there is no flake.nix in {} or above",
                top.display()
            ))
            .next(
                "if it is further down, go to its directory; without a flake, add each secret \
                 with: nix-seal set NAME --to TARGET",
            )
        })
    }

    /// The name of a directory below `secrets/`: OWNER, or the user's own name.
    fn owner_name(&self) -> Result<String> {
        let user = &self.environment.user;
        let name = self.args.names().first().unwrap_or(user);
        PartyName::parse(name)
            .ok()
            .map(String::from)
            .filter(|name| !name.contains('@'))
            .ok_or_else(|| {
                Error::new(format!("'{name}' cannot be the name of an owner")).next(
                    "choose one of lowercase letters, digits, '.', '_' and '-': nix-seal init OWNER",
                )
            })
    }

    /// Whether this computer has the admin key of a directory. A key file that
    /// the user names says nothing about whose directory it is for.
    fn owns(&self, dir: &Path) -> bool {
        let key = repository_id(dir).and_then(|id| self.identity_path(id).ok());
        !self.has_own_identity() && key.is_some_and(|key| key.symlink_metadata().is_ok())
    }

    /// The nearest `secrets/` with an owner, searched upward. After `cd` through
    /// a link there are two ways up.
    fn find_parent(&self) -> Result<Option<PathBuf>> {
        let given = search(&self.environment.current_dir)?;
        let real = search(&self.environment.real_dir)?;
        if let (Some(given), Some(real)) = (&given, &real)
            && canonical(given)? != canonical(real)?
        {
            return Err(Error::new(format!(
                "you came here through a link, so this can mean {} or {}",
                given.display(),
                real.display()
            ))
            .next("choose one with: --dir DIR"));
        }
        Ok(given.or(real))
    }
}

/// The nearest directory with a `.git`, a directory or a file.
fn git_top(start: &Path) -> Option<&Path> {
    let is_top = |dir: &&Path| dir.join(".git").symlink_metadata().is_ok();
    start.ancestors().find(is_top)
}

fn is_set_up(dir: &Path) -> Error {
    let dir = dir.display();
    Error::new(format!("{dir} is already set up; nothing was changed"))
}

fn search(start: &Path) -> Result<Option<PathBuf>> {
    for parent in start.ancestors() {
        let parent = parent.join(PARENT);
        if !owners(&parent)?.is_empty() {
            return Ok(Some(parent));
        }
    }
    Ok(None)
}

/// The directories with a manifest below `parent`, sorted.
fn owners(parent: &Path) -> Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(parent) {
        Err(error) if is_absent(&error) => return Ok(Vec::new()),
        entries => entries.about(parent.display())?,
    };
    let mut found = Vec::new();
    for entry in entries {
        let dir = entry.about(parent.display())?.path();
        // One that cannot be read is an owner too: opening it gives the reason.
        if has_manifest(&dir).unwrap_or(true) {
            found.push(dir);
        }
    }
    found.sort();
    Ok(found)
}

fn has_manifest(dir: &Path) -> Result<bool> {
    let manifest = dir.join(MANIFEST);
    match manifest.symlink_metadata() {
        Err(error) if is_absent(&error) => Ok(false),
        found => found.map(|_| true).about(manifest.display()),
    }
}

fn is_absent(error: &std::io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// The ID in a manifest, before anything is verified. Signed manifests have it on
/// a line of its own, and no other line can look like that.
fn repository_id(dir: &Path) -> Option<RepositoryId> {
    let bytes = seal_fs::read_optional(&dir.join(MANIFEST), MAX_MANIFEST).ok()??;
    let text = std::str::from_utf8(&bytes).ok()?;
    let mut lines = text.lines();
    let id = lines.find_map(|line| line.strip_prefix("  \"repository\": \""))?;
    RepositoryId::parse(id.strip_suffix("\",")?).ok()
}
