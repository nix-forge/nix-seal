//! The secrets directory with the keys to change it. Every change goes through
//! [`Store::commit`].

use std::collections::BTreeSet;
use std::path::Path;

use rustix::fs::FlockOperation;
use rustix::io::Errno;
use seal_core::{
    Digest, MAX_MANIFEST, PartyName, RecipientKey, Secret, SecretEntry, SecretName,
    SigningIdentity, TargetIdentity,
};
use seal_fs::Dir;

use crate::admin::AdminKey;
use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::known::Record;
use crate::repository::{self, MANIFEST, Repository, SIGNATURE, restore_hint};
use crate::terminal::say;
use crate::text;
use crate::{known, process};

/// A verified repository, the keys to read and sign it, and staged changes.
pub(crate) struct Store {
    pub(crate) repository: Repository,
    /// Opens the envelopes: the admin key, or the recovery key.
    reader: TargetIdentity,
    signing: SigningIdentity,
    today: String,
    /// Relative path and content.
    writes: Vec<(String, Vec<u8>)>,
    removals: Vec<String>,
    was_saved: bool,
    _lock: Option<Dir>,
}

/// Refuse to work at the same time as another command. The lock is on the
/// directory itself, so there is no lock file, and it ends with the process.
pub(crate) fn lock(dir: &Path) -> Result<Dir> {
    let handle = Dir::open(dir)?;
    match rustix::fs::flock(&handle, FlockOperation::NonBlockingLockExclusive) {
        Err(Errno::WOULDBLOCK) => Err(Error::new(format!(
            "another nix-seal command is changing {}",
            dir.display()
        ))
        .next("wait until it has finished, or close its editor, and run this again")),
        result => {
            result.about(format!("cannot lock {}", dir.display()))?;
            Ok(handle)
        }
    }
}

/// Lock and read the repository for a change. Refuses any difference to what was
/// signed: a new signature must never cover something that was not verified.
pub(crate) fn open_repository(context: &Context) -> Result<(Dir, Repository)> {
    let dir = context.dir()?;
    let lock = lock(&dir)?;
    process::refuse_conflict(&dir)?;
    let repository = Repository::load(dir)?;
    repository.verify_all()?;
    Ok((lock, repository))
}

impl Store {
    /// Open for a change with the admin key of this computer.
    pub(crate) fn open(context: &Context) -> Result<Self> {
        let (lock, mut repository) = open_repository(context)?;
        let key = AdminKey::load(context, repository.manifest.repository)?;
        check_admin(&key, &repository)?;
        known::accept(context, &mut repository)?;
        Ok(Self::new(context, repository, key, Some(lock)))
    }

    /// Open to read values. Works also while other files are damaged, and only
    /// warns about a state that a change would ask about.
    pub(crate) fn open_to_read(context: &Context) -> Result<Self> {
        let repository = Repository::load(context.dir()?)?;
        let key = AdminKey::load(context, repository.manifest.repository)?;
        check_admin(&key, &repository)?;
        known::warn(context, &repository)?;
        Ok(Self::new(context, repository, key, None))
    }

    /// Put the parts together. The caller has decided to trust them.
    pub(crate) fn new(
        context: &Context,
        repository: Repository,
        key: AdminKey,
        lock: Option<Dir>,
    ) -> Self {
        Self {
            repository,
            reader: key.encryption,
            signing: key.signing,
            today: context.environment.today.clone(),
            writes: Vec::new(),
            removals: Vec::new(),
            was_saved: false,
            _lock: lock,
        }
    }

    pub(crate) fn own_fingerprint(&self) -> Digest {
        self.signing.signer().fingerprint()
    }

    /// The entry of an existing secret.
    pub(crate) fn entry(&self, name: &SecretName) -> Result<&SecretEntry> {
        let secrets = &self.repository.manifest.secrets;
        secrets.get(name).ok_or_else(|| {
            Error::new(format!("there is no secret '{name}'"))
                .next(format!("nix-seal list, or create it: nix-seal set {name}"))
        })
    }

    /// Existing targets by name.
    pub(crate) fn targets<'a>(
        &self,
        names: impl Iterator<Item = &'a str>,
    ) -> Result<BTreeSet<PartyName>> {
        let targets = &self.repository.manifest.targets;
        let known = |name: &str| {
            targets
                .get_key_value(name)
                .map(|(name, _)| name.clone())
                .ok_or_else(|| {
                    let name = name.escape_debug();
                    Error::new(format!("there is no target '{name}'"))
                        .next("nix-seal list, or add it: nix-seal help target add")
                })
        };
        names.map(known).collect()
    }

    /// Decrypt the stored value of a secret.
    pub(crate) fn value(&self, name: &SecretName) -> Result<Secret> {
        let envelope = self.repository.check_secret(name, self.entry(name)?);
        let envelope = envelope.map_err(|error| error.next(restore_hint(&self.repository.dir)))?;
        envelope
            .open(name, &self.reader)
            .about(format!("secret {name}"))
    }

    /// Whether these secrets can be added together, before the user types them. A
    /// name can be a directory of another one.
    pub(crate) fn try_names(
        &mut self,
        names: impl Iterator<Item = (SecretName, BTreeSet<PartyName>)>,
    ) -> Result<()> {
        let before = self.repository.manifest.clone();
        for (name, targets) in names {
            self.enter(&name, targets);
        }
        self.repository.manifest.sign(&self.signing)?;
        self.repository.manifest = before;
        Ok(())
    }

    /// Make or update the entry of a secret that gets a new value, and check that
    /// the result is valid before the user is asked for the value. Tells whether
    /// the secret is new.
    pub(crate) fn prepare(
        &mut self,
        name: &SecretName,
        targets: BTreeSet<PartyName>,
    ) -> Result<bool> {
        let is_new = self.enter(name, targets);
        self.repository.manifest.sign(&self.signing)?;
        Ok(is_new)
    }

    fn enter(&mut self, name: &SecretName, targets: BTreeSet<PartyName>) -> bool {
        let secrets = &mut self.repository.manifest.secrets;
        let is_new = !secrets.contains_key(name);
        let entry = secrets.entry(name.clone()).or_insert_with(|| SecretEntry {
            rotate: None,
            sha512: Digest::of(b""),
            targets: BTreeSet::new(),
            updated: String::new(),
        });
        entry.rotate = None;
        entry.targets.extend(targets);
        entry.updated.clone_from(&self.today);
        is_new
    }

    /// Encrypt a value to the readers that the manifest lists now.
    pub(crate) fn seal(&mut self, name: &SecretName, value: &Secret) -> Result<()> {
        let repository = &mut self.repository;
        let Some(entry) = repository.manifest.secrets.get_mut(name) else {
            return Err(Error::new(format!("there is no secret '{name}'")));
        };
        let readers = repository.manifest.admins.keys().chain(&entry.targets);
        let keys: Option<Vec<RecipientKey>> = readers
            .map(|reader| repository.keys.get(reader).cloned())
            .chain([Some(repository.recovery.clone())])
            .collect();
        let keys = keys.ok_or_else(|| Error::new(format!("a reader of '{name}' has no key")))?;
        let envelope = seal_core::seal(name, value, &keys).about(format!("secret {name}"))?;
        entry.sha512 = Digest::of(&envelope);
        self.write(repository::secret_file(name), envelope);
        Ok(())
    }

    /// Change who can read `names`, then encrypt them again. The values are read
    /// first, because the change makes the present files invalid.
    pub(crate) fn change_readers(
        &mut self,
        names: &[SecretName],
        change: impl FnOnce(&mut Repository),
    ) -> Result<()> {
        let values: Result<Vec<Secret>> = names.iter().map(|name| self.value(name)).collect();
        let values = values?;
        change(&mut self.repository);
        for (name, value) in names.iter().zip(&values) {
            self.seal(name, value)?;
        }
        Ok(())
    }

    /// Why secrets must be replaced, for the manifest.
    pub(crate) fn mark(&mut self, names: &[SecretName], reason: &str) {
        for name in names {
            if let Some(entry) = self.repository.manifest.secrets.get_mut(name) {
                entry.rotate = Some(format!("{reason} on {}", self.today));
            }
        }
    }

    pub(crate) fn mark_all(&mut self, reason: &str) {
        let secrets = &self.repository.manifest.secrets;
        let names: Vec<SecretName> = secrets.keys().cloned().collect();
        self.mark(&names, reason);
    }

    pub(crate) fn write(&mut self, file: String, content: Vec<u8>) {
        self.writes.push((file, content));
    }

    pub(crate) fn remove(&mut self, file: String) {
        self.removals.push(file);
    }

    /// The lock on the directory keeps out other commands of this program, but
    /// not Git, and not a command in another clone. Gives the record of what this
    /// computer has seen, locked until the change is complete.
    fn refuse_outdated(&self, context: &Context) -> Result<Record> {
        let Repository { dir, sha512, .. } = &self.repository;
        // On a conflict, Git leaves `seal.json` as it was.
        process::refuse_conflict(dir)?;
        let present = seal_fs::read_optional(&dir.join(MANIFEST), MAX_MANIFEST)?;
        // `init` starts from nothing, with the hash of nothing.
        if Digest::of(&present.unwrap_or_default()) != *sha512 {
            return Err(Error::new(format!(
                "{} was changed meanwhile, perhaps by Git; nothing was saved",
                dir.display()
            ))
            .next("run the command again"));
        }
        let record = Record::open(context, dir)?;
        record.refuse_outdated(&self.repository)?;
        Ok(record)
    }

    /// Sign the manifest and write everything.
    ///
    /// Each file is replaced atomically, but not all together, so the order
    /// matters: new files, signature, manifest, deletions. If the program is
    /// killed or the power fails
    ///
    /// - before the signature: the old manifest is valid. A new secret or key
    ///   belongs to nothing, and a replaced file does not have its hash.
    /// - between signature and manifest: the signature does not fit.
    /// - after the manifest: the change is complete. Files to delete belong to
    ///   nothing.
    ///
    /// `check` reports each of these and changes refuse them. Both give the
    /// command that helps: `git restore` for changed files, because each command
    /// stages what it wrote, and `rm` for the rest. An ordinary error, such as a
    /// full disk, puts the old files back at once.
    ///
    /// After an error, `self` no longer is what the directory holds, so drop it.
    /// After success, tells whether more changes can follow: they are refused if
    /// this computer could not remember the state.
    pub(crate) fn commit(&mut self, context: &Context) -> Result<bool> {
        let record = self.refuse_outdated(context)?;
        let manifest = &mut self.repository.manifest;
        manifest.advance()?;
        let (manifest, signature) = manifest.sign(&self.signing)?;
        self.repository.sha512 = Digest::of(&manifest);
        self.repository.signer_fingerprint = self.own_fingerprint();
        self.write(SIGNATURE.to_owned(), signature);
        self.write(MANIFEST.to_owned(), manifest);
        let dir = &self.repository.dir;
        write_or_undo(dir, &self.writes)?;

        // The change is complete now, so what follows only warns.
        // The whole path, in case a link led to another repository.
        if !std::mem::replace(&mut self.was_saved, true) {
            say(format!("Saved in {}", record.place.real));
        }
        let saved = record.save(&self.repository);
        if let Err(error) = &saved {
            say(format!(
                "Warning: this computer could not remember the new state: {error}"
            ));
        }
        let removals = std::mem::take(&mut self.removals);
        for file in &removals {
            if let Err(error) = delete(dir, file) {
                say(format!("Warning: {error}. Delete the file yourself."));
            }
        }
        let written = std::mem::take(&mut self.writes);
        let written: Vec<String> = written.into_iter().map(|(file, _)| file).collect();
        process::git_stage(dir, &written, &removals);
        Ok(saved.is_ok())
    }
}

/// Only a listed admin can sign a change or read a value.
fn check_admin(key: &AdminKey, repository: &Repository) -> Result<()> {
    if repository.lists(key) {
        return Ok(());
    }
    Err(Error::new(format!(
        "the admin key of this computer ({}) is not an admin of {}",
        text::short(&key.entry().signing),
        repository.dir.display()
    ))
    .next("nix-seal recover"))
}

/// Delete a file and the directories that it leaves empty.
fn delete(dir: &Path, file: &str) -> Result<()> {
    let path = dir.join(file);
    seal_fs::remove(&path)?;
    let mut parents = path.ancestors().skip(1);
    // Ends at the latest at the directory with the manifest.
    while parents
        .next()
        .is_some_and(|parent| std::fs::remove_dir(parent).is_ok())
    {}
    Ok(())
}

/// Write the files in order. If one fails, put back those before it.
fn write_or_undo(dir: &Path, writes: &[(String, Vec<u8>)]) -> Result<()> {
    let read = |(file, _): &(String, _)| seal_fs::read_optional(&dir.join(file), MAX_MANIFEST);
    let old: seal_fs::Result<Vec<Option<Vec<u8>>>> = writes.iter().map(read).collect();
    let old = old?;
    for (done, (file, content)) in writes.iter().enumerate() {
        let Err(error) = write_public(&dir.join(file), content) else {
            continue;
        };
        for ((file, _), old) in writes.iter().zip(&old).take(done) {
            let undone = match old {
                Some(content) => write_public(&dir.join(file), content),
                None => delete(dir, file),
            };
            undone.map_err(|undo| undo.next(restore_hint(dir)))?;
        }
        return Err(error);
    }
    Ok(())
}

fn write_public(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        seal_fs::create_dirs(parent, 0o755)?;
    }
    Ok(seal_fs::write_atomic(path, content, 0o644)?)
}

/// The last line of every change: which machines need it.
pub(crate) fn say_next(targets: &BTreeSet<PartyName>) {
    if targets.is_empty() {
        say("Next: commit the change in Git.");
    } else {
        let targets = text::list(targets);
        say(format!(
            "Next: commit the change in Git and rebuild: {targets}"
        ));
    }
}
