//! What this computer has seen: `~/.config/nix-seal/known.json`.
//!
//! The signature of a manifest is checked with a key from the same directory.
//! That proves only that the directory is consistent. Someone who can write to
//! it could
//!
//! - add an own admin, sign, and wait for the next change here to encrypt every
//!   secret to it,
//! - bring back an older signed state, with a reader that was removed since,
//! - put another repository in its place, or give it the ID of one.
//!
//! So a change starts only from a state that follows from the last one seen
//! here, or that the user has looked at.

mod record;

use std::collections::BTreeSet;
use std::path::Path;

use seal_core::{Admin, Manifest, PartyName};

use crate::context::Context;
use crate::error::{Error, Result};
use crate::repository::Repository;
use crate::terminal::{self, say};
use crate::text::{self, short};
use record::{Known, Place, Seen};
pub(crate) use record::{Record, canonical};

/// One reason not to use a state without looking at it.
struct Doubt {
    text: String,
    /// Whether naming the signer with `--signer` settles it.
    signer_settles: bool,
}

fn admin_right(name: &PartyName, admin: &Admin) -> String {
    let (encryption, signing) = (short(&admin.encryption), short(&admin.signing));
    format!("admin {name}, keys {encryption} and {signing}")
}

/// Who can read what, one line each, to compare two states.
fn rights(manifest: &Manifest) -> BTreeSet<String> {
    let admins = manifest.admins.iter();
    let targets = manifest.targets.iter();
    let grants = manifest.secrets.iter().flat_map(|(secret, entry)| {
        let targets = entry.targets.iter();
        targets.map(move |target| format!("{target} can read {secret}"))
    });
    let recovery = short(&manifest.recovery.encryption);
    admins
        .map(|(name, admin)| admin_right(name, admin))
        .chain([format!("whoever has the recovery code, key {recovery}")])
        .chain(targets.map(|(name, key)| format!("target {name}, key {}", short(key))))
        .chain(grants)
        .collect()
}

/// Continue only if there is no doubt, or the user has looked. `--yes` is not an
/// answer here. The answer is kept at once, so a later failure asks nothing again.
/// The next number will be above all that were seen, also after an older state.
pub(crate) fn accept(context: &Context, repository: &mut Repository) -> Result<()> {
    let record = Record::open(context, &repository.dir)?;
    let doubts = record.doubts(context, repository)?;
    let record = if doubts.is_empty() {
        record
    } else {
        let shown = record.known.describe(repository, &doubts);
        // Other commands need not wait for the answer.
        drop(record);
        ask(repository, &doubts, &shown)?;
        let record = Record::open(context, &repository.dir)?;
        let doubts = record.doubts(context, repository)?;
        // The answer was about what was shown, and about nothing else.
        if record.known.describe(repository, &doubts) != shown {
            return Err(Error::new(
                "what this computer knows about the repository changed meanwhile; nothing was saved",
            )
            .next("run the command again"));
        }
        record
    };
    repository.manifest.serial = record.save(repository)?;
    Ok(())
}

fn ask(repository: &Repository, doubts: &[Doubt], shown: &str) -> Result<()> {
    match terminal::ask(&format!("{shown}Is this what you expect? Continue?"))? {
        Some(true) => Ok(()),
        Some(false) => Err(Error::new("nothing was changed").next(find_author(repository))),
        None => {
            let next = if doubts.iter().all(|doubt| doubt.signer_settles) {
                "if this is right, add: --signer FINGERPRINT (all 128 characters of the \
                 signer, from a trusted copy of nixSeal.trustedSigners)"
            } else {
                "run this on a terminal to look at it and answer"
            };
            Err(Error::new(shown.trim_end()).next(next))
        }
    }
}

/// For commands that change nothing: say what [`accept`] would ask. Without a
/// doubt, remember the state, so that an admin who was removed in it is no
/// longer accepted here.
pub(crate) fn warn(context: &Context, repository: &Repository) -> Result<()> {
    let known = Known::load_if_home(context)?;
    let place = Place::of(context, &repository.dir)?;
    let doubts = known.doubts(context, repository, &place)?;
    for doubt in &doubts {
        say(format!("Warning: {}.", doubt.text));
    }
    if doubts.is_empty() {
        if let Err(error) = remember(context, repository) {
            say(format!("Note: this state was not remembered: {error}"));
        }
        return Ok(());
    }
    let id = &repository.manifest.repository;
    if !known.repositories.contains_key(id) {
        return Ok(());
    }
    // An admin that this state removes would silently stay accepted.
    let next = if doubts.iter().all(|doubt| doubt.signer_settles) {
        "compare the signer, then run: nix-seal list --signer FINGERPRINT"
    } else {
        "the next change asks about it"
    };
    say(format!(
        "This state was not recorded, so this computer goes on accepting the admins of the last \
         one. If it is right, {next}"
    ));
    Ok(())
}

/// Record the state, if there is still no doubt.
fn remember(context: &Context, repository: &Repository) -> Result<()> {
    let record = Record::open(context, &repository.dir)?;
    if record.doubts(context, repository)?.is_empty() {
        record.save(repository)?;
    }
    Ok(())
}

fn find_author(repository: &Repository) -> String {
    let dir = text::quote(&repository.dir.display().to_string());
    format!("find out who changed it: git log -- {dir}")
}

impl Record {
    fn doubts(&self, context: &Context, repository: &Repository) -> Result<Vec<Doubt>> {
        self.known.doubts(context, repository, &self.place)
    }
}

impl Known {
    /// The doubts that `--signer` leaves. Another signer than that is an error.
    fn doubts(
        &self,
        context: &Context,
        repository: &Repository,
        place: &Place,
    ) -> Result<Vec<Doubt>> {
        let expected = context.expected_signer()?;
        let mut doubts = self.doubts_about_origin(repository, place);
        if let Some(expected) = expected {
            if expected != repository.signer_fingerprint {
                return Err(Error::new(format!(
                    "seal.json is signed by '{}' ({}), not by the key given with --signer",
                    repository.signer,
                    short(&repository.signer_fingerprint)
                ))
                .next(find_author(repository)));
            }
            doubts.retain(|doubt| !doubt.signer_settles);
        }
        doubts.extend(self.doubts_about_changes(repository));
        Ok(doubts)
    }

    /// Whether this is the repository that the user means.
    fn doubts_about_origin(&self, repository: &Repository, place: &Place) -> Vec<Doubt> {
        let mut doubts = Vec::new();
        let mut doubt = |signer_settles, text| {
            doubts.push(Doubt {
                text,
                signer_settles,
            });
        };
        let id = repository.manifest.repository;
        let is_here = |dir: &str| canonical(Path::new(dir)).is_ok_and(|real| real == place.real);
        let others = self.directories.iter();
        let others = others.filter(|(dir, other)| **other == id && !is_here(dir));
        let copy = match text::list(others.map(|(dir, _)| dir)) {
            dirs if dirs.is_empty() => dirs,
            dirs => format!("; it has the ID of the repository in {dirs}"),
        };
        let leads = if place.given == place.real {
            String::new()
        } else {
            format!("; it leads to {}", place.real)
        };
        let held = [&place.given, &place.real].map(|name| self.directories.get(name));
        if held.iter().flatten().any(|held| **held != id) {
            let text = format!("this directory held another repository before{leads}{copy}");
            doubt(false, text);
        } else if held.contains(&None) {
            let text = format!("this directory is new on this computer{leads}{copy}");
            doubt(true, text);
        }
        let seen = self.repositories.get(&id);
        let key = &repository.signer_fingerprint;
        if !seen.is_some_and(|seen| seen.signers.contains(key)) {
            // An ID can be forged. Naming the signer of one repository must not
            // make him an admin of another one with the same ID.
            let settles = seen.is_none() || held == [Some(&id); 2];
            let text = format!(
                "this computer has not accepted the signer '{}' yet, fingerprint {}{copy}\n    \
                 Compare it with nixSeal.trustedSigners as it was before this change, or with \
                 'nix-seal list' on another admin computer",
                repository.signer,
                short(key)
            );
            doubt(settles, text);
        }
        doubts
    }

    /// Whether it follows from the state seen last.
    fn doubts_about_changes(&self, repository: &Repository) -> Vec<Doubt> {
        let manifest = &repository.manifest;
        let Some(seen) = self.repositories.get(&manifest.repository) else {
            return Vec::new();
        };
        let mut texts = Vec::new();
        if seen.is_replaced_by(repository) {
            texts.push(format!(
                "this is not the last state seen on this computer (number {}, last {})",
                manifest.serial, seen.serial
            ));
        }
        for (name, admin) in &manifest.admins {
            // The signer has a question of his own.
            let is_signer = *name == repository.signer && !seen.signers.contains(&admin.signing);
            if !is_signer && !seen.rights.contains(&admin_right(name, admin)) {
                texts.push(format!("this computer has not seen the admin '{name}' yet"));
            }
        }
        let doubt = |text| Doubt {
            text,
            signer_settles: false,
        };
        texts.into_iter().map(doubt).collect()
    }

    /// Everything that helps to decide.
    fn describe(&self, repository: &Repository, doubts: &[Doubt]) -> String {
        let manifest = &repository.manifest;
        let reasons = doubts.iter().map(|doubt| format!("  - {}\n", doubt.text));
        let mut out = format!(
            "Look at {} before it is used:\n{}Signer:  {} ({})\nAdmins:  {}\nTargets: {}\n",
            repository.dir.display(),
            reasons.collect::<String>(),
            repository.signer,
            short(&repository.signer_fingerprint),
            text::list(manifest.admins.keys()),
            text::readers(&manifest.targets.keys().cloned().collect())
        );
        if let Some(seen) = self.repositories.get(&manifest.repository) {
            out += if seen.is_replaced_by(repository) {
                "Normal after git restore or a branch switch. Otherwise a removed reader may be \
                 back:\n"
            } else {
                "New since the last state seen here:\n"
            };
            let new = rights(manifest);
            let mut new = new.difference(&seen.rights).peekable();
            if new.peek().is_none() {
                out += "  nothing; nobody can read more than before\n";
            }
            out.extend(new.map(|right| format!("  {right}\n")));
        }
        out
    }
}

impl Seen {
    /// Whether a state neither is this one nor follows it.
    fn is_replaced_by(&self, repository: &Repository) -> bool {
        repository.manifest.serial <= self.serial && repository.sha512 != self.sha512
    }
}
