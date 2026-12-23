//! `fill`: give a machine and its homes every secret that their Nix configuration
//! asks for.
//!
//! The configuration only proposes. It names secrets and targets, but a target
//! must be enrolled already, and the user decides about each secret that exists
//! and would get a new reader. Nothing from it is run or put into a command.

use std::collections::{BTreeMap, BTreeSet};

use seal_core::{PartyName, Secret, SecretName};

use super::wanted::{Need, Needs, configurations, evaluate};
use crate::context::Context;
use crate::error::{Error, Result};
use crate::store::{Store, say_next};
use crate::terminal::{self, say};
use crate::text;

/// The work of one run.
struct Filling<'a> {
    context: &'a Context,
    store: Store,
    needs: BTreeMap<SecretName, Need>,
    has_person: bool,
    /// Targets that a saved change concerns.
    changed: BTreeSet<PartyName>,
}

pub(super) fn fill(context: &Context) -> Result<()> {
    let names = configurations(context)?;
    // First, so that Nix runs only for somebody who can use the answer, and in a
    // repository whose secrets directory is as it was signed.
    let store = Store::open(context)?;
    let flake = context.find_flake(&store.repository.dir)?;
    let wanted = evaluate(&flake, &names)?;
    let Needs {
        secrets: needs,
        targets,
        without_key,
    } = Needs::of(&store.repository.manifest, wanted)?;
    if targets.is_empty() && without_key.is_empty() {
        let dir = store.repository.dir.display();
        return Err(Error::new(format!(
            "{} does not use the secrets in {dir}",
            names.join(" or ")
        ))
        .next(format!(
            "leave it to the owner of the directory that it uses; if that should be this one, \
             set nixSeal.directory to it, and run: git add --force -- {}",
            text::quote(&dir.to_string())
        )));
    }
    let mut filling = Filling {
        context,
        store,
        needs,
        has_person: terminal::has_person()?,
        changed: BTreeSet::new(),
    };
    filling.try_names()?;
    filling.generate()?;
    filling.share()?;
    filling.ask_for_missing()?;
    if context.args.has("rotate") {
        filling.rotate()?;
    }
    filling.finish(&targets, &without_key)
}

impl Filling<'_> {
    fn exists(&self, name: &SecretName) -> bool {
        self.store.repository.manifest.secrets.contains_key(name)
    }

    /// Targets that want a secret and cannot read it.
    fn lacking(&self, name: &SecretName, need: &Need) -> BTreeSet<PartyName> {
        let entry = self.store.repository.manifest.secrets.get(name);
        let can_read =
            |target: &&PartyName| entry.is_some_and(|entry| entry.targets.contains(*target));
        let targets = need.targets.iter();
        targets
            .filter(|target| !can_read(target))
            .cloned()
            .collect()
    }

    /// Secrets that at least one target cannot read.
    fn missing(&self) -> Vec<SecretName> {
        let needs = self.needs.iter();
        let missing = needs.filter(|(name, need)| !self.lacking(name, need).is_empty());
        missing.map(|(name, _)| name.clone()).collect()
    }

    /// Find out before the user types values that they cannot be saved.
    fn try_names(&mut self) -> Result<()> {
        let needs = self.needs.iter();
        let new = needs.filter(|(name, _)| !self.exists(name));
        let new: Vec<_> = new
            .map(|(name, need)| (name.clone(), need.targets.clone()))
            .collect();
        self.store.try_names(new.into_iter())
    }

    /// Save, and stop if the next change could not be saved after it.
    fn commit(&mut self) -> Result<()> {
        if self.store.commit(self.context)? {
            return Ok(());
        }
        Err(
            Error::new("everything up to here is saved, but the next change would be refused")
                .next("correct what the warning above says, then run this again"),
        )
    }

    /// Save one value under a name. New secrets go to those who want them; for
    /// others the readers stay as they are.
    fn put(&mut self, name: &SecretName, value: &Secret) -> Result<()> {
        let is_new = !self.exists(name);
        let need = self.needs.get(name).filter(|_| is_new);
        let targets = need.map(|need| need.targets.clone()).unwrap_or_default();
        self.store.prepare(name, targets)?;
        self.store.seal(name, value)?;
        let readers = &self.store.entry(name)?.targets;
        self.changed.extend(readers.iter().cloned());
        Ok(())
    }

    /// Make every missing value that nobody has to know, in one change.
    fn generate(&mut self) -> Result<()> {
        let mut made = Vec::new();
        for name in self.missing() {
            let format = self.needs.get(&name).and_then(|need| need.wish.generate);
            if let Some(format) = format.filter(|_| !self.exists(&name)) {
                self.put(&name, &format.generate()?)?;
                made.push(name);
            }
        }
        if !made.is_empty() {
            self.commit()?;
            say(format!("Generated: {}", text::list(&made)));
        }
        Ok(())
    }

    /// Give targets what exists already, if the user agrees.
    fn share(&mut self) -> Result<()> {
        let mut names = self.missing();
        names.retain(|name| self.exists(name));
        if names.is_empty() {
            return Ok(());
        }
        let mut question =
            "\nThese secrets exist, but not everyone who wants them can read them:\n".to_owned();
        for name in &names {
            question += &self.describe_share(name)?;
        }
        let ask = match names.len() {
            1 => "Share it?".to_owned(),
            // The beginning of a long list is no longer on the screen.
            count => format!("Share all {count} of them? If not, each is a question."),
        };
        question += &ask;
        let mut agreed = names;
        match terminal::ask(&question)? {
            Some(true) => {}
            Some(false) if agreed.len() > 1 => agreed = self.ask_for_each(agreed)?,
            Some(false) | None => return Ok(()),
        }
        let given: BTreeMap<SecretName, BTreeSet<PartyName>> = agreed
            .iter()
            .filter_map(|name| Some((name.clone(), self.lacking(name, self.needs.get(name)?))))
            .collect();
        if given.is_empty() {
            return Ok(());
        }
        self.store.change_readers(&agreed, |repository| {
            for (name, new) in &given {
                let entry = repository.manifest.secrets.entry(name.clone());
                entry.and_modify(|entry| entry.targets.extend(new.iter().cloned()));
            }
        })?;
        self.commit()?;
        self.changed.extend(given.into_values().flatten());
        say(format!("Shared: {}", text::list(&agreed)));
        Ok(())
    }

    fn describe_share(&self, name: &SecretName) -> Result<String> {
        let need = self.needs.get(name);
        let new = need
            .map(|need| self.lacking(name, need))
            .unwrap_or_default();
        let readers = text::readers(&self.store.entry(name)?.targets);
        Ok(format!(
            "  {name}  new: {}  now: {readers}\n",
            text::list(&new)
        ))
    }

    fn ask_for_each(&self, names: Vec<SecretName>) -> Result<Vec<SecretName>> {
        let mut agreed = Vec::new();
        for name in names {
            if terminal::ask(&format!("{}Share it?", self.describe_share(&name)?))? == Some(true) {
                agreed.push(name);
            }
        }
        Ok(agreed)
    }

    /// Ask for the other values. Each is saved at once, so nothing that was typed
    /// is lost when the user stops in the middle.
    fn ask_for_missing(&mut self) -> Result<()> {
        let mut names = self.missing();
        names.retain(|name| !self.exists(name));
        if !self.has_person {
            return Ok(());
        }
        for (done, name) in names.iter().enumerate() {
            let left = names.len().saturating_sub(done);
            self.ask_for(name, &format!("{left} to go"))?;
        }
        Ok(())
    }

    /// Ask for one value, or skip it.
    fn ask_for(&mut self, name: &SecretName, note: &str) -> Result<()> {
        let Some(need) = self.needs.get(name) else {
            return Ok(());
        };
        let optional = if need.wish.optional { ", optional" } else { "" };
        // A new value for a secret goes to all who can read the present one.
        let entry = self.store.entry(name);
        let readers = entry.map_or(&need.targets, |entry| &entry.targets);
        say(format!(
            "\n{name} for {} ({note}{optional})",
            text::readers(readers)
        ));
        if !need.wish.description.is_empty() {
            say(format!("  {}", text::one_line(&need.wish.description)));
        }
        let value = loop {
            match terminal::prompt_typed("Value (hidden; Enter skips it)")? {
                Ok(value) => break value,
                Err(problem) => {
                    let to = readers.iter().map(|target| format!(" --to {target}"));
                    say(format!(
                        "Not saved: {problem}. Type it again. For several lines, press Enter \
                         here and run later:\n  nix-seal edit {name}{}",
                        to.collect::<String>()
                    ));
                }
            }
        };
        if value.is_empty() {
            say("Skipped.");
            return Ok(());
        }
        self.put(name, &value)?;
        self.commit()?;
        say("Saved.");
        Ok(())
    }

    /// The secrets marked for replacement: those of these targets, and others.
    fn marked(&self) -> (Vec<SecretName>, Vec<SecretName>) {
        let secrets = self.store.repository.manifest.secrets.iter();
        let marked = secrets.filter(|(_, entry)| entry.rotate.is_some());
        let names = marked.map(|(name, _)| name.clone());
        names.partition(|name| self.needs.contains_key(name))
    }

    /// Go through what is marked for replacement. Never without a question: a new
    /// key for a backup or a database can lock its owner out.
    fn rotate(&mut self) -> Result<()> {
        let (ours, _) = self.marked();
        let ours = if self.has_person { ours } else { Vec::new() };
        for name in &ours {
            let entry = self.store.entry(name)?;
            let reason = entry.rotate.clone().unwrap_or_default();
            let readers = text::readers(&entry.targets);
            let format = self.needs.get(name).and_then(|need| need.wish.generate);
            let Some(format) = format else {
                self.ask_for(name, &format!("replace it: {reason}"))?;
                continue;
            };
            let question = format!(
                "\n{name} for {readers}: {reason}\nReplace it with a new random value? A \
                 program that keeps a copy, or data encrypted with it, needs the old one."
            );
            if terminal::ask(&question)? == Some(true) {
                self.put(name, &format.generate()?)?;
                self.commit()?;
                say("Replaced.");
            }
        }
        Ok(())
    }

    /// Say what is left.
    fn finish(self, checked: &BTreeSet<PartyName>, without: &BTreeSet<PartyName>) -> Result<()> {
        if !self.changed.is_empty() {
            say("");
            say_next(&self.changed);
        }
        let mut problems = Vec::new();
        let mut next = Vec::new();
        let mut missing = self.missing();
        missing.retain(|name| self.needs.get(name).is_some_and(|need| !need.wish.optional));
        if !missing.is_empty() {
            problems.push(format!("still missing: {}", text::list(&missing)));
        }
        let (marked, others) = self.marked();
        if !self.context.args.has("rotate") && !marked.is_empty() {
            say(format!(
                "\nTo replace, with --rotate: {}",
                text::list(&marked)
            ));
        } else if !marked.is_empty() {
            problems.push(format!("still to replace: {}", text::list(&marked)));
        }
        if self.context.args.has("rotate") && !others.is_empty() {
            say(format!(
                "\nAlso to replace, but not used here: {}",
                text::list(&others)
            ));
        }
        if !problems.is_empty() {
            next.push(if self.has_person {
                "run this again when you have the values".to_owned()
            } else {
                "run this on a terminal".to_owned()
            });
        }
        if !without.is_empty() {
            problems.push(format!(
                "no key yet, so no secrets: {}",
                text::list(without)
            ));
            next.extend(
                without
                    .iter()
                    .map(|target| match target.as_str().split_once('@') {
                        Some((user, host)) => {
                            format!("on {host}, as {user}: nix-seal target add {target} --home")
                        }
                        None => format!("on {target}: nix-seal target add {target} --local"),
                    }),
            );
        }
        if problems.is_empty() {
            say(format!("Nothing is missing for {}.", text::list(checked)));
            return Ok(());
        }
        Err(Error::new(problems.join("\n")).next(next.join("\n  ")))
    }
}
