//! `set`, `edit`, `show`, `grant`, `revoke` and `remove`.

use std::collections::BTreeSet;

use seal_core::{PartyName, Secret, SecretName};

use crate::args::SIGNALS_IGNORED;
use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::store::{Store, say_next};
use crate::terminal::{self, say};
use crate::{editor, process, repository, text};

/// Length of a generated value: more than 190 bits.
pub(super) const GENERATED: usize = 32;

fn parse(name: &str) -> Result<SecretName> {
    SecretName::parse(name).about(format!("'{}'", name.escape_debug()))
}

fn name(context: &Context) -> Result<SecretName> {
    parse(context.args.name())
}

fn names(context: &Context) -> Result<BTreeSet<SecretName>> {
    context
        .args
        .names()
        .iter()
        .map(|name| parse(name))
        .collect()
}

pub(super) fn set(context: &Context) -> Result<()> {
    let name = name(context)?;
    let mut store = Store::open(context)?;
    let targets = new_readers(context, &store, &name)?;
    let is_new = store.prepare(&name, targets)?;
    let value = new_value(context, &name)?;
    save(context, store, &name, &value, is_new)
}

/// The targets after `--to`. For a new secret without any, ask who needs it:
/// otherwise no machine could read it.
fn new_readers(context: &Context, store: &Store, name: &SecretName) -> Result<BTreeSet<PartyName>> {
    let manifest = &store.repository.manifest;
    let is_settled = context.args.has("to")
        || context.args.has("yes")
        || manifest.secrets.contains_key(name)
        || manifest.targets.is_empty();
    if is_settled {
        return store.targets(context.args.values("to"));
    }
    let answer = terminal::prompt(&format!(
        "{name} is new. Who needs it? Targets: {}\nNames, or Enter for nobody yet: ",
        text::list(manifest.targets.keys())
    ))?;
    let words = answer.iter().flat_map(|answer| answer.split([' ', ',']));
    // Without the answer: it can be the value, typed too early.
    let words: Vec<&str> = words.filter(|word| !word.is_empty()).collect();
    if !words
        .iter()
        .all(|word| manifest.targets.contains_key(*word))
    {
        return Err(
            Error::new("not all of these are names of targets; nothing was changed")
                .next(format!("nix-seal set {name} --to TARGET")),
        );
    }
    store.targets(words.into_iter())
}

fn new_value(context: &Context, name: &SecretName) -> Result<Secret> {
    let value = if context.args.has("generate") {
        seal_core::random_text(GENERATED)?
    } else if terminal::is_interactive() {
        terminal::prompt_hidden(&format!(
            "Value of {name} (hidden, one line; for more lines use 'nix-seal edit')"
        ))?
    } else {
        terminal::read_piped_value()?
    };
    if value.is_empty() {
        return Err(Error::new("the value is empty; nothing was changed")
            .next(format!("nix-seal set {name}")));
    }
    Ok(value)
}

fn save(
    context: &Context,
    mut store: Store,
    name: &SecretName,
    value: &Secret,
    is_new: bool,
) -> Result<()> {
    store.seal(name, value)?;
    let targets = store.entry(name)?.targets.clone();
    store.commit(context)?;
    let readers = text::readers(&targets);
    let verb = if is_new { "Created" } else { "Replaced" };
    say(format!("{verb} {name}. Readers: {readers}."));
    if targets.is_empty() {
        say(format!(
            "To give it to a machine: nix-seal grant {name} --to TARGET"
        ));
    }
    say_next(&targets);
    Ok(())
}

pub(super) fn edit(context: &Context) -> Result<()> {
    if !context.args.has(SIGNALS_IGNORED) {
        return Err(process::restart_ignoring_interrupts());
    }
    let name = name(context)?;
    let mut store = Store::open(context)?;
    let targets = new_readers(context, &store, &name)?;
    let exists = store.repository.manifest.secrets.contains_key(&name);
    let old = exists.then(|| store.value(&name)).transpose()?;
    store.prepare(&name, targets)?;
    match editor::edit(&context.environment, &name, old.as_ref())? {
        Some(value) if !value.is_empty() => save(context, store, &name, &value, old.is_none()),
        Some(_) => Err(Error::new("the text is empty; nothing was changed")
            .next(format!("to delete the secret: nix-seal remove {name}"))),
        None => {
            say("The text is the same; nothing was changed.\n\
                 If your editor returned at once, tell it to wait: EDITOR='code --wait'");
            Ok(())
        }
    }
}

pub(super) fn show(context: &Context) -> Result<()> {
    let name = name(context)?;
    terminal::print_secret(&Store::open_to_read(context)?.value(&name)?)
}

pub(super) fn grant(context: &Context) -> Result<()> {
    let mut names = names(context)?;
    let mut store = Store::open(context)?;
    let targets = store.targets(context.args.values("to"))?;
    require(&targets, "--to TARGET", "grant")?;
    for name in &names {
        store.entry(name)?;
    }
    let secrets = &store.repository.manifest.secrets;
    let has_all = |name: &SecretName| {
        secrets
            .get(name)
            .is_some_and(|entry| targets.is_subset(&entry.targets))
    };
    names.retain(|name| !has_all(name));
    if names.is_empty() {
        say(format!(
            "Nothing to do: {} can read it already.",
            text::list(&targets)
        ));
        return Ok(());
    }
    let keys = &store.repository.manifest.targets;
    let shown = targets.iter().filter_map(|target| {
        let key = text::short(keys.get(target)?);
        Some(format!("{target} (key {key})"))
    });
    let shown = text::list(shown);
    change_targets(&mut store, &names, |present| {
        present.extend(targets.iter().cloned());
    })?;
    store.commit(context)?;
    say(format!(
        "{} can now be read by {shown}.",
        text::list(&names)
    ));
    say_next(&targets);
    Ok(())
}

pub(super) fn revoke(context: &Context) -> Result<()> {
    let names = names(context)?;
    let mut store = Store::open(context)?;
    let targets = store.targets(context.args.values("from"))?;
    require(&targets, "--from TARGET", "revoke")?;
    let list = text::list(&targets);
    for name in &names {
        let present = &store.entry(name)?.targets;
        if !targets.is_subset(present) {
            let readers = text::readers(present);
            let problem = format!("{name} is not granted to {list}; readers: {readers}");
            return Err(Error::new(problem).next("nix-seal list"));
        }
    }
    let changed = change_targets(&mut store, &names, |present| {
        present.retain(|target| !targets.contains(target));
    })?;
    store.mark(&changed, "access was revoked");
    store.commit(context)?;
    let names = text::list(&names);
    say(format!(
        "{list} can no longer read new versions of {names}.\n\
         They may have kept the value, so replace it: nix-seal fill HOST --rotate, for the \
         others that use it, or nix-seal set NAME"
    ));
    say_next(&targets);
    Ok(())
}

fn change_targets(
    store: &mut Store,
    names: &BTreeSet<SecretName>,
    change: impl Fn(&mut BTreeSet<PartyName>),
) -> Result<Vec<SecretName>> {
    let names: Vec<SecretName> = names.iter().cloned().collect();
    store.change_readers(&names, |repository| {
        for (name, entry) in &mut repository.manifest.secrets {
            if names.contains(name) {
                change(&mut entry.targets);
            }
        }
    })?;
    Ok(names)
}

fn require<T>(targets: &BTreeSet<T>, option: &str, command: &str) -> Result<()> {
    if targets.is_empty() {
        return Err(
            Error::new(format!("{option} is missing")).next(format!("nix-seal help {command}"))
        );
    }
    Ok(())
}

pub(super) fn remove(context: &Context) -> Result<()> {
    let name = name(context)?;
    let mut store = Store::open(context)?;
    let targets = store.entry(&name)?.targets.clone();
    let readers = text::readers(&targets);
    context.confirm(&format!("Delete {name}? Readers: {readers}."))?;
    store.repository.manifest.secrets.remove(&name);
    store.remove(repository::secret_file(&name));
    store.commit(context)?;
    say(format!(
        "Deleted {name}. Git history still holds it, encrypted.\n\
         Remove it from your Nix configuration too if it is named there."
    ));
    say_next(&targets);
    Ok(())
}
