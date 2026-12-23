//! `target add`, `target remove` and `keygen`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use seal_core::{PartyName, RecipientKey, SecretName, TargetIdentity};

use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::repository::{MAX_KEY_FILE, key_file};
use crate::store::{Store, say_next};
use crate::terminal::{print, say};
use crate::text::{self, short};
use crate::{commands, known, process};

/// The default of `nixSeal.identity` on NixOS and nix-darwin.
const MACHINE_KEY: &str = "/var/lib/nix-seal/target.key";
/// The default for Home Manager, below `~/.config/nix-seal`.
const USER_KEY: &str = "target.key";

pub(super) fn add(context: &Context) -> Result<()> {
    let name = commands::party(context)?;
    let mut store = Store::open(context)?;
    let old = check_name(context, &store, &name)?;
    let key = public_key(context, &name)?;
    let new = key.fingerprint();

    let manifest = &store.repository.manifest;
    let mut owners = manifest.targets.iter().filter(|(_, key)| **key == new);
    if let Some((owner, _)) = owners.next() {
        return Err(Error::new(format!(
            "this key belongs to target '{owner}' already ({})",
            short(&new)
        ))
        .next("nix-seal list"));
    }
    let affected = readable_by(&store, &name);
    if let Some(old) = old {
        context.confirm(&format!(
            "Replace the key of {name}?\n  old: {old}\n  new: {}\n  encrypted again: {}\n",
            short(&new),
            text::list(&affected)
        ))?;
    }
    store.write(key_file(&name), key.to_pem().into_bytes());
    store.change_readers(&affected, |repository| {
        repository.manifest.targets.insert(name.clone(), new);
        repository.keys.insert(name.clone(), key);
    })?;
    store.commit(context)?;
    say(format!(
        "Added target {name}, key fingerprint {}.",
        short(&new)
    ));
    let is_user = context.args.has("home") || name.as_str().contains('@');
    let command = if is_user { "keygen --home" } else { "keygen" };
    say(format!(
        "On that machine 'nix-seal {command}' shows the same fingerprint."
    ));
    if affected.is_empty() {
        // The home of a user can belong to a configuration with another name.
        let host = name.as_str();
        let host = if host.contains('@') { "HOST" } else { host };
        say(format!(
            "Next: add what its configuration needs: nix-seal fill {host}\n\
             Or a single secret: nix-seal set SECRET --to {name}"
        ));
    } else {
        say("If someone else may have the old key, also replace the values it could read.");
        say_next(&[name].into());
    }
    Ok(())
}

/// Find mistakes before a key is made or fetched. Gives the old fingerprint.
fn check_name(context: &Context, store: &Store, name: &PartyName) -> Result<Option<String>> {
    let manifest = &store.repository.manifest;
    if manifest.admins.contains_key(name) {
        return Err(Error::new(format!("'{name}' is the name of an admin"))
            .next("choose another name for the target, and set nixSeal.target to it"));
    }
    if !context.args.has("replace") {
        return match manifest.targets.get(name) {
            None => Ok(None),
            Some(key) => Err(Error::new(format!(
                "target '{name}' exists already, key {}",
                short(key)
            ))
            .next("if it has a new key, run the same command with --replace")),
        };
    }
    store.targets([name.as_str()].into_iter())?;
    Ok(manifest.targets.get(name).map(short))
}

fn readable_by(store: &Store, target: &PartyName) -> Vec<SecretName> {
    let secrets = store.repository.manifest.secrets.iter();
    secrets
        .filter(|(_, entry)| entry.targets.contains(target))
        .map(|(name, _)| name.clone())
        .collect()
}

/// Get the public key from the one place that the user named.
fn public_key(context: &Context, name: &PartyName) -> Result<RecipientKey> {
    let args = &context.args;
    let sources = ["local", "home", "ssh", "pem", "create"].map(|option| args.has(option));
    if sources.iter().filter(|given| **given).count() != 1 {
        return Err(
            Error::new("say where the key is: --local, --home, --ssh, --pem or --create")
                .next("nix-seal help target add"),
        );
    }
    let pem = if let Some(destination) = args.value("ssh") {
        process::ssh_public_key(destination, name.as_str().contains('@'))?
    } else if let Some(file) = args.value("pem") {
        seal_fs::read_bounded(Path::new(file), MAX_KEY_FILE)?
    } else if let Some(dir) = args.value("create") {
        return create_for_install(Path::new(dir));
    } else if args.has("home") {
        return create_key(&context.environment.user_file(USER_KEY)?);
    } else if rustix::process::geteuid().is_root() {
        return create_key(Path::new(MACHINE_KEY));
    } else {
        match seal_fs::read_optional(&public_half(Path::new(MACHINE_KEY)), MAX_KEY_FILE)? {
            Some(pem) => pem,
            None => process::sudo_keygen()?,
        }
    };
    RecipientKey::from_pem(&pem).map_err(|error| {
        Error::new(format!("that is not the public key of a target: {error}"))
            .next("print it on the target with: nix-seal keygen")
    })
}

/// A key for a machine that does not exist yet.
fn create_for_install(dir: &Path) -> Result<RecipientKey> {
    let path = dir.join(MACHINE_KEY.trim_start_matches('/'));
    let key = create_key(&path)?;
    let absolute = known::canonical(dir)?;
    let mut parents = Path::new(&absolute).ancestors();
    if parents.any(|parent| parent.join(".git").symlink_metadata().is_ok()) {
        say(format!(
            "Warning: {} is in a Git repository. Do not commit the private key.",
            dir.display()
        ));
    }
    say(format!(
        "Created the private key {}\nInstall with: nixos-anywhere --extra-files {} ...\n\
         Afterwards delete the directory; whoever has this file can read the secrets.",
        path.display(),
        dir.display()
    ));
    Ok(key)
}

pub(super) fn keygen(context: &Context) -> Result<()> {
    let path = match (context.args.value("path"), context.args.has("home")) {
        (Some(_), true) => {
            return Err(
                Error::new("--home and --path exclude each other").next("nix-seal help keygen")
            );
        }
        (Some(path), false) => path.into(),
        (None, true) => context.environment.user_file(USER_KEY)?,
        (None, false) => MACHINE_KEY.into(),
    };
    let key = create_key(&path).map_err(|error| match context.args.value("path") {
        None if !context.args.has("home") => error.next("sudo nix-seal keygen"),
        _ => error,
    })?;
    say(format!(
        "{}\nFingerprint {}",
        path.display(),
        short(&key.fingerprint())
    ));
    print(key.to_pem())
}

/// Create a target key and its public half next to it, whichever is missing.
/// Like `nix-seal-activate keygen`, never replaces a file.
fn create_key(path: &Path) -> Result<RecipientKey> {
    let public = public_half(path);
    let key = match seal_fs::read_private(path, MAX_KEY_FILE) {
        Ok(pem) => TargetIdentity::from_pem(&pem).about(path.display())?,
        Err(error) if error.is_not_found() => {
            let key = TargetIdentity::generate()?;
            if let Some(parent) = path.parent() {
                seal_fs::create_dirs(parent, 0o755)?;
            }
            #[expect(clippy::disallowed_methods, reason = "writes the private key file")]
            seal_fs::write_new(path, key.to_pem()?.expose(), 0o400)?;
            key
        }
        // The key of the machine, read by a normal user: the public half will do.
        Err(error) => {
            let pem = seal_fs::read_optional(&public, MAX_KEY_FILE)?.ok_or(error)?;
            return RecipientKey::from_pem(&pem).about(public.display());
        }
    };
    let pem = key.recipient().to_pem();
    match seal_fs::read_optional(&public, MAX_KEY_FILE)? {
        None => seal_fs::write_new(&public, pem.as_bytes(), 0o444)?,
        Some(found) if found == pem.as_bytes() => {}
        Some(_) => {
            let shown = public.display();
            return Err(Error::new(format!("{shown} belongs to another key"))
                .next(format!("delete it and run this again: rm {shown}")));
        }
    }
    Ok(key.recipient().clone())
}

/// `target.key` gives `target.key.pub`.
fn public_half(path: &Path) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(".pub");
    name.into()
}

pub(super) fn remove(context: &Context) -> Result<()> {
    let name = commands::party(context)?;
    let mut store = Store::open(context)?;
    store.targets([name.as_str()].into_iter())?;
    let affected = readable_by(&store, &name);
    let secrets = if affected.is_empty() {
        "no secrets".to_owned()
    } else {
        text::list(&affected)
    };
    context.confirm(&format!("Remove target {name}, which can read {secrets}?"))?;
    store.change_readers(&affected, |repository| {
        repository.manifest.targets.remove(&name);
        repository.keys.remove(&name);
        for entry in repository.manifest.secrets.values_mut() {
            entry.targets.remove(&name);
        }
    })?;
    store.mark(&affected, &format!("target {name} was removed"));
    store.remove(key_file(&name));
    store.commit(context)?;
    say(format!("Removed target {name}."));
    if !affected.is_empty() {
        say(format!(
            "It may have kept these values, so replace them: {secrets}\n\
             For each machine that uses them: nix-seal fill HOST --rotate"
        ));
    }
    say_next(&[].into());
    Ok(())
}
