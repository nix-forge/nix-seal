//! `init`, `recover`, `admin remove` and `recovery replace`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use seal_core::{
    Digest, Manifest, PartyName, Recovery, RecoveryCode, RepositoryId, SecretName, TargetIdentity,
};

use crate::admin::AdminKey;
use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::repository::{
    GIT_ATTRIBUTES, GIT_ATTRIBUTES_CONTENT, RECOVERY_PRIVATE, RECOVERY_PUBLIC, Repository,
    fixed_files, key_file, restore_hint, strays,
};
use crate::store::{self, Store, open_repository};
use crate::terminal::{self, say};
use crate::text::{self, short};
use crate::{commands, known};

pub(super) fn init(context: &Context) -> Result<()> {
    let dir = context.new_dir()?;
    let name = admin_name(context, |_| false)?;
    seal_fs::create_dirs(&dir, 0o755)?;
    let lock = store::lock(&dir)?;
    // Do not mix with another tool. What an interrupted `init` left is fine.
    let mut expected = fixed_files();
    expected.insert(key_file(&name));
    let foreign = strays(&dir, "", &expected)?;
    if !foreign.is_empty() {
        return Err(Error::new(format!(
            "{} holds other files, for example {}",
            dir.display(),
            text::list(foreign.iter().take(5))
        ))
        .next("choose another name: nix-seal init NAME"));
    }

    let id = RepositoryId::generate()?;
    let key = AdminKey::create(context, id)?;
    let own = key.entry();
    let public = key.public_pem();
    let recipient = key.encryption.recipient().clone();
    let repository = Repository {
        manifest: Manifest {
            admins: [(name.clone(), own.clone())].into(),
            // `commit_with_new_code` puts the real key here.
            recovery: Recovery {
                encryption: own.encryption,
                file: Digest::of(b""),
            },
            repository: id,
            // The first commit makes it 1.
            serial: 0,
            targets: BTreeMap::new(),
            secrets: BTreeMap::new(),
        },
        sha512: Digest::of(b""),
        signer: name.clone(),
        signer_fingerprint: own.signing,
        keys: [(name.clone(), recipient.clone())].into(),
        recovery: recipient,
        dir: dir.clone(),
    };
    let mut store = Store::new(context, repository, key, Some(lock));
    store.write(GIT_ATTRIBUTES.into(), GIT_ATTRIBUTES_CONTENT.into());
    store.write(key_file(&name), public.into());
    let result = commit_with_new_code(context, store, |_| {});
    result.inspect_err(|_| AdminKey::discard(context, id))?;

    let shown = dir.display();
    say(format!(
        "\nCreated {shown} with admin '{name}'. Only you can read what is in it, also when\n\
         somebody else has secrets beside it.\n\n\
         Add this to the Nix configuration of your machines and homes. The path starts at the\n\
         file that you write it in:\n\n  \
         nixSeal = {{\n    directory = ./{};\n    trustedSigners = [ \"{}\" ];\n  }};\n\n\
         Next: add this machine: nix-seal target add {} --local",
        name_in_nix(&dir),
        own.signing,
        host_name()
    ));
    Ok(())
}

/// The last part of the path, with `secrets/` if that is where the directory is.
fn name_in_nix(dir: &Path) -> String {
    let parent = dir.parent().filter(|parent| parent.ends_with("secrets"));
    let parts = [parent.and_then(Path::file_name), dir.file_name()];
    let parts = parts.into_iter().flatten();
    parts.collect::<PathBuf>().display().to_string()
}

/// Make a recovery key with a new code, encrypt every secret to it instead of
/// the old one, show the code and commit.
fn commit_with_new_code(
    context: &Context,
    mut store: Store,
    change: impl FnOnce(&mut Repository),
) -> Result<()> {
    let is_first = store.repository.manifest.serial == 0;
    if !is_first {
        say("Keep the old recovery code until this command reports success.\n");
    }
    let key = TargetIdentity::generate()?;
    let code = RecoveryCode::generate()?;
    let file = key.to_encrypted_pem(code.as_password())?;
    let public = key.recipient().clone();
    let recovery = Recovery {
        encryption: public.fingerprint(),
        file: Digest::of(&file),
    };
    store.write(RECOVERY_PUBLIC.into(), public.to_pem().into());
    store.write(RECOVERY_PRIVATE.into(), file);
    let secrets: Vec<SecretName> = store.repository.manifest.secrets.keys().cloned().collect();
    store.change_readers(&secrets, |repository| {
        change(repository);
        repository.manifest.recovery = recovery;
        repository.recovery = public;
    })?;
    // Before the last step: a repository whose code nobody saw is worthless,
    // while a code without a repository harms nobody. Only on stdout.
    say("Your recovery code. It is shown only now:\n");
    terminal::print_secret(code.as_password())?;
    say(
        "\n\nPrint it or write it down, and keep it away from this computer. With it and the \
         repository\nyou can restore everything; so can anyone else who has both.",
    );
    let result = store.commit(context);
    if result.is_err() {
        say("The recovery code above is void: the change failed.");
    } else if !is_first {
        say("\nSuccess: the new recovery code is valid now, instead of the old one.");
    }
    result.map(drop)
}

/// `--name`, or a free name made from the host name. Not the host name itself:
/// that is the usual name of the target, and both share `keys/`.
fn admin_name(context: &Context, is_taken: impl Fn(&PartyName) -> bool) -> Result<PartyName> {
    let first = match context.args.value("name") {
        Some(name) => name.to_owned(),
        None => format!("{}-admin", host_name()),
    };
    let mut name = PartyName::parse(&first).about(format!("the name '{first}'"))?;
    let mut others = 2_u32..;
    while is_taken(&name) {
        if context.args.has("name") {
            return Err(Error::new(format!("the name '{name}' is taken"))
                .next("choose another name, or leave --name out"));
        }
        let number = others.next().unwrap_or_default();
        name = PartyName::parse(&format!("{first}-{number}"))?;
    }
    Ok(name)
}

/// The host name as NixOS uses it for `nixSeal.target`, if it is a valid name.
pub(super) fn host_name() -> String {
    let system = rustix::system::uname();
    let name = system.nodename().to_str().unwrap_or("");
    let name = name.split('.').next().unwrap_or("").to_lowercase();
    PartyName::parse(&name).map_or("computer".to_owned(), String::from)
}

/// Make this computer an admin with the recovery key.
///
/// The code is no proof that the repository is genuine: a forger can keep the
/// real recovery key. So `known::accept` comes first. On a new computer it asks
/// the user to compare the signer with `nixSeal.trustedSigners`, from a copy of
/// the configuration that is trusted for another reason than coming with these
/// files.
pub(super) fn recover(context: &Context) -> Result<()> {
    let (lock, mut repository) = open_repository(context)?;
    let id = repository.manifest.repository;
    refuse_second_key(context, &context.identity_path(id)?)?;
    let name = admin_name(context, |name| repository.keys.contains_key(name))?;
    known::accept(context, &mut repository)?;

    let recovery = unlock_recovery(&repository)?;
    let key = AdminKey::create(context, id)?;
    let own = key.entry();
    let manifest = &repository.manifest;
    let secrets: Vec<SecretName> = manifest.secrets.keys().cloned().collect();
    let others = text::list(manifest.admins.keys());
    let targets = manifest.targets.keys().cloned().collect();
    let public = key.public_pem();
    let recipient = key.encryption.recipient().clone();
    let key = AdminKey {
        encryption: recovery,
        signing: key.signing,
    };
    let mut store = Store::new(context, repository, key, Some(lock));
    store.write(key_file(&name), public.into());
    let changed = store.change_readers(&secrets, |repository| {
        repository.manifest.admins.insert(name.clone(), own.clone());
        repository.keys.insert(name.clone(), recipient);
    });
    let result = changed.and_then(|()| store.commit(context));
    result.inspect_err(|_| AdminKey::discard(context, id))?;
    say(format!(
        "This computer is now admin '{name}'.\n\n\
         Add it to your Nix configuration, or the machines refuse what it signs:\n\n  \
         nixSeal.trustedSigners = [ ... \"{}\" ];\n\n\
         If the key of another admin is lost, remove it: nix-seal admin remove NAME ({others})",
        own.signing
    ));
    store::say_next(&targets);
    Ok(())
}

/// Never use a key again that is here already. The ID may be forged: a signature
/// with this key would then count in the repository that the ID belongs to.
fn refuse_second_key(context: &Context, path: &Path) -> Result<()> {
    let is_free = |path: &Path| path.symlink_metadata().is_err();
    if is_free(path) {
        return Ok(());
    }
    let shown = path.display();
    if context.has_own_identity() {
        // It may well be the key of another repository, so never say to move it.
        return Err(
            Error::new(format!("there is a key in {shown} already")).next(
                "each repository needs its own key: choose a file that does not exist with \
             --identity, or unset NIX_SEAL_IDENTITY",
            ),
        );
    }
    // Not over an older key that was moved away.
    let mut backups = (1_u32..).map(|number| format!("{shown}.old{number}"));
    let backup = backups.find(|name| is_free(Path::new(name)));
    Err(Error::new(format!(
        "this computer has an admin key for this repository already: {shown}"
    ))
    .next(format!(
        "nix-seal list\n  \
         Only if the key is damaged, was removed from the admins of this repository, or is left \
         from\n  a 'recover' that was interrupted:\n  \
         mv {} {} && nix-seal recover",
        text::quote(&shown.to_string()),
        text::quote(&backup.unwrap_or_default())
    )))
}

fn unlock_recovery(repository: &Repository) -> Result<TargetIdentity> {
    // Before the question: the user must not doubt the code when the file is bad.
    let pem = repository.recovery_file();
    let pem = pem.map_err(|error| error.next(restore_hint(&repository.dir)))?;
    let typed = if terminal::is_interactive() {
        terminal::prompt_hidden("Recovery code")?
    } else {
        terminal::read_piped_secret()?
    };
    let code = RecoveryCode::parse(&typed)?;
    let next = "check that this is the newest code of this repository";
    let key = TargetIdentity::from_encrypted_pem(&pem, code.as_password()).or(Err(Error::new(
        "this recovery code does not open the recovery key",
    )
    .next(next)))?;
    // Decryption proves nothing about the key, so compare it with the manifest.
    if key.recipient().fingerprint() != repository.manifest.recovery.encryption {
        return Err(Error::new("the recovery key is not the one in seal.json").next(next));
    }
    Ok(key)
}

pub(super) fn remove(context: &Context) -> Result<()> {
    let name = commands::party(context)?;
    let mut store = Store::open(context)?;
    let removed = check_removal(&store, &name)?;
    let own = store.own_fingerprint();
    let targets = store.repository.manifest.targets.keys().cloned().collect();
    context.confirm(&format!(
        "Remove admin {name} (signing key {}), mark all {} secrets for replacement, and make a \
         new recovery code?",
        short(&removed),
        store.repository.manifest.secrets.len()
    ))?;
    store.mark_all(&format!("admin {name} was removed"));
    store.remove(key_file(&name));
    // Whoever has the old key may have the code too, and could go on reading.
    commit_with_new_code(context, store, |repository| {
        repository.manifest.admins.remove(&name);
        repository.keys.remove(&name);
    })?;
    say(format!(
        "\nRemoved admin {name}.\n\n\
         In nixSeal.trustedSigners of your Nix configuration\n  \
         delete \"{removed}\"\n  keep   \"{own}\"\n\n\
         On your other admin computers: git pull, then\n  nix-seal list --signer {own}\n\
         Until then they accept what {name} signs.\n\
         The old key could read everything, so replace every value. For each machine:\n  \
         nix-seal fill HOST --rotate"
    ));
    store::say_next(&targets);
    Ok(())
}

pub(super) fn replace_code(context: &Context) -> Result<()> {
    let mut store = Store::open(context)?;
    let targets = store.repository.manifest.targets.keys().cloned().collect();
    context.confirm("Make a new recovery code? The present one will not open new values.")?;
    let leaked = context.args.has("leaked");
    if leaked {
        store.mark_all("the recovery code leaked");
    }
    commit_with_new_code(context, store, |_| {})?;
    say(if leaked {
        "\nThe old code opens every value up to now, so replace each one. For each machine:\n  \
         nix-seal fill HOST --rotate"
    } else {
        "\nThe old code still opens the versions in Git history. If someone else may have it, run\n\
         nix-seal recovery replace --leaked"
    });
    store::say_next(&targets);
    Ok(())
}

/// The signing key of an admin that may be removed.
///
/// Never this computer's own key: it signs the result, and a manifest must be
/// signed by one of its admins. So the last admin cannot be removed either.
fn check_removal(store: &Store, name: &PartyName) -> Result<Digest> {
    let admins = &store.repository.manifest.admins;
    let Some(admin) = admins.get(name) else {
        return Err(Error::new(format!("there is no admin '{name}'")).next("nix-seal list"));
    };
    if admin.signing != store.own_fingerprint() {
        return Ok(admin.signing);
    }
    let next = if admins.len() == 1 {
        "it is the only admin; first make another computer an admin with: nix-seal recover"
    } else {
        "run the same command on the computer of another admin"
    };
    Err(Error::new(format!("'{name}' is the admin key of this computer")).next(next))
}
