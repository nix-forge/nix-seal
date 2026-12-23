//! What the Nix configuration of a machine or home asks for, read with `nix eval`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use seal_core::{Manifest, PartyName, Secret, SecretName, random_hex, random_text};
use serde::Deserialize;

use super::admins::host_name;
use super::secrets::GENERATED;
use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::process;
use crate::terminal::say;

#[expect(
    clippy::disallowed_macros,
    reason = "a Nix function with tests of its own"
)]
const WANTED: &str = include_str!("wanted.nix");

/// The option `nixSeal.wanted` of one machine or home.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wanted {
    target: PartyName,
    /// The ID in the `seal.json` that this configuration uses.
    repository: Option<String>,
    secrets: BTreeMap<String, Wish>,
}

/// What the configuration says about a secret.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Wish {
    pub(super) description: String,
    pub(super) generate: Option<Format>,
    pub(super) optional: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Format {
    Password,
    Hex,
}

impl Format {
    pub(super) fn generate(self) -> seal_core::Result<Secret> {
        match self {
            Self::Password => random_text(GENERATED),
            Self::Hex => random_hex(),
        }
    }
}

/// One secret, wanted by one or more targets.
pub(super) struct Need {
    pub(super) wish: Wish,
    pub(super) targets: BTreeSet<PartyName>,
}

/// What the configurations need from one directory.
#[derive(Default)]
pub(super) struct Needs {
    pub(super) secrets: BTreeMap<SecretName, Need>,
    /// Targets whose wishes are in `secrets`.
    pub(super) targets: BTreeSet<PartyName>,
    /// Targets that nobody can encrypt to yet.
    pub(super) without_key: BTreeSet<PartyName>,
}

impl Needs {
    /// Leaves out the targets of other directories.
    pub(super) fn of(manifest: &Manifest, wanted: Vec<Wanted>) -> Result<Self> {
        let id = manifest.repository.to_string();
        let mut needs = Self::default();
        for wanted in wanted {
            let target = wanted.target;
            if wanted.repository.as_ref() != Some(&id) {
                let reason = match wanted.repository {
                    Some(_) => "it uses the secrets of somebody else",
                    None => "Git knows no seal.json in its nixSeal.directory",
                };
                say(format!("Left out {target}: {reason}."));
            } else if manifest.targets.contains_key(&target) {
                let mut secrets = wanted.secrets.into_iter();
                secrets.try_for_each(|(name, wish)| needs.add(&name, wish, &target))?;
                needs.targets.insert(target);
            } else {
                needs.without_key.insert(target);
            }
        }
        Ok(needs)
    }

    fn add(&mut self, name: &str, wish: Wish, target: &PartyName) -> Result<()> {
        let name = SecretName::parse(name).about(format!("'{}'", name.escape_debug()))?;
        let Some(need) = self.secrets.get_mut(&name) else {
            let targets = [target.clone()].into();
            self.secrets.insert(name, Need { wish, targets });
            return Ok(());
        };
        need.targets.insert(target.clone());
        let known = &mut need.wish;
        known.optional &= wish.optional;
        if known.description.is_empty() {
            known.description = wish.description;
        }
        if let (Some(one), Some(two)) = (known.generate, wish.generate)
            && one != two
        {
            return Err(Error::new(format!(
                "secret '{name}': two targets want it in different formats"
            ))
            .next("give 'generate' the same value for both"));
        }
        known.generate = known.generate.or(wish.generate);
        Ok(())
    }
}

/// HOST, or the names that this machine and this user may have.
pub(super) fn configurations(context: &Context) -> Result<Vec<String>> {
    let Some(name) = context.args.names().first() else {
        let host = host_name();
        return Ok(vec![format!("{}@{host}", context.environment.user), host]
            .into_iter()
            .filter(|name| is_plain(name))
            .collect());
    };
    if is_plain(name) {
        return Ok(vec![name.clone()]);
    }
    let name = name.escape_debug();
    Err(
        Error::new(format!("'{name}' is not the name of a configuration"))
            .next("nix-seal help fill"),
    )
}

/// Without characters that mean something in a Nix string.
fn is_plain(name: &str) -> bool {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "._-+@".contains(c);
    !name.is_empty() && name.chars().all(is_plain)
}

/// Ask Nix what the configurations in a flake need.
pub(super) fn evaluate(flake: &Path, names: &[String]) -> Result<Vec<Wanted>> {
    let shown = names.join(" or ");
    say(format!("Reading the configuration of {shown} ..."));
    let quoted: Vec<String> = names.iter().map(|name| format!("\"{name}\"")).collect();
    let function = format!("({WANTED}) [ {} ]", quoted.join(" "));
    let json = process::nix_eval(flake, &function).map_err(|error| {
        error.next(
            "if Nix says above what is wrong, correct that. If it is about a secret that does not exist yet, \
             declare it, for example: nixSeal.secrets.wifi = { }; In standalone Home Manager, \
             correct every failed assertion first",
        )
    })?;
    let found: Vec<Vec<Wanted>> = serde_json::from_slice(&json)
        .about("the module and this program may have different versions; Nix gave")?;
    let next = "nix-seal fill HOST, with the name of a configuration in flake.nix";
    if found.is_empty() {
        return Err(Error::new(format!("flake.nix has no configuration {shown}")).next(next));
    }
    let wanted: Vec<Wanted> = found.into_iter().flatten().collect();
    if wanted.is_empty() {
        return Err(Error::new(format!(
            "neither {shown} nor a home in it sets nixSeal.directory"
        ))
        .next(
            "import the module there and add the lines that 'nix-seal init' printed; standalone \
             Home Manager needs nixSeal.target too",
        ));
    }
    Ok(wanted)
}
