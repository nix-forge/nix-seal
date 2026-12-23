//! `check` and `list`: read the directory without a private key.

use seal_core::PartyName;

use crate::context::Context;
use crate::error::Result;
use crate::repository::Repository;
use crate::terminal::{print, say};
use crate::text::{self, short};
use crate::{known, process};

pub(super) fn check(context: &Context) -> Result<()> {
    let dir = context.dir()?;
    process::refuse_conflict(&dir)?;
    let repository = Repository::load(dir)?;
    repository.verify_all()?;
    known::warn(context, &repository)?;
    process::note_unstaged(&repository.dir);
    let manifest = &repository.manifest;
    say(format!(
        "OK. Secrets: {}, targets: {}, admins: {}. State number {}.\n\
         Signed by '{}', fingerprint {}",
        manifest.secrets.len(),
        manifest.targets.len(),
        manifest.admins.len(),
        manifest.serial,
        repository.signer,
        repository.signer_fingerprint
    ));
    let marked = manifest
        .secrets
        .iter()
        .filter(|(_, entry)| entry.rotate.is_some());
    let marked = text::list(marked.map(|(name, _)| name));
    if !marked.is_empty() {
        say(format!(
            "Values to replace: {marked}\n\
             For each machine that uses them: nix-seal fill HOST --rotate"
        ));
    }
    Ok(())
}

pub(super) fn list(context: &Context) -> Result<()> {
    let repository = Repository::load(context.dir()?)?;
    let manifest = &repository.manifest;
    let mut rows = Vec::new();
    for (name, entry) in &manifest.secrets {
        let readers = text::readers(&entry.targets);
        let rotate = entry.rotate.as_ref();
        let rotate = rotate.map_or(String::new(), |reason| format!("  REPLACE: {reason}"));
        rows.push([name.to_string(), readers, entry.updated.clone() + &rotate]);
    }
    let mut out = section(
        "Secrets",
        "none; add one: nix-seal set NAME --to TARGET",
        &rows,
    );

    let party = |(name, key): (&PartyName, _)| [name.to_string(), short(key), String::new()];
    let targets: Vec<_> = manifest.targets.iter().map(party).collect();
    let hint = "none; add this machine: nix-seal target add NAME --local";
    out += &section("Targets", hint, &targets);
    let admins = manifest
        .admins
        .iter()
        .map(|(name, admin)| (name, &admin.signing));
    let admins: Vec<_> = admins.map(party).collect();
    out += &section("Admins", "", &admins);
    let key = short(&repository.signer_fingerprint);
    print(out.trim_start())?;
    print(format!("\nSigned by '{}' ({key}).\n", repository.signer))?;
    known::warn(context, &repository)
}

/// A title and aligned rows, or `empty`.
fn section(title: &str, empty: &str, rows: &[[String; 3]]) -> String {
    let width = |column: fn(&[String; 3]) -> &String| {
        rows.iter().map(|row| column(row).len()).max().unwrap_or(0)
    };
    let first = width(|[first, _, _]| first);
    let second = width(|[_, second, _]| second);
    let lines = rows.iter().map(|[name, middle, last]| {
        let row = format!("  {name:first$}  {middle:second$}  {last}");
        row.trim_end().to_owned() + "\n"
    });
    let body: String = lines.collect();
    if body.is_empty() {
        return format!("\n{title}:\n  {empty}\n");
    }
    format!("\n{title}:\n{body}")
}
