//! The JSON document that Nix writes for each instance. All of it is public.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use seal_core::{Digest, PartyName, SecretName};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};

use crate::error::{Error, Result};

const MAX_DOCUMENT: usize = 4 * 1024 * 1024;
const VERSION: u32 = 1;

/// What to deliver, and what to verify it against.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Document {
    version: u32,
    pub(crate) target: PartyName,
    pub(crate) manifest: PathBuf,
    pub(crate) signature: PathBuf,
    pub(crate) signers: Vec<PathBuf>,
    pub(crate) trusted_signers: Vec<Digest>,
    pub(crate) identity: PathBuf,
    pub(crate) root: PathBuf,
    pub(crate) instance: String,
    pub(crate) secrets: Vec<Entry>,
    pub(crate) templates: Vec<Entry>,
}

/// One file to deliver.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    /// Templates follow the rules of secret names too, because both are paths.
    pub(crate) name: SecretName,
    /// The envelope or the template text.
    pub(crate) file: PathBuf,
    /// `None` keeps the running user.
    #[serde(deserialize_with = "nullable")]
    pub(crate) owner: Option<String>,
    #[serde(deserialize_with = "nullable")]
    pub(crate) group: Option<String>,
    #[serde(deserialize_with = "mode")]
    pub(crate) mode: u32,
    pub(crate) restart: Vec<String>,
    pub(crate) reload: Vec<String>,
}

impl Document {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let bytes = seal_fs::read_bounded(path, MAX_DOCUMENT)?;
        let invalid = |reason| Error::Document {
            path: path.to_owned(),
            reason,
        };
        let document: Self =
            serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
        document.check().map_err(invalid)?;
        Ok(document)
    }

    fn check(&self) -> std::result::Result<(), String> {
        if self.version != VERSION {
            return Err(format!("version {} is not supported", self.version));
        }
        // Part of file names, where `-` ends it.
        if self.instance.is_empty() || !self.instance.bytes().all(|c| c.is_ascii_lowercase()) {
            return Err("instance must be a lowercase word".to_owned());
        }
        check_names(&self.secrets)?;
        check_names(&self.templates)?;
        // Each unit becomes a word on a line of output.
        let entries = self.secrets.iter().chain(&self.templates);
        let mut units = entries.flat_map(|entry| entry.restart.iter().chain(&entry.reload));
        match units.find(|unit| {
            unit.is_empty() || unit.contains(|c: char| c.is_whitespace() || c.is_control())
        }) {
            Some(unit) => Err(format!("{unit:?} is not a unit name")),
            None => Ok(()),
        }
    }
}

/// Names are paths, so each is used once and none is a directory of another.
fn check_names(entries: &[Entry]) -> std::result::Result<(), String> {
    let mut names = BTreeSet::new();
    for entry in entries {
        if !names.insert(entry.name.as_str()) {
            return Err(format!("{} is listed twice", entry.name));
        }
    }
    let is_below_another = |name: &&str| {
        name.match_indices('/')
            .filter_map(|(end, _)| name.get(..end))
            .any(|directory| names.contains(directory))
    };
    match names.iter().find(|name| is_below_another(name)) {
        Some(name) => Err(format!("{name} lies below another name")),
        None => Ok(()),
    }
}

/// Unlike a plain `Option`, this makes the field itself required, so that a
/// forgotten owner is an error.
fn nullable<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(input)
}

/// `0` and three octal digits, so no set-user-ID bits.
fn mode<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<u32, D::Error> {
    let text = String::deserialize(input)?;
    let valid =
        text.len() == 4 && text.starts_with('0') && text.bytes().all(|c| matches!(c, b'0'..=b'7'));
    valid
        .then(|| u32::from_str_radix(&text, 8).ok())
        .flatten()
        .ok_or_else(|| D::Error::custom("a mode must be 0 and three octal digits"))
}

#[cfg(test)]
mod tests;
