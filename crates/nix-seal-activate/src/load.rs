//! From the document to verified plaintext in memory. Writes nothing.

use std::collections::BTreeMap;
use std::path::Path;

use seal_core::{
    Digest, Envelope, MAX_ENVELOPE, MAX_MANIFEST, MAX_RENDERED, Manifest, Secret, SecretName,
    SignerKey, TargetIdentity, Template,
};

use crate::accounts;
use crate::document::{Document, Entry};
use crate::error::{Error, Result};

/// Larger than any key file or signature.
const MAX_KEY: usize = 64 * 1024;

/// Most that one document may deliver, counted in whole pages as a RAM disk does.
/// `mount` makes one of 16 MiB for `system` and `users`. While one of them is
/// replaced it holds three generations, so this limit makes `check` find out what
/// would not fit.
pub(crate) const MAX_TOTAL: usize = 5 * 1024 * 1024;

/// A file ready to be written.
pub(crate) struct File<'d> {
    /// `secrets/NAME` or `templates/NAME`.
    pub(crate) path: String,
    pub(crate) content: Secret,
    pub(crate) owner: (u32, u32),
    pub(crate) entry: &'d Entry,
}

/// Verify and decrypt everything and look up the owners.
pub(crate) fn load(document: &Document) -> Result<Vec<File<'_>>> {
    let mut problems = Problems::default();
    let (values, rendered) = decrypt(document, &mut problems)?;
    let mut files = Vec::new();
    for (kind, entries, mut contents) in [
        ("secret", &document.secrets, values),
        ("template", &document.templates, rendered),
    ] {
        for entry in entries {
            let owner = problems.keep(kind, entry, accounts::owner(entry));
            // What is missing here is listed in `problems` already.
            if let (Some(owner), Some(content)) = (owner, contents.remove(&entry.name)) {
                files.push(File {
                    path: format!("{kind}s/{}", entry.name),
                    content,
                    owner,
                    entry,
                });
            }
        }
    }
    problems.into_result()?;
    Ok(files)
}

/// Verify and decrypt everything, then forget it. Does not look at owners: the
/// switch that follows may be about to create them.
pub(crate) fn check(document: &Document) -> Result<()> {
    let mut problems = Problems::default();
    decrypt(document, &mut problems)?;
    problems.into_result()
}

/// Collects what is wrong with single entries, so that one run names them all.
#[derive(Default)]
struct Problems(Vec<(String, Error)>);

impl Problems {
    fn keep<T>(&mut self, kind: &str, entry: &Entry, result: Result<T>) -> Option<T> {
        result
            .map_err(|error| self.0.push((format!("{kind} {}", entry.name), error)))
            .ok()
    }

    fn into_result(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Entries(self.0))
        }
    }
}

type Values = BTreeMap<SecretName, Secret>;

/// The secrets and the rendered templates that are in order.
fn decrypt(document: &Document, problems: &mut Problems) -> Result<(Values, Values)> {
    let manifest = read_manifest(document)?;
    let mut values = Values::new();
    // Without secrets, the target needs no key and need not be enrolled.
    if !document.secrets.is_empty() {
        let identity = read_identity(document, &manifest)?;
        for entry in &document.secrets {
            let value = open_secret(entry, document, &manifest, &identity);
            if let Some(value) = problems.keep("secret", entry, value) {
                values.insert(entry.name.clone(), value);
            }
        }
    }
    let mut rendered = Values::new();
    for entry in &document.templates {
        if let Some(text) = problems.keep("template", entry, render(entry, &values)) {
            rendered.insert(entry.name.clone(), text);
        }
    }
    let page = rustix::param::page_size();
    let sizes = values.values().chain(rendered.values()).map(Secret::len);
    let total = sizes.map(|len| len.next_multiple_of(page)).sum();
    if total > MAX_TOTAL {
        let error = Error::TooMuch {
            total,
            max: MAX_TOTAL,
        };
        problems.0.push(("all files together".to_owned(), error));
    }
    Ok((values, rendered))
}

/// Nothing in the manifest is looked at before a trusted signature is found.
fn read_manifest(document: &Document) -> Result<Manifest> {
    let mut signers = Vec::new();
    for path in &document.signers {
        let pem = seal_fs::read_bounded(path, MAX_KEY)?;
        let signer = SignerKey::from_party_pem(&pem).map_err(content(path))?;
        // The file names the key, but only the fingerprint makes it trusted.
        if document.trusted_signers.contains(&signer.fingerprint()) {
            signers.push(signer);
        }
    }
    if signers.is_empty() {
        return Err(Error::NoTrustedSigner);
    }
    let bytes = seal_fs::read_bounded(&document.manifest, MAX_MANIFEST)?;
    let signature = seal_fs::read_bounded(&document.signature, MAX_KEY)?;
    Manifest::verify(&bytes, &signature, &signers).map_err(content(&document.manifest))
}

fn read_identity(document: &Document, manifest: &Manifest) -> Result<TargetIdentity> {
    let (path, target) = (&document.identity, &document.target);
    let enrolled = manifest
        .targets
        .get(target)
        .ok_or_else(|| Error::NotEnrolled(target.clone()))?;
    let pem = seal_fs::read_private(path, MAX_KEY).map_err(|error| {
        if error.is_not_found() {
            Error::NoIdentity {
                path: path.clone(),
                target: target.clone(),
            }
        } else {
            error.into()
        }
    })?;
    let identity = TargetIdentity::from_pem(&pem).map_err(content(path))?;
    if identity.recipient().fingerprint() != *enrolled {
        return Err(Error::WrongIdentity {
            path: path.clone(),
            target: target.clone(),
        });
    }
    Ok(identity)
}

fn open_secret(
    entry: &Entry,
    document: &Document,
    manifest: &Manifest,
    identity: &TargetIdentity,
) -> Result<Secret> {
    let (name, path) = (&entry.name, &entry.file);
    let record = manifest
        .secrets
        .get(name)
        .ok_or_else(|| seal_core::Error::UnknownSecret(name.clone()))?;
    if !record.targets.contains(&document.target) {
        return Err(Error::NotGranted(document.target.clone()));
    }
    let bytes = seal_fs::read_bounded(path, MAX_ENVELOPE)?;
    if Digest::of(&bytes) != record.sha512 {
        return Err(Error::Hash(path.clone()));
    }
    let envelope = Envelope::parse(&bytes).map_err(content(path))?;
    if envelope.key_ids() != manifest.expected_key_ids(name)? {
        return Err(Error::Recipients(path.clone()));
    }
    envelope.open(name, identity).map_err(content(path))
}

fn render(entry: &Entry, values: &Values) -> Result<Secret> {
    let bytes = seal_fs::read_bounded(&entry.file, MAX_RENDERED)?;
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(Error::NotText(entry.file.clone()));
    };
    let template = Template::parse(&text).map_err(content(&entry.file))?;
    Ok(template.render(values)?)
}

/// For `map_err`: says which file was refused.
fn content(path: &Path) -> impl FnOnce(seal_core::Error) -> Error {
    move |reason| Error::Content {
        path: path.to_owned(),
        reason,
    }
}
