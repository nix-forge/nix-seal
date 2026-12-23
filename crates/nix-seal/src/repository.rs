//! The secrets directory, read and checked. Needs no private key.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use seal_core::{
    Digest, Envelope, MAX_ENVELOPE, MAX_MANIFEST, Manifest, PartyName, RecipientKey, SecretEntry,
    SecretName, SignerKey,
};

use crate::admin::AdminKey;
use crate::error::{Context as _, Error, Result};
use crate::text;

pub(crate) const MANIFEST: &str = "seal.json";
pub(crate) const SIGNATURE: &str = "seal.json.sig";
pub(crate) const RECOVERY_PUBLIC: &str = "keys/recovery.pem";
pub(crate) const RECOVERY_PRIVATE: &str = "keys/recovery.key.pem";
pub(crate) const GIT_ATTRIBUTES: &str = ".gitattributes";
/// Git must neither convert nor merge signed files, whatever the attributes of
/// the directories above say. The last lines keep `git diff` readable.
pub(crate) const GIT_ATTRIBUTES_CONTENT: &str = "* -text -filter -ident -working-tree-encoding -merge\n\
     *.json diff\n*.cms -diff\n*.sig -diff\n";
/// Three public keys in PEM have about 6,000 bytes.
pub(crate) const MAX_KEY_FILE: usize = 64 * 1024;

/// How to get back to the last complete state. Every command stages what it
/// wrote, so the Git index holds it even without a commit.
pub(crate) fn restore_hint(dir: &Path) -> String {
    let dir = text::quote(&dir.display().to_string());
    format!(
        "undo changes since the last command with: git restore -- {dir}\n      \
         or see who made them with: git log -- {dir}"
    )
}

pub(crate) fn key_file(party: &PartyName) -> String {
    format!("keys/{party}.pem")
}

pub(crate) fn secret_file(name: &SecretName) -> String {
    format!("files/{name}.cms")
}

/// A secrets directory with a valid manifest.
pub(crate) struct Repository {
    pub(crate) dir: PathBuf,
    pub(crate) manifest: Manifest,
    /// Hash of `seal.json`.
    pub(crate) sha512: Digest,
    /// Who signed the manifest: always one of its own admins.
    pub(crate) signer: PartyName,
    pub(crate) signer_fingerprint: Digest,
    /// Public encryption keys of admins and targets, equal to the manifest.
    pub(crate) keys: BTreeMap<PartyName, RecipientKey>,
    pub(crate) recovery: RecipientKey,
}

impl Repository {
    /// Verify the signature, read the manifest and load the public keys.
    ///
    /// This proves that one of the admins in the manifest signed it. Whether
    /// that admin is to be trusted is for the caller to decide.
    pub(crate) fn load(dir: PathBuf) -> Result<Self> {
        let hint = restore_hint(&dir);
        Self::read_all(dir).map_err(|error| error.next(hint))
    }

    fn read_all(dir: PathBuf) -> Result<Self> {
        let bytes = read(&dir, MANIFEST, MAX_MANIFEST)?;
        let signature = read(&dir, SIGNATURE, MAX_KEY_FILE)?;
        let (manifest, key) = verify(&dir, &bytes, &signature)?;
        let signer = manifest
            .admins
            .iter()
            .find(|(_, admin)| admin.signing == key)
            .map(|(name, _)| name.clone())
            .ok_or_else(|| {
                Error::new(format!(
                    "{MANIFEST} is signed by a key that is not one of its admins ({})",
                    text::short(&key)
                ))
            })?;

        let mut keys = BTreeMap::new();
        for (name, admin) in &manifest.admins {
            let pem = read(&dir, &key_file(name), MAX_KEY_FILE)?;
            let signing = SignerKey::from_party_pem(&pem).about(key_file(name))?;
            compare(&key_file(name), signing.fingerprint(), admin.signing)?;
            let encryption = RecipientKey::from_party_pem(&pem).about(key_file(name))?;
            compare(&key_file(name), encryption.fingerprint(), admin.encryption)?;
            keys.insert(name.clone(), encryption);
        }
        for (name, fingerprint) in &manifest.targets {
            keys.insert(name.clone(), read_key(&dir, &key_file(name), *fingerprint)?);
        }
        let recovery = read_key(&dir, RECOVERY_PUBLIC, manifest.recovery.encryption)?;
        Ok(Self {
            dir,
            manifest,
            sha512: Digest::of(&bytes),
            signer,
            signer_fingerprint: key,
            keys,
            recovery,
        })
    }

    /// Whether this key is one of the admins.
    pub(crate) fn lists(&self, key: &AdminKey) -> bool {
        let own = key.entry();
        self.manifest.admins.values().any(|admin| *admin == own)
    }

    /// Fail with a list of everything in the directory that the manifest does not
    /// describe, and the command that repairs it.
    ///
    /// Files that belong to nothing are not harmless: Git, which runs in this
    /// directory, takes a directory with the right files for a repository, and
    /// the configuration of a repository names programs to run.
    pub(crate) fn verify_all(&self) -> Result<()> {
        let secrets = self.manifest.secrets.iter();
        let damage: Vec<String> = secrets
            .map(|(name, entry)| self.check_secret(name, entry).map(drop))
            .chain([self.recovery_file().map(drop), self.check_git_attributes()])
            .filter_map(Result::err)
            .map(|error| error.to_string())
            .collect();
        let strays = strays(&self.dir, "", &self.expected_files())?;
        if damage.is_empty() && strays.is_empty() {
            return Ok(());
        }
        let mut hints = Vec::new();
        if !damage.is_empty() {
            hints.push(restore_hint(&self.dir));
        }
        if !strays.is_empty() {
            let path = |file| text::quote(&self.dir.join(file).display().to_string());
            let paths: Vec<String> = strays.iter().map(path).collect();
            let is_party = |file: &String| file.starts_with("files/") || file.starts_with("keys/");
            if strays.iter().any(is_party) {
                hints.push(
                    "if a Git merge brought files that belong to nothing, repeat the change of \
                     that branch with nix-seal\n      before you delete them"
                        .to_owned(),
                );
            }
            hints.push(format!(
                "delete what does not belong here: rm -r -- {}",
                paths.join(" ")
            ));
        }
        // A line end in a name could imitate a line of this message.
        let strays = strays.iter().map(|file| file.replace('\n', "\\n"));
        let strays = strays.map(|file| format!("{file} belongs to nothing"));
        let problems: Vec<String> = damage.into_iter().chain(strays).collect();
        Err(Error::new(format!(
            "the secrets directory is not as it was signed:\n  {}",
            problems.join("\n  ")
        ))
        .next(hints.join("\n      and ")))
    }

    /// Read an envelope and compare it with its entry.
    pub(crate) fn check_secret(&self, name: &SecretName, entry: &SecretEntry) -> Result<Envelope> {
        let file = secret_file(name);
        let bytes = read(&self.dir, &file, MAX_ENVELOPE)?;
        compare(&file, Digest::of(&bytes), entry.sha512)?;
        let envelope = Envelope::parse(&bytes).about(&file)?;
        if envelope.name() != name {
            let other = envelope.name();
            return Err(Error::new(format!("{file} was made for the name {other}")));
        }
        if envelope.key_ids() != self.manifest.expected_key_ids(name)? {
            return Err(Error::new(format!(
                "{file} has other readers than {MANIFEST}"
            )));
        }
        Ok(envelope)
    }

    /// The encrypted recovery key, if it is the one that was signed.
    pub(crate) fn recovery_file(&self) -> Result<Vec<u8>> {
        let pem = read(&self.dir, RECOVERY_PRIVATE, MAX_KEY_FILE)?;
        compare(
            RECOVERY_PRIVATE,
            Digest::of(&pem),
            self.manifest.recovery.file,
        )?;
        Ok(pem)
    }

    fn check_git_attributes(&self) -> Result<()> {
        if read(&self.dir, GIT_ATTRIBUTES, MAX_KEY_FILE)? == GIT_ATTRIBUTES_CONTENT.as_bytes() {
            return Ok(());
        }
        Err(Error::new(format!("{GIT_ATTRIBUTES} was changed")))
    }

    fn expected_files(&self) -> BTreeSet<String> {
        let mut files = fixed_files();
        files.extend(self.keys.keys().map(key_file));
        files.extend(self.manifest.secrets.keys().map(secret_file));
        files
    }
}

/// The files of every repository.
pub(crate) fn fixed_files() -> BTreeSet<String> {
    [
        MANIFEST,
        SIGNATURE,
        RECOVERY_PUBLIC,
        RECOVERY_PRIVATE,
        GIT_ATTRIBUTES,
    ]
    .map(str::to_owned)
    .into()
}

/// Try every key in `keys/`: which admin signed is known only after reading the
/// manifest, and the manifest is not read before its signature is verified.
fn verify(dir: &Path, bytes: &[u8], signature: &[u8]) -> Result<(Manifest, Digest)> {
    let keys = dir.join("keys");
    for entry in std::fs::read_dir(&keys).about(keys.display())? {
        // A link here is reported later; reading it fails.
        let Ok(pem) = seal_fs::read_bounded(&entry.about(keys.display())?.path(), MAX_KEY_FILE)
        else {
            continue;
        };
        // Files without a signing key are targets; damaged ones are found later.
        let Ok(key) = SignerKey::from_party_pem(&pem) else {
            continue;
        };
        let fingerprint = key.fingerprint();
        match Manifest::verify(bytes, signature, &[key]) {
            Err(seal_core::Error::ManifestSignature) => {}
            result => return Ok((result.about(MANIFEST)?, fingerprint)),
        }
    }
    Err(Error::new(format!(
        "{MANIFEST}, {SIGNATURE} and keys/ do not belong together: no admin signed this content"
    )))
}

/// Every path below `dir` that is neither an expected regular file nor a
/// directory with one. Follows no link, and does not look into directories that
/// do not belong here. A `.git` at the top is fine: it makes `secrets/` a
/// repository of its own, and no commit can contain one.
pub(crate) fn strays(dir: &Path, prefix: &str, expected: &BTreeSet<String>) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).about(dir.display())? {
        let entry = entry.about(dir.display())?;
        let path = format!("{prefix}{}", entry.file_name().display());
        let below = format!("{path}/");
        let kind = entry.file_type().about(&path)?;
        #[expect(clippy::filetype_is_file, reason = "links and devices are strays")]
        let is_file = kind.is_file();
        if kind.is_dir() && expected.iter().any(|file| file.starts_with(&below)) {
            found.extend(strays(&entry.path(), &below, expected)?);
        } else if path != ".git" && !(is_file && expected.contains(&path)) {
            found.push(path);
        }
    }
    found.sort();
    Ok(found)
}

pub(crate) fn read(dir: &Path, file: &str, max: usize) -> Result<Vec<u8>> {
    Ok(seal_fs::read_bounded(&dir.join(file), max)?)
}

fn read_key(dir: &Path, file: &str, fingerprint: Digest) -> Result<RecipientKey> {
    let key = RecipientKey::from_pem(&read(dir, file, MAX_KEY_FILE)?).about(file)?;
    compare(file, key.fingerprint(), fingerprint)?;
    Ok(key)
}

fn compare(file: &str, found: Digest, expected: Digest) -> Result<()> {
    if found == expected {
        return Ok(());
    }
    Err(Error::new(format!(
        "{file} is not the file that {MANIFEST} describes"
    )))
}
