//! The admin keys of this computer: one for each repository.

use seal_core::{Admin, RepositoryId, Secret, SigningIdentity, TargetIdentity, is_encrypted_pem};

use crate::context::Context;
use crate::error::{Context as _, Error, Result};
use crate::terminal::{self, prompt_hidden, say};

/// An encrypted admin file has about 5,500 bytes.
const MAX_FILE: usize = 64 * 1024;

/// All private keys of an admin.
pub(crate) struct AdminKey {
    pub(crate) encryption: TargetIdentity,
    pub(crate) signing: SigningIdentity,
}

impl AdminKey {
    /// The entry of this key in the manifest.
    pub(crate) fn entry(&self) -> Admin {
        Admin {
            encryption: self.encryption.recipient().fingerprint(),
            signing: self.signing.signer().fingerprint(),
        }
    }

    /// The content of `keys/<admin>.pem`.
    pub(crate) fn public_pem(&self) -> String {
        self.encryption.recipient().to_pem() + &self.signing.signer().to_pem()
    }

    /// Read the key for a repository. Asks for the passphrase if there is one.
    pub(crate) fn load(context: &Context, id: RepositoryId) -> Result<Self> {
        let path = context.identity_path(id)?;
        let shown = path.display();
        let file = match seal_fs::read_private(&path, MAX_FILE) {
            Err(error) if error.is_not_found() => {
                return Err(Error::new(format!(
                    "this computer has no admin key for these secrets: {shown} does not exist"
                ))
                .next(
                    "if they are yours, use an admin computer, or make this one an admin with: \
                     nix-seal recover\n  \
                     if they are somebody else's, start your own beside them: nix-seal init",
                ));
            }
            result => result?,
        };
        #[expect(clippy::disallowed_methods, reason = "this text is encrypted")]
        let pem = file.expose();
        if is_encrypted_pem(pem) {
            let passphrase = prompt_hidden("Passphrase of your admin key")?;
            let encryption = TargetIdentity::from_encrypted_pem(pem, &passphrase);
            let signing = SigningIdentity::from_encrypted_pem(pem, &passphrase);
            return both(encryption, signing)
                .about("cannot open your admin key")
                .map_err(|error| error.next("try again; the passphrase cannot be reset"));
        }
        let key = both(
            TargetIdentity::from_pem(&file),
            SigningIdentity::from_pem(&file),
        );
        key.about(format!("the admin key {shown}"))
            .map_err(|error| {
                error.next("restore it from a backup, or make a new one with: nix-seal recover")
            })
    }

    /// Make the key for a repository. Each has its own: with a shared one, an
    /// admin of one repository could offer it to the machines of another.
    pub(crate) fn create(context: &Context, id: RepositoryId) -> Result<Self> {
        let path = context.identity_path(id)?;
        let key = Self {
            encryption: TargetIdentity::generate()?,
            signing: SigningIdentity::generate()?,
        };
        let file = key.to_file(context.args.has("passphrase"))?;
        if let Some(parent) = path.parent() {
            seal_fs::create_dirs(parent, 0o700)?;
        }
        #[expect(clippy::disallowed_methods, reason = "writes the admin key file")]
        seal_fs::write_new(&path, file.expose(), 0o600).map_err(|error| {
            Error::from(error).next("each repository needs its own key: choose another --identity")
        })?;
        say(format!("Created your admin key: {}", path.display()));
        Ok(key)
    }

    /// Delete a key that was made just now for a change that failed.
    pub(crate) fn discard(context: &Context, id: RepositoryId) {
        let path = context.identity_path(id);
        if let Err(error) = path.and_then(|path| Ok(seal_fs::remove(&path)?)) {
            say(format!(
                "Warning: the new admin key is still there: {error}"
            ));
        }
    }

    #[expect(clippy::disallowed_methods, reason = "joins the PEM blocks")]
    fn to_file(&self, with_passphrase: bool) -> Result<Secret> {
        if with_passphrase {
            let passphrase = new_passphrase()?;
            let mut file = self.encryption.to_encrypted_pem(&passphrase)?;
            file.extend(self.signing.to_encrypted_pem(&passphrase)?);
            return Ok(Secret::new(file));
        }
        let (first, second) = (self.encryption.to_pem()?, self.signing.to_pem()?);
        // `concat` allocates once, so it leaves no partial copy behind.
        Ok(Secret::new([first.expose(), second.expose()].concat()))
    }
}

/// Join two results of reading the same file.
fn both(
    encryption: seal_core::Result<TargetIdentity>,
    signing: seal_core::Result<SigningIdentity>,
) -> seal_core::Result<AdminKey> {
    Ok(AdminKey {
        encryption: encryption?,
        signing: signing?,
    })
}

/// On a terminal typed twice; from a pipe the first line.
fn new_passphrase() -> Result<Secret> {
    if !terminal::is_interactive() {
        return terminal::read_piped_line();
    }
    let first = prompt_hidden("New passphrase for your admin key")?;
    let second = prompt_hidden("The same passphrase again")?;
    #[expect(clippy::disallowed_methods, reason = "compares two typed passphrases")]
    let equal = first.matches(second.expose());
    if equal {
        Ok(first)
    } else {
        Err(Error::new("the two passphrases differ").next("run the command again"))
    }
}
