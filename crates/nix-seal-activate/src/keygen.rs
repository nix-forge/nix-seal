//! Creates the private key of a target.

use std::path::Path;

use seal_core::TargetIdentity;

use crate::error::{Error, Result};

/// Larger than any key file.
const MAX_KEY: usize = 64 * 1024;

/// Create the key at `path` and its public half beside it, whichever is missing.
/// Gives the public key. Nothing is ever replaced: a lost key is lost data.
pub(crate) fn keygen(path: &Path) -> Result<String> {
    let identity = match read(path) {
        Err(Error::File(error)) if error.is_not_found() => create(path)?,
        result => result?,
    };
    let pem = identity.recipient().to_pem();
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    let public = Path::new(&public);
    match seal_fs::write_new(public, pem.as_bytes(), 0o444) {
        // Enrolling a file that belongs to another key would lock this one out.
        Err(seal_fs::Error::Exists(_))
            if seal_fs::read_bounded(public, MAX_KEY)? != pem.as_bytes() =>
        {
            Err(Error::PublicKey(public.to_owned()))
        }
        Ok(()) | Err(seal_fs::Error::Exists(_)) => Ok(pem),
        Err(error) => Err(error.into()),
    }
}

fn read(path: &Path) -> Result<TargetIdentity> {
    let pem = seal_fs::read_private(path, MAX_KEY)?;
    TargetIdentity::from_pem(&pem).map_err(|reason| Error::Content {
        path: path.to_owned(),
        reason,
    })
}

fn create(path: &Path) -> Result<TargetIdentity> {
    if let Some(parent) = path.parent() {
        seal_fs::create_dirs(parent, 0o755)?;
    }
    let identity = TargetIdentity::generate()?;
    let pem = identity.to_pem()?;
    #[expect(clippy::disallowed_methods, reason = "stores the new private key")]
    let written = seal_fs::write_new(path, pem.expose(), 0o400);
    match written {
        // Another run was faster, and its key is the one that counts.
        Err(seal_fs::Error::Exists(_)) => read(path),
        result => Ok(result.map(|()| identity)?),
    }
}
