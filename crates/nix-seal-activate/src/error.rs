//! One message for each thing that can fail. No message holds a value.

use std::fmt;
use std::io;
use std::path::PathBuf;

use seal_core::PartyName;

pub(crate) type Result<T> = std::result::Result<T, Error>;

/// Why the command failed.
#[derive(Debug)]
pub(crate) enum Error {
    Usage,
    /// Names the path and the operation itself.
    File(seal_fs::Error),
    /// A file was read, but its content was refused.
    Content {
        path: PathBuf,
        reason: seal_core::Error,
    },
    Core(seal_core::Error),
    Document {
        path: PathBuf,
        reason: String,
    },
    NoTrustedSigner,
    NotEnrolled(PartyName),
    NoIdentity {
        path: PathBuf,
        target: PartyName,
    },
    WrongIdentity {
        path: PathBuf,
        target: PartyName,
    },
    NotGranted(PartyName),
    Hash(PathBuf),
    Recipients(PathBuf),
    NotText(PathBuf),
    NoUser(String),
    NoGroup(String),
    Lookup {
        name: String,
        reason: nix::errno::Errno,
    },
    TooMuch {
        total: usize,
        max: usize,
    },
    /// Everything that is wrong with single entries.
    Entries(Vec<(String, Self)>),
    #[cfg(target_os = "linux")]
    NotInMemory(PathBuf),
    /// A warning only: a macOS user cannot make a RAM disk.
    #[cfg(target_os = "macos")]
    OnDisk(PathBuf),
    /// A warning only: the new files are in place.
    OldGeneration(seal_fs::Error),
    PublicKey(PathBuf),
    #[cfg(target_os = "linux")]
    Mount {
        path: PathBuf,
        reason: io::Error,
    },
    #[cfg(target_os = "linux")]
    MountOptions {
        path: PathBuf,
        problem: String,
    },
    #[cfg(not(target_os = "linux"))]
    MountUnsupported,
    Output(io::Error),
}

impl From<seal_fs::Error> for Error {
    fn from(error: seal_fs::Error) -> Self {
        Self::File(error)
    }
}

impl From<seal_core::Error> for Error {
    fn from(error: seal_core::Error) -> Self {
        Self::Core(error)
    }
}

impl fmt::Display for Error {
    #[expect(clippy::too_many_lines, reason = "one arm for each variant")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage => f.write_str(
                "usage:\n  \
                 nix-seal-activate apply CONFIG [--root DIR]\n  \
                 nix-seal-activate check CONFIG\n  \
                 nix-seal-activate keygen PATH\n  \
                 nix-seal-activate mount ROOT",
            ),
            Self::File(error) => error.fmt(f),
            Self::Content { path, reason } => write!(f, "{}: {reason}", path.display()),
            Self::Core(error) => error.fmt(f),
            Self::Document { path, reason } => write!(
                f,
                "{} is not a valid activation document: {reason}",
                path.display()
            ),
            Self::NoTrustedSigner => {
                f.write_str("none of the signers is listed in nixSeal.trustedSigners")
            }
            Self::NotEnrolled(target) => {
                write!(f, "target {target} has no key in the manifest")
            }
            Self::NoIdentity { path, target } => write!(
                f,
                "there is no private key at {0}; \
                 run: nix-seal-activate keygen {0}, then enrol its public key as {target}",
                path.display()
            ),
            Self::WrongIdentity { path, target } => write!(
                f,
                "the private key {} is not the one enrolled as {target}; if the target has a new \
                 key, enrol it again with nix-seal target add {target} and --replace",
                path.display()
            ),
            Self::NotGranted(target) => write!(f, "not granted to {target}"),
            Self::Hash(path) => {
                write!(
                    f,
                    "{} does not have the hash in the manifest",
                    path.display()
                )
            }
            Self::Recipients(path) => write!(
                f,
                "{} is not encrypted to exactly the recipients in the manifest",
                path.display()
            ),
            Self::NotText(path) => write!(f, "{} is not UTF-8 text", path.display()),
            Self::NoUser(name) => write!(f, "there is no user {name}"),
            Self::NoGroup(name) => write!(f, "there is no group {name}"),
            Self::Lookup { name, reason } => write!(f, "cannot look up {name}: {reason}"),
            Self::TooMuch { total, max } => write!(
                f,
                "{total} bytes in whole pages, but only {max} are sure to fit on the RAM disk; \
                 deliver fewer or smaller files"
            ),
            Self::Entries(problems) => {
                f.write_str("nothing was changed, because of:")?;
                problems
                    .iter()
                    .try_for_each(|(entry, error)| write!(f, "\n  {entry}: {error}"))
            }
            #[cfg(target_os = "linux")]
            Self::NotInMemory(path) => write!(
                f,
                "{} is not on tmpfs or ramfs; refusing to write secrets to a disk",
                path.display()
            ),
            #[cfg(target_os = "macos")]
            Self::OnDisk(path) => write!(
                f,
                "warning: {} is not on a RAM disk; decrypted secrets are written to disk",
                path.display()
            ),
            Self::OldGeneration(error) => write!(
                f,
                "warning: the new secrets are in place, but old ones remain: {error}"
            ),
            Self::PublicKey(path) => write!(
                f,
                "{} does not belong to the private key beside it; delete it and run this again",
                path.display()
            ),
            #[cfg(target_os = "linux")]
            Self::Mount { path, reason } => write!(
                f,
                "cannot mount a tmpfs with noswap (Linux 6.4 or later) at {}: {reason}",
                path.display()
            ),
            #[cfg(target_os = "linux")]
            Self::MountOptions { path, problem } => write!(
                f,
                "something else is mounted at {}: {problem}; unmount it or reboot",
                path.display()
            ),
            #[cfg(not(target_os = "linux"))]
            Self::MountUnsupported => f.write_str("mount works on Linux only"),
            Self::Output(error) => write!(f, "cannot write to standard output: {error}"),
        }
    }
}

/// Messages hold their cause already, so there is no `source`.
impl std::error::Error for Error {}
