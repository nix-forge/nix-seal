//! Everything that comes from outside: arguments, environment and clock. Read
//! once at the start, so that the rest of the program depends on nothing hidden.

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use seal_core::{Digest, RepositoryId};

use crate::args::Args;
use crate::error::{Context as _, Error, Result};
use crate::{terminal, text};

/// The parts of the environment that this program uses.
pub(crate) struct Environment {
    home: Option<PathBuf>,
    /// The login name in lowercase, or nothing.
    pub(crate) user: String,
    identity: Option<PathBuf>,
    /// The working directory as the shell names it, perhaps through links.
    pub(crate) current_dir: PathBuf,
    /// The same without links.
    pub(crate) real_dir: PathBuf,
    /// Where `edit` may put its private directory, best place first.
    pub(crate) private_dirs: Vec<PathBuf>,
    pub(crate) editor: String,
    /// Today's UTC date, `YYYY-MM-DD`.
    pub(crate) today: String,
}

/// The input of every command.
pub(crate) struct Context {
    pub(crate) args: Args,
    pub(crate) environment: Environment,
}

impl Environment {
    #[expect(
        clippy::disallowed_methods,
        reason = "the only place that reads the environment and the clock"
    )]
    pub(crate) fn read() -> Result<Self> {
        let variable = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
        let text = |name: &str| variable(name).and_then(|value| value.into_string().ok());
        let private_dirs = if cfg!(target_os = "macos") {
            vec![variable("TMPDIR").map(PathBuf::from)]
        } else {
            vec![
                variable("XDG_RUNTIME_DIR").map(PathBuf::from),
                Some("/dev/shm".into()),
            ]
        };
        let physical = std::env::current_dir().about("the working directory")?;
        // The shell knows by which links the user came here; the system does not.
        let logical = variable("PWD").map(PathBuf::from).filter(|path| {
            let is_plain = |part| !matches!(part, Component::ParentDir);
            path.is_absolute()
                && path.components().all(is_plain)
                && std::fs::canonicalize(path).is_ok_and(|path| path == physical)
        });
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .about("the clock is wrong")?;
        Ok(Self {
            home: variable("HOME").map(PathBuf::from),
            user: text("USER").unwrap_or_default().to_lowercase(),
            identity: variable("NIX_SEAL_IDENTITY").map(PathBuf::from),
            current_dir: logical.unwrap_or_else(|| physical.clone()),
            real_dir: physical,
            private_dirs: private_dirs.into_iter().flatten().collect(),
            editor: text("VISUAL")
                .or_else(|| text("EDITOR"))
                .unwrap_or_else(|| "vi".to_owned()),
            today: text::date(now.as_secs()),
        })
    }

    /// `path` as the user means it: absolute, without `.` and `..`, but with
    /// links as they are. Only for comparisons.
    pub(crate) fn absolute(&self, path: &Path) -> PathBuf {
        let mut out = PathBuf::new();
        for component in self.current_dir.join(path).components() {
            match component {
                Component::CurDir => {}
                // Above the root is the root.
                Component::ParentDir => drop(out.pop()),
                Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                    out.push(component);
                }
            }
        }
        out
    }

    /// A file in `~/.config/nix-seal`.
    pub(crate) fn user_file(&self, name: &str) -> Result<PathBuf> {
        let home = self.home.as_ref().ok_or_else(|| {
            Error::new("HOME is not set, so ~/.config/nix-seal cannot be found").next("set HOME")
        })?;
        Ok(home.join(".config/nix-seal").join(name))
    }
}

/// The arguments of this process, for a parser or to start it again.
pub(crate) fn arguments() -> impl Iterator<Item = OsString> {
    std::env::args_os().skip(1)
}

impl Context {
    /// The admin key: `--identity`, `NIX_SEAL_IDENTITY` or the default.
    pub(crate) fn identity_path(&self, id: RepositoryId) -> Result<PathBuf> {
        match (self.args.value("identity"), &self.environment.identity) {
            (Some(path), _) => Ok(path.into()),
            (None, Some(path)) => Ok(path.clone()),
            (None, None) => self.environment.user_file(&format!("admin/{id}.pem")),
        }
    }

    /// Whether the user chose the file of the admin key.
    pub(crate) fn has_own_identity(&self) -> bool {
        self.args.has("identity") || self.environment.identity.is_some()
    }

    /// The fingerprint given with `--signer`.
    pub(crate) fn expected_signer(&self) -> Result<Option<Digest>> {
        let parse = |text| Digest::parse(text).about("--signer");
        self.args.value("signer").map(parse).transpose()
    }

    /// Ask before a change that destroys something or changes who is trusted.
    pub(crate) fn confirm(&self, question: &str) -> Result<()> {
        if self.args.has("yes") {
            return Ok(());
        }
        match terminal::ask(question)? {
            Some(true) => Ok(()),
            Some(false) => Err(Error::new("nothing was changed")),
            None => Err(Error::new(format!("this needs a confirmation: {question}"))
                .next("run the same command with --yes")),
        }
    }
}
