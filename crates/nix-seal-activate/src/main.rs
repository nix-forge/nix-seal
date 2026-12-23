//! Delivers nix-seal secrets on a target. Runs as root for a system and as the
//! user for Home Manager. It starts no process and uses no network.
//!
//! See "Activation" in `docs/design.md`. Suggested reading order: `document`,
//! `load`, `generation`, then the small ones.

mod accounts;
mod document;
mod error;
mod generation;
mod keygen;
mod load;
#[cfg(target_os = "linux")]
mod mount;

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::document::Document;
use crate::error::{Error, Result};

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = seal_fs::harden_process()
        .map_err(Error::from)
        .and_then(|()| run(&arguments))
        .and_then(|output| print(&output));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            warn(&error);
            ExitCode::from(if matches!(error, Error::Usage) { 2 } else { 1 })
        }
    }
}

/// Run one command and give its output, so that nothing is printed before the
/// work is done.
fn run(arguments: &[OsString]) -> Result<String> {
    let arguments: Vec<&OsStr> = arguments.iter().map(OsString::as_os_str).collect();
    let command = arguments.first().and_then(|command| command.to_str());
    match (command, arguments.get(1..).unwrap_or_default()) {
        (Some("apply"), [config]) => apply(Path::new(config), None),
        (Some("apply"), [config, option, root]) if *option == "--root" => {
            apply(Path::new(config), Some(PathBuf::from(root)))
        }
        (Some("check"), [config]) => {
            let document = Document::read(Path::new(config))?;
            load::check(&document).map(|()| String::new())
        }
        (Some("keygen"), [path]) => keygen::keygen(Path::new(path)),
        #[cfg(target_os = "linux")]
        (Some("mount"), [root]) => mount::mount(Path::new(root)).map(|()| String::new()),
        #[cfg(not(target_os = "linux"))]
        (Some("mount"), [_]) => Err(Error::MountUnsupported),
        _ => Err(Error::Usage),
    }
}

/// Deliver the files and list the units that use a changed one.
///
/// If the process is killed between the switch and its output, the next run
/// finds nothing changed and the units keep the old value until they are
/// restarted. A journal of open restarts could close this gap, but it would be
/// state that can block a later update.
fn apply(config: &Path, root: Option<PathBuf>) -> Result<String> {
    let document = Document::read(config)?;
    let root = root.unwrap_or_else(|| document.root.clone());
    // Locked before anything is read, so that of two runs the later one wins.
    let instance = generation::Instance::open(&root, &document.instance)?;
    let files = load::load(&document)?;
    Ok(generation::actions(&instance.deliver(&files)?))
}

fn print(output: &str) -> Result<()> {
    #[expect(clippy::disallowed_methods, reason = "the only output")]
    let mut stdout = io::stdout();
    stdout
        .write_all(output.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(Error::Output)
}

/// Write a message to stderr. If that fails, there is nobody to tell.
fn warn(message: &Error) {
    drop(writeln!(io::stderr(), "nix-seal-activate: {message}"));
}
