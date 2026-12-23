//! The only module that starts other programs. None of them is ever given a
//! secret value: arguments are names, paths and public data.

use std::ffi::OsStr;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Output, Stdio};

use crate::args::SIGNALS_IGNORED;
use crate::error::{Context as _, Error, Result};
use crate::repository::MAX_KEY_FILE;
use crate::{context, terminal, text};

/// Names and descriptions of the secrets of a machine and its homes.
const MAX_NIX_OUTPUT: usize = 4 * 1024 * 1024;

#[expect(
    clippy::disallowed_methods,
    reason = "the only place that starts processes"
)]
fn program(name: impl AsRef<OsStr>) -> Command {
    Command::new(name)
}

/// Stage exactly the given files, so that a flake sees them. Without Git or a
/// work tree there is nothing to do; other failures are reported and harmless.
/// `--force`, because many ignore lists hold `*.pem`.
pub(crate) fn git_stage(dir: &Path, written: &[String], removed: &[String]) {
    let steps: [(&[&str], &[String]); 2] = [
        (&["add", "--force"], written),
        (&["rm", "--cached", "--quiet", "--ignore-unmatch"], removed),
    ];
    for (command, files) in steps {
        if files.is_empty() {
            continue;
        }
        let problem = match git(dir, command, files) {
            Ok(output) if output.status.success() => continue,
            Ok(output) => output
                .stderr
                .escape_ascii()
                .to_string()
                .replace("\\n", "\n"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return terminal::say("Note: git is not installed, so nothing was staged.");
            }
            Err(error) => error.to_string(),
        };
        if problem.contains("not a git repository") {
            return terminal::say("Note: this is not a Git repository, so nothing was staged.");
        }
        let dir = text::quote(&dir.display().to_string());
        return terminal::say(format!(
            "Note: git could not stage the files; run: git add --force -- {dir}\n{}",
            problem.trim_end()
        ));
    }
}

/// Refuse to work between the two sides of a Git merge. Neither side holds the
/// change of the other one, and no program can join them without the user.
pub(crate) fn refuse_conflict(dir: &Path) -> Result<()> {
    let found = git(dir, &["ls-files", "--unmerged"], &[".".to_owned()]);
    // Without Git or a work tree there is no merge.
    if !found.is_ok_and(|output| output.status.success() && !output.stdout.is_empty()) {
        return Ok(());
    }
    let shown = dir.display();
    let dir = text::quote(&shown.to_string());
    let restore = "git restore --staged --worktree --source";
    Err(Error::new(format!(
        "Git reports a conflict in {shown}: two branches changed it"
    ))
    .next(format!(
        "keep one side whole, then repeat the changes of the other one with nix-seal, above all \
         what it removed or revoked\n  \
         this branch:      {restore}=HEAD -- {dir}\n  \
         the other branch: {restore}=MERGE_HEAD -- {dir}"
    )))
}

/// Say if a commit would miss something, as after a command that was killed
/// while it staged its files. `ls-files` also names files on ignore lists.
pub(crate) fn note_unstaged(dir: &Path) {
    let found = git(
        dir,
        &["ls-files", "--modified", "--others"],
        &[".".to_owned()],
    );
    if found.is_ok_and(|output| output.status.success() && !output.stdout.is_empty()) {
        let dir = text::quote(&dir.display().to_string());
        terminal::say(format!(
            "Note: not everything here is staged. Before a commit run: git add --all --force -- {dir}"
        ));
    }
}

fn git(dir: &Path, command: &[&str], files: &[String]) -> io::Result<Output> {
    let mut git = program("git");
    // Variables such as GIT_DIR or GIT_INDEX_FILE, set when a hook runs this
    // program, would send the files to another place.
    #[expect(clippy::disallowed_methods, reason = "git needs these four variables")]
    let kept = ["PATH", "HOME", "XDG_CONFIG_HOME", "TMPDIR"]
        .map(|name| (name, std::env::var_os(name)))
        .into_iter()
        .filter_map(|(name, value)| Some((name, value?)));
    git.env_clear().envs(kept).env("LC_ALL", "C");
    // Git takes `dir` itself for a repository if it holds files named like one,
    // and then runs programs that its `config` names (core.fsmonitor, filters).
    // Unexpected files are refused before; this helps if they appear in between.
    git.args(["-c", "safe.bareRepository=explicit"]);
    // The configuration of a real `.git` is the user's own, but nothing here
    // needs programs that it names. This is no protection against a planted one:
    // it can name them in more ways.
    git.args(["-c", "core.fsmonitor=false"]);
    git.args(["-c", "core.hooksPath=/dev/null"]);
    git.arg("--literal-pathspecs").arg("-C").arg(dir);
    git.args(command).arg("--").args(files);
    git.stdin(Stdio::null()).output()
}

/// Ask another machine for its public key, over the user's own SSH setup.
pub(crate) fn ssh_public_key(destination: &str, is_user: bool) -> Result<Vec<u8>> {
    // `--` ends the options of ssh; the second check is for other programs
    // called ssh.
    if destination.is_empty() || destination.starts_with('-') {
        return Err(Error::new("the SSH destination must not start with '-'")
            .next("give a host: --ssh root@desktop"));
    }
    // Fixed text. The first command creates the key if necessary; the second
    // one works for a normal user and without nix-seal installed.
    let script = if is_user {
        "nix-seal keygen --home 2>/dev/null || cat .config/nix-seal/target.key.pub"
    } else {
        "nix-seal keygen 2>/dev/null || cat /var/lib/nix-seal/target.key.pub"
    };
    let mut ssh = program("ssh");
    ssh.args(["--", destination, script]);
    let next = if is_user {
        "nix-seal must be installed there, or run this there and copy its output to a file for \
         --pem FILE\n  nix run github:nix-forge/nix-seal -- keygen --home"
    } else {
        "connect as root to a machine that has nix-seal, or run this there and copy its output \
         to a file for --pem FILE\n  sudo nix run github:nix-forge/nix-seal -- keygen"
    };
    output_of(ssh, "ssh", MAX_KEY_FILE).map_err(|error| error.next(next))
}

/// Create the key of this machine as root and give its public half.
pub(crate) fn sudo_keygen() -> Result<Vec<u8>> {
    let this = std::env::current_exe().about("cannot find this program")?;
    terminal::say(format!(
        "This machine has no key yet. Creating one as root:\n  sudo {} keygen",
        this.display()
    ));
    let mut sudo = program("sudo");
    sudo.arg("--").arg(this).arg("keygen");
    output_of(sudo, "sudo", MAX_KEY_FILE).map_err(|error| error.next("sudo nix-seal keygen"))
}

/// Apply a Nix function to the outputs of the flake in `dir`. Gives JSON. Like a
/// rebuild, this evaluates the user's configuration.
pub(crate) fn nix_eval(dir: &Path, function: &str) -> Result<Vec<u8>> {
    let mut nix = program("nix");
    nix.args(["--extra-experimental-features", "nix-command flakes"]);
    // The attribute path "." means all outputs.
    nix.args(["eval", "--json", "--no-write-lock-file", ".#."]);
    nix.args(["--apply", function]).current_dir(dir);
    output_of(nix, "nix", MAX_NIX_OUTPUT)
}

/// Run a program that prints something public.
fn output_of(mut command: Command, name: &str, max: usize) -> Result<Vec<u8>> {
    // Both programs ask for passwords on the terminal itself, not on stdin.
    let child = command.stdin(Stdio::null()).stdout(Stdio::piped()).spawn();
    let mut child = child.about(format!("cannot run {name}"))?;
    let output = match child.stdout.take() {
        // Closing the pipe afterwards ends a program that writes too much.
        Some(pipe) => terminal::read_limited(pipe, max),
        None => Err(Error::new("no output")),
    };
    let status = child.wait().about(name)?;
    // First, because it is why the program failed then.
    let output = output.about(name)?;
    check(name, status)?;
    #[expect(clippy::disallowed_methods, reason = "this output is public")]
    Ok(output.expose().to_vec())
}

/// Open `file` in the user's editor and wait.
pub(crate) fn run_editor(editor: &str, file: &Path) -> Result<()> {
    // The variable may hold arguments: "code --wait". Quotes are not special.
    let mut words = editor.split_whitespace();
    let name = words.next().unwrap_or("vi");
    let mut command = program(name);
    command.args(words);
    if is_vim(name) {
        // No swap, history, backup or undo file, whatever the user configured.
        command.args(["-n", "-i", "NONE", "-c"]);
        command.arg("set noswapfile nobackup nowritebackup noundofile");
    } else {
        terminal::say("Note: turn off backup and undo files if your editor keeps them elsewhere.");
    }
    let status = command.arg(file).status();
    let next = "set EDITOR to an installed editor, for example: EDITOR=nano nix-seal edit NAME";
    check(
        name,
        status
            .about(format!("cannot run {name}"))
            .map_err(|error| error.next(next))?,
    )
}

/// Whether an editor is Vim or Neovim, also if it is started as `vi` or `editor`.
#[expect(
    clippy::disallowed_methods,
    reason = "finds a program as the system does"
)]
fn is_vim(editor: &str) -> bool {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found = if editor.contains('/') {
        Some(editor.into())
    } else {
        let mut files = std::env::split_paths(&path).map(|dir| dir.join(editor));
        files.find(|file| file.is_file())
    };
    let real = found.and_then(|file| std::fs::canonicalize(file).ok());
    // Debian names it vim.basic. A wrapper may be a script called nvim.
    let is_vim = |path: &Path| {
        let name = path.file_name().and_then(OsStr::to_str).unwrap_or("");
        name.starts_with("vim") || name.starts_with("nvim")
    };
    is_vim(Path::new(editor)) || real.is_some_and(|path| is_vim(&path))
}

fn check(name: &str, status: ExitStatus) -> Result<()> {
    if status.success() {
        return Ok(());
    }
    Err(Error::new(format!("{name} failed ({status})")))
}

/// Start this command again, now ignoring Ctrl-C, Ctrl-\, `kill` and the end of
/// the terminal session. Returns only if that fails.
///
/// Vim and others leave these keys active, and the terminal sends the signal to
/// this program too. It would end before it can delete the plaintext file.
/// Ignoring a signal needs unsafe code here, but a shell can do it, and `exec`
/// keeps it. Editors install their own handlers, so the keys work in them.
pub(crate) fn restart_ignoring_interrupts() -> Error {
    let restart = || -> io::Result<io::Error> {
        let this = std::env::current_exe()?;
        let mut shell = program("/bin/sh");
        shell.args(["-c", "trap '' INT QUIT HUP TERM; exec \"$0\" \"$@\""]);
        shell.arg(this).arg(format!("--{SIGNALS_IGNORED}"));
        shell.args(context::arguments());
        Ok(shell.exec())
    };
    let error = restart().unwrap_or_else(|error| error);
    Error::new(format!("cannot start /bin/sh: {error}"))
}
