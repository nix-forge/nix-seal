//! Runs the real program with its own home, repository and fake helpers.
#![expect(
    dead_code,
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::unwrap_used,
    reason = "shared by integration tests that run a program on files"
)]

use std::env;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::pty::OpenptFlags;

/// A private directory with `home`, `repo`, and `bin` for fake programs.
pub(crate) struct Lab(pub(crate) PathBuf);

/// What the program did. Holds text, because every message is text.
pub(crate) struct Run {
    pub(crate) ok: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

impl Run {
    #[track_caller]
    pub(crate) fn success(self) -> Self {
        assert!(self.ok, "{}", self.stderr);
        self
    }

    /// The command failed and said each of these texts.
    #[track_caller]
    pub(crate) fn failure(self, texts: &[&str]) -> Self {
        assert!(!self.ok, "{}{}", self.stdout, self.stderr);
        assert_eq!(self.stdout, "");
        for text in texts {
            assert!(self.stderr.contains(text), "{text}: {}", self.stderr);
        }
        self
    }
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            ok: output.status.success(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Drop for Lab {
    /// A failed test leaves its files for a look.
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

impl Lab {
    pub(crate) fn new(test: &str) -> Self {
        // Not in the build directory. That is usually in the checkout, and then the
        // Git repository and the flake of this project would be around the test's.
        let root = env::temp_dir().join(format!("nix-seal-{test}-{}", std::process::id()));
        for dir in ["home", "repo", "bin", "run"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        // The temporary directory may be behind a link, and links matter here.
        Self(fs::canonicalize(root).unwrap())
    }

    /// A repository with admin `laptop`, target `desktop` and three secrets.
    pub(crate) fn filled(test: &str) -> Self {
        let lab = Self::new(test);
        let init = lab.run(&["init", "--name", "laptop"]).success();
        lab.keep_code(&init);
        lab.add_target("desktop");
        lab.set("wifi", "wifi-value", &["--to", "desktop"]);
        lab.set("mail/smtp", "smtp-value", &["--to", "desktop"]);
        lab.set("token", "token-value", &[]);
        lab
    }

    pub(crate) fn add_target(&self, name: &str) {
        let key = self.0.join(format!("{name}.key"));
        let key = key.to_str().unwrap();
        self.run(&["keygen", "--path", key]).success();
        let public = format!("{key}.pub");
        self.run(&["target", "add", name, "--pem", &public])
            .success();
    }

    pub(crate) fn set(&self, name: &str, value: &str, more: &[&str]) {
        self.pipe(&[&["set", name][..], more].concat(), value)
            .success();
    }

    pub(crate) fn show(&self, name: &str) -> String {
        self.run(&["show", name]).success().stdout
    }

    /// The program with nothing of the caller's environment but `PATH`.
    pub(crate) fn command(&self, args: &[&str]) -> Command {
        let mut path = vec![self.0.join("bin")];
        path.extend(env::split_paths(&env::var_os("PATH").unwrap()));
        // Away from the terminal of a developer, or questions would go there.
        let mut command = match setsid() {
            Some(setsid) => {
                let mut command = Command::new(setsid);
                command.arg(env!("CARGO_BIN_EXE_nix-seal"));
                command
            }
            None => Command::new(env!("CARGO_BIN_EXE_nix-seal")),
        };
        command
            .args(args)
            .env_clear()
            .env("PATH", env::join_paths(path).unwrap())
            .env("HOME", self.0.join("home"))
            .env("USER", "me")
            .env("TMPDIR", self.0.join("run"))
            // Stop at this directory when looking for a work tree.
            .env("GIT_DIR", "/nonexistent")
            .current_dir(self.0.join("repo"));
        command
    }

    /// Run without a terminal.
    pub(crate) fn run(&self, args: &[&str]) -> Run {
        self.pipe(args, "")
    }

    pub(crate) fn pipe(&self, args: &[&str], input: &str) -> Run {
        finish(self.command(args), input)
    }

    /// Run on a terminal: wait for each label, then type the answer, with a short
    /// wait at each `<pause>`. Gives the
    /// result and everything the terminal showed.
    pub(crate) fn type_in(&self, args: &[&str], answers: &[(&str, &str)]) -> (Run, String) {
        self.type_after(args, answers, || {})
    }

    /// The same, but do something while the program waits for the first answer.
    pub(crate) fn type_after(
        &self,
        args: &[&str],
        answers: &[(&str, &str)],
        meanwhile: impl FnOnce(),
    ) -> (Run, String) {
        let (main, terminal) = pty();
        let before = rustix::termios::tcgetattr(&terminal).unwrap();
        let (run, mut shown) = converse(self.command(args), &main, &terminal, answers, meanwhile);
        let after = rustix::termios::tcgetattr(&terminal).unwrap();
        assert_eq!(before.local_modes, after.local_modes);
        assert_eq!(before.input_modes, after.input_modes);
        assert!(!can_read(&terminal, 0), "input is left for the shell");
        // The program is gone; a last line marks the end of what it wrote.
        rustix::io::write(&terminal, b"<end>").unwrap();
        while !shown.contains("<end>") {
            read_some(&main, &mut shown);
        }
        (run, shown)
    }

    /// What a terminal gets when stderr goes there.
    pub(crate) fn messages_on_terminal(&self, args: &[&str], variables: &[(&str, &str)]) -> String {
        let (main, terminal) = pty();
        let mut command = self.command(args);
        command.envs(variables.iter().copied());
        command.stdin(Stdio::null()).stdout(Stdio::null());
        command.stderr(terminal.try_clone().unwrap());
        command.status().unwrap();
        rustix::io::write(&terminal, b"<end>").unwrap();
        let mut shown = String::new();
        while !shown.contains("<end>") {
            read_some(&main, &mut shown);
        }
        shown
    }

    /// Run with a file on stdin while the terminal is only `/dev/tty`. Needs the
    /// program `setsid`; without it, gives `None`.
    pub(crate) fn type_beside_file(
        &self,
        args: &[&str],
        content: &str,
        answers: &[(&str, &str)],
    ) -> Option<(Run, String)> {
        fs::write(self.0.join("input"), content).unwrap();
        let mut command = Command::new(setsid()?);
        command.args(["--ctty", "sh", "-c", "exec \"$0\" \"$@\" < ../input"]);
        command.arg(env!("CARGO_BIN_EXE_nix-seal")).args(args);
        let model = self.command(&[]);
        command.current_dir(self.0.join("repo")).env_clear();
        command.envs(
            model
                .get_envs()
                .filter_map(|(name, value)| Some((name, value?))),
        );
        let (main, terminal) = pty();
        Some(converse(command, &main, &terminal, answers, || {}))
    }

    /// The only admin key of this user.
    pub(crate) fn admin_file(&self) -> PathBuf {
        let mut keys = fs::read_dir(self.0.join("home/.config/nix-seal/admin")).unwrap();
        let key = keys.next().unwrap().unwrap().path();
        assert!(keys.next().is_none());
        key
    }

    /// Put a shell script on `PATH`. Every call is recorded with its arguments,
    /// environment and input.
    pub(crate) fn fake(&self, name: &str, script: &str) -> String {
        let path = self.0.join("bin").join(name);
        let log = self.0.join("log");
        let text = format!(
            "#!/bin/sh\n{{ echo \"== {name}\"; printf '<%s>\\n' \"$@\"; env; }} >> '{}'\n{script}\n",
            log.display()
        );
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_owned()
    }

    pub(crate) fn log(&self) -> String {
        fs::read_to_string(self.0.join("log")).unwrap_or_default()
    }

    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.0.join("repo/secrets/me").join(name)
    }

    pub(crate) fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.file(name)).unwrap()
    }

    pub(crate) fn write(&self, name: &str, bytes: impl AsRef<[u8]>) {
        fs::write(self.file(name), bytes).unwrap();
    }

    /// Keep the recovery code that a command printed.
    pub(crate) fn keep_code(&self, run: &Run) {
        fs::write(self.0.join("code"), &run.stdout).unwrap();
    }

    /// Move the files of this user away, or back.
    pub(crate) fn swap_user(&self, store_as: &str, load: Option<&str>) {
        let config = self.0.join("home/.config/nix-seal");
        fs::rename(&config, self.0.join(store_as)).unwrap();
        if let Some(load) = load {
            fs::rename(self.0.join(load), &config).unwrap();
        }
    }

    pub(crate) fn code(&self) -> String {
        fs::read_to_string(self.0.join("code")).unwrap()
    }

    /// Signing fingerprint of an admin, from the manifest.
    pub(crate) fn signer(&self, admin: &str) -> String {
        let manifest = String::from_utf8(self.read("seal.json")).unwrap();
        let entry = manifest.split_once(&format!("\"{admin}\": {{")).unwrap().1;
        let after = entry.split_once("\"signing\": \"").unwrap().1;
        after[..128].to_owned()
    }

    /// Real git in the repository, without the caller's configuration.
    pub(crate) fn git(&self, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(args)
            .env_clear()
            .env("PATH", env::var_os("PATH").unwrap())
            .env("HOME", self.0.join("home"))
            .current_dir(self.0.join("repo"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8(output.stdout).unwrap()
    }

    /// Every file of the secrets directory with its content.
    pub(crate) fn state(&self) -> Vec<(PathBuf, Vec<u8>)> {
        files(&self.0.join("repo/secrets/me"))
    }
}

fn setsid() -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    let mut files = env::split_paths(&path).map(|dir| dir.join("setsid"));
    files.find(|file| file.exists())
}

/// Both ends of a new terminal: the one of the person, and the one for programs.
fn pty() -> (OwnedFd, OwnedFd) {
    let main = rustix::pty::openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    rustix::pty::grantpt(&main).unwrap();
    rustix::pty::unlockpt(&main).unwrap();
    let name = rustix::pty::ptsname(&main, Vec::new()).unwrap();
    let flags = OFlags::RDWR | OFlags::NOCTTY;
    let terminal = rustix::fs::open(name, flags, Mode::empty()).unwrap();
    (main, terminal)
}

fn converse(
    mut command: Command,
    main: &OwnedFd,
    terminal: &OwnedFd,
    answers: &[(&str, &str)],
    meanwhile: impl FnOnce(),
) -> (Run, String) {
    let mut meanwhile = Some(meanwhile);
    command.stdin(terminal.try_clone().unwrap());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut shown = String::new();
    for (label, answer) in answers {
        let from = shown.len();
        while !shown[from..].contains(label) {
            read_some(main, &mut shown);
        }
        if let Some(act) = meanwhile.take() {
            act();
        }
        for (index, part) in answer.split("<pause>").enumerate() {
            if index > 0 {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            rustix::io::write(main, part.as_bytes()).unwrap();
        }
    }
    let mut waits = 0..6_000;
    while child.try_wait().unwrap().is_none() {
        assert!(waits.next().is_some(), "still waiting after: {shown}");
        // Read on, as a terminal does: macOS lets a program change the terminal
        // only when all its output was read.
        if can_read(main, 0) {
            read_some(main, &mut shown);
        } else {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    (child.wait_with_output().unwrap().into(), shown)
}

/// Whether there is something to read within some seconds.
fn can_read(from: &OwnedFd, seconds: i64) -> bool {
    let mut wait = [PollFd::new(from, PollFlags::IN)];
    let limit = Timespec {
        tv_sec: seconds,
        tv_nsec: 0,
    };
    rustix::event::poll(&mut wait, Some(&limit)).unwrap() == 1
}

pub(crate) fn finish(mut command: Command, input: &str) -> Run {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may end without reading its input.
    let written = child.stdin.take().unwrap().write_all(input.as_bytes());
    drop(written);
    child.wait_with_output().unwrap().into()
}

/// All files below a directory, sorted.
pub(crate) fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_symlink() {
            continue;
        }
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            let content = fs::read(&path).unwrap();
            found.push((path, content));
        }
    }
    found.sort();
    found
}

pub(crate) fn copy_dir(from: &Path, to: &Path) {
    for (path, content) in files(from) {
        let path = to.join(path.strip_prefix(from).unwrap());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

fn read_some(from: &OwnedFd, into: &mut String) {
    // A label that never comes must fail the test, not stop it for ever.
    assert!(can_read(from, 60), "nothing more after: {into}");
    let mut buffer = [0; 1024];
    let count = rustix::io::read(from, &mut buffer).unwrap();
    into.push_str(std::str::from_utf8(&buffer[..count]).unwrap());
}
