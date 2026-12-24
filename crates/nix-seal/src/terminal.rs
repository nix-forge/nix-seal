//! Input and output. Secret values pass through one buffer that is wiped, never
//! through the buffers of the standard library.

use std::os::fd::{AsFd, BorrowedFd};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::stdio;
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, QueueSelector, SpecialCodeIndex, Termios, isatty,
    tcflush, tcgetattr, tcsetattr,
};
use seal_core::{MAX_SECRET, Secret};

use crate::error::{Context as _, Error, Result};
use crate::text::{coloured, printable};

const CONTROL_C: u8 = 0x03;
const CONTROL_D: u8 = 0x04;
const CONTROL_U: u8 = 0x15;
const ESCAPE: u8 = 0x1b;
const BACKSPACE: [u8; 2] = [0x08, 0x7f];
/// In this mode a terminal puts `ESC [200~` and `ESC [201~` around a paste.
/// Terminals that do not know it ignore these.
const MARK_PASTES: &[u8] = b"\x1b[?2004h";
const MARK_NO_PASTES: &[u8] = b"\x1b[?2004l";

const CANCELLED: &str = "cancelled; this value was not changed";
const LINES: &str = "that was more than one line";
const BAD_KEY: &str = "that has a key or character that does not work here";

/// A typed value, or why it must be typed again.
pub(crate) type Typed = std::result::Result<Secret, &'static str>;

/// Whether a person can answer questions.
pub(crate) fn is_interactive() -> bool {
    isatty(stdio::stdin())
}

/// Print a message on stderr. Never a secret value.
#[expect(clippy::disallowed_methods, reason = "reads NO_COLOR and TERM")]
pub(crate) fn say(message: impl std::fmt::Display) {
    // Names and paths in it may come from someone else.
    let mut message = printable(&format!("{message}\n"));
    let is = |name, value: &str| std::env::var_os(name).unwrap_or_default() == *value;
    if isatty(stdio::stderr()) && is("NO_COLOR", "") && !is("TERM", "dumb") {
        message = coloured(&message);
    }
    match write_all(stdio::stderr(), message.as_bytes()) {
        // There is no other place to report to.
        Ok(()) | Err(_) => {}
    }
}

/// Print a result on stdout.
pub(crate) fn print(result: impl std::fmt::Display) -> Result<()> {
    write_all(stdio::stdout(), result.to_string().as_bytes()).about("cannot write to stdout")
}

/// Print a value on stdout: the exact bytes, and on a terminal a line end.
#[expect(
    clippy::disallowed_methods,
    reason = "the user asked for the value on stdout"
)]
pub(crate) fn print_secret(value: &Secret) -> Result<()> {
    let bytes = value.expose();
    write_all(stdio::stdout(), bytes).about("cannot write to stdout")?;
    if isatty(stdio::stdout()) && !bytes.ends_with(b"\n") {
        print("\n")?;
    }
    Ok(())
}

/// Ask a yes-or-no question on the terminal, also when stdin is a pipe or file.
/// The default is no. Gives `None` if there is no terminal.
pub(crate) fn ask(question: &str) -> Result<Option<bool>> {
    let answer = prompt(&format!("{question} [y/N] "))?;
    Ok(answer.map(|answer| matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")))
}

/// Ask for a line that is no secret, in the same way.
pub(crate) fn prompt(label: &str) -> Result<Option<String>> {
    on_terminal(|terminal| {
        // Nobody can have answered a question that was not there yet.
        tcflush(terminal, QueueSelector::IFlush).about("terminal")?;
        write_all(terminal, printable(label).as_bytes()).about("terminal")?;
        let mut answer = Vec::new();
        let mut byte = [0];
        while read(terminal, &mut byte).about("terminal")? == 1 && byte != *b"\n" {
            answer.push(byte[0]);
        }
        String::from_utf8(answer).about("the answer")
    })
}

/// Whether [`prompt`] and [`prompt_hidden`] can reach a person.
pub(crate) fn has_person() -> Result<bool> {
    Ok(on_terminal(|_| Ok(()))?.is_some())
}

fn on_terminal<T>(run: impl FnOnce(BorrowedFd<'_>) -> Result<T>) -> Result<Option<T>> {
    if is_interactive() {
        return run(stdio::stdin()).map(Some);
    }
    let flags = rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC;
    match rustix::fs::open("/dev/tty", flags, rustix::fs::Mode::empty()) {
        Ok(terminal) => run(terminal.as_fd()).map(Some),
        Err(_) => Ok(None),
    }
}

/// Everything from a pipe or file on stdin, unchanged.
pub(crate) fn read_piped_secret() -> Result<Secret> {
    read_limited(stdio::stdin(), MAX_SECRET).about("stdin")
}

/// The new value of a secret from stdin, unchanged.
#[expect(clippy::disallowed_methods, reason = "looks at the line ends")]
pub(crate) fn read_piped_value() -> Result<Secret> {
    let value = read_piped_secret()?;
    if matches!(value.expose(), [line @ .., b'\n'] if !line.contains(&b'\n')) {
        say(
            "Note: the value ends with a line end, which 'echo' adds. To leave it out, use: \
             printf %s VALUE",
        );
    }
    Ok(value)
}

/// The first line of a pipe or file on stdin.
#[expect(clippy::disallowed_methods, reason = "cuts the line end off")]
pub(crate) fn read_piped_line() -> Result<Secret> {
    let input = read_piped_secret()?;
    let line = input.expose().split(|byte| *byte == b'\n').next();
    Ok(Secret::new(line.unwrap_or_default().to_vec()))
}

/// Read to the end, but at most `max` bytes.
pub(crate) fn read_limited(from: impl AsFd, max: usize) -> Result<Secret> {
    // One more byte shows that the input is too long. The buffer never grows,
    // so the only copy is the one that `Secret` wipes.
    let mut buffer = vec![0; max.saturating_add(1)];
    let mut length = 0_usize;
    let outcome = loop {
        match read(&from, buffer.get_mut(length..).unwrap_or_default()) {
            Ok(0) => break Ok(()),
            Ok(count) => length = length.saturating_add(count),
            Err(error) => break Err(error),
        }
    };
    buffer.truncate(length);
    let secret = Secret::new(buffer);
    outcome.about("cannot read")?;
    if length > max {
        return Err(Error::new(format!("more than {max} bytes")));
    }
    Ok(secret)
}

/// Ask for one hidden line on the terminal, also when stdin is a pipe.
pub(crate) fn prompt_hidden(label: &str) -> Result<Secret> {
    prompt_typed(label)?.map_err(|problem| {
        Error::new(format!("{problem}; nothing was changed"))
            .next("type it again; for a value of several lines: nix-seal edit NAME")
    })
}

/// The same, for a caller that can ask again.
pub(crate) fn prompt_typed(label: &str) -> Result<Typed> {
    let line = on_terminal(|terminal| hidden_line(terminal, label))?;
    line.ok_or_else(|| Error::new(format!("cannot ask for \"{label}\": there is no terminal")))
}

fn hidden_line(terminal: BorrowedFd<'_>, label: &str) -> Result<Typed> {
    let line = {
        // First, so that nothing typed after the label appears is lost.
        let _raw = RawMode::enter(terminal).about("terminal")?;
        write_all(terminal, format!("{label}: ").as_bytes()).about("terminal")?;
        read_line(terminal)
    };
    write_all(terminal, b"\n").about("terminal")?;
    line
}

/// Read keys until Enter, also after a problem: the rest of a bad value must not
/// become the answer to the next question, or a command in the user's shell.
fn read_line(terminal: BorrowedFd<'_>) -> Result<Typed> {
    let mut line = Line {
        value: Vec::with_capacity(MAX_SECRET),
        problem: None,
        source: Source::Keys,
        has_ended: false,
        sequence: None,
    };
    let mut is_unmarked_paste = false;
    let mut key = [0];
    let ended = loop {
        match read(terminal, &mut key) {
            Err(_) | Ok(0) => break Err("the terminal was closed"),
            Ok(_) => {}
        }
        match key[0] {
            // In a paste too, or a lost mark would leave no way out.
            CONTROL_C => break Err(CANCELLED),
            CONTROL_D if line.source == Source::Keys => break Err(CANCELLED),
            key if line.takes_for_sequence(key) => {}
            b'\r' | b'\n' if line.source == Source::Keys => {
                if !has_more(terminal) {
                    break Ok(());
                }
                // Only a paste is that fast. Its first line alone would be half a value.
                is_unmarked_paste = true;
            }
            key => line.add(key),
        }
    };
    let value = Secret::new(line.value);
    ended.map_err(Error::new)?;
    if is_unmarked_paste {
        // Not to be asked again: without marks nobody knows if more of it follows.
        return Err(Error::new(format!("{LINES}; this value was not changed"))
            .next("for a value of several lines: nix-seal edit NAME"));
    }
    Ok(line.problem.map_or(Ok(value), Err))
}

/// A hidden line while it is typed. The terminal does not edit it in this mode, so
/// a key that would move the cursor is refused: the user cannot see that it did not.
struct Line {
    value: Vec<u8>,
    problem: Option<&'static str>,
    source: Source,
    /// A paste may bring one line end, but nothing may follow it.
    has_ended: bool,
    /// What followed `ESC`, until the sequence is complete.
    sequence: Option<Vec<u8>>,
}

/// What sends the bytes at the moment, as far as the terminal says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Keys,
    Paste,
}

impl Line {
    /// Whether a key belongs to an escape sequence: `ESC [`, parameters, and one
    /// final byte. Anything else after `ESC` is no part of it.
    fn takes_for_sequence(&mut self, key: u8) -> bool {
        let Some(mut sequence) = self.sequence.take() else {
            self.sequence = (key == ESCAPE).then(Vec::new);
            return key == ESCAPE;
        };
        match (sequence.is_empty(), key) {
            (true, b'[') | (false, b' '..=b'?') => {
                // No longer than what is compared below.
                if sequence.len() < 8 {
                    sequence.push(key);
                }
                self.sequence = Some(sequence);
            }
            (false, b'@'..=b'~') => {
                sequence.push(key);
                match (sequence.as_slice(), self.source) {
                    (b"[200~", Source::Keys) => self.source = Source::Paste,
                    (b"[201~", Source::Paste) => self.source = Source::Keys,
                    _ => self.refuse(BAD_KEY),
                }
            }
            _ => {
                self.refuse(BAD_KEY);
                // A key of its own, perhaps the start of the next sequence.
                return self.takes_for_sequence(key);
            }
        }
        true
    }

    fn add(&mut self, key: u8) {
        match key {
            b'\r' | b'\n' => self.has_ended = true,
            CONTROL_U if self.source == Source::Keys => {
                self.value.clear();
                self.has_ended = false;
            }
            _ if self.has_ended => self.refuse(LINES),
            erase if BACKSPACE.contains(&erase) && self.source == Source::Keys => {
                erase_character(&mut self.value);
            }
            control if control.is_ascii_control() && control != b'\t' => self.refuse(BAD_KEY),
            _ if self.value.len() == MAX_SECRET => self.refuse("the input is longer than 64 KiB"),
            other => self.value.push(other),
        }
    }

    fn refuse(&mut self, problem: &'static str) {
        self.problem = self.problem.or(Some(problem));
    }
}

/// Whether more keys follow within 20 ms.
fn has_more(terminal: BorrowedFd<'_>) -> bool {
    let mut wait = [PollFd::new(&terminal, PollFlags::IN)];
    let limit = Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    matches!(rustix::event::poll(&mut wait, Some(&limit)), Ok(1..)) && {
        let [fd] = wait;
        fd.revents().contains(PollFlags::IN)
    }
}

/// Remove the last character: its UTF-8 continuation bytes, then its first byte.
fn erase_character(line: &mut Vec<u8>) {
    while line.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {}
}

/// A terminal that neither shows keys nor turns them into signals, until this
/// value is dropped.
///
/// Ctrl-C and Ctrl-Z arrive as ordinary keys, so no key can end the program
/// while the terminal is changed. A `kill` from elsewhere still can; catching it
/// would need unsafe code. `stty sane` repairs the terminal then.
struct RawMode<'a> {
    terminal: BorrowedFd<'a>,
    before: Termios,
}

impl<'a> RawMode<'a> {
    fn enter(terminal: BorrowedFd<'a>) -> rustix::io::Result<Self> {
        let before = tcgetattr(terminal)?;
        let mut raw = before.clone();
        raw.local_modes.remove(
            LocalModes::ECHO
                | LocalModes::ECHONL
                | LocalModes::ICANON
                | LocalModes::ISIG
                // macOS acts on Ctrl-V and Ctrl-O otherwise.
                | LocalModes::IEXTEN,
        );
        // Ctrl-S would stop the output, and this program with it.
        raw.input_modes.remove(InputModes::IXON);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(terminal, OptionalActions::Flush, &raw)?;
        let mode = Self { terminal, before };
        write_all(terminal, MARK_PASTES)?;
        Ok(mode)
    }
}

impl Drop for RawMode<'_> {
    /// Also discards unread input. The rest of a pasted text with several lines
    /// would otherwise be typed into the shell.
    fn drop(&mut self) {
        let marks = write_all(self.terminal, MARK_NO_PASTES);
        let mode = tcsetattr(self.terminal, OptionalActions::Flush, &self.before);
        if marks.and(mode).is_err() {
            say("The terminal could not be restored. Run: stty sane");
        }
    }
}

fn read(from: impl AsFd, buffer: &mut [u8]) -> rustix::io::Result<usize> {
    rustix::io::retry_on_intr(|| rustix::io::read(&from, &mut *buffer))
}

fn write_all(to: BorrowedFd<'_>, mut bytes: &[u8]) -> rustix::io::Result<()> {
    while !bytes.is_empty() {
        let count = rustix::io::retry_on_intr(|| rustix::io::write(to, bytes))?;
        bytes = bytes.get(count..).ok_or(Errno::IO)?;
    }
    Ok(())
}
