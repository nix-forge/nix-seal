//! Command line: one table describes every command, its options and its help,
//! so that they cannot disagree.

use std::ffi::OsString;

use lexopt::{Arg, ValueExt};

use crate::context::Context;
use crate::error::{Error, Result};

/// How an option takes a value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Takes {
    Nothing,
    /// One value; the option may appear once.
    One,
    /// One value each time the option appears.
    Many,
}

/// One command.
pub(crate) struct Command {
    pub(crate) name: &'static str,
    /// What follows the name in the usage line. Starts with NAME if the command
    /// needs one, with NAME... if it takes several, and with a word in brackets
    /// if it takes one but does not need it.
    pub(crate) usage: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) details: &'static str,
    pub(crate) example: &'static str,
    pub(crate) options: &'static [(&'static str, Takes)],
    pub(crate) run: fn(&Context) -> Result<()>,
}

/// Accepted by every command.
const GLOBAL: &[(&str, Takes)] = &[
    ("dir", Takes::One),
    ("identity", Takes::One),
    ("signer", Takes::One),
    ("yes", Takes::Nothing),
    (SIGNALS_IGNORED, Takes::Nothing),
];

/// Internal, and not in any help: `edit` started itself again.
pub(crate) const SIGNALS_IGNORED: &str = "signals-ignored";

/// A command line that matches its command.
pub(crate) struct Args {
    pub(crate) command: &'static Command,
    words: Vec<String>,
    options: Vec<(&'static str, String)>,
}

/// What the user asked for.
pub(crate) enum Request {
    Run(Args),
    Help(Option<&'static Command>),
    Version,
}

impl Args {
    pub(crate) fn has(&self, option: &str) -> bool {
        self.value(option).is_some()
    }

    pub(crate) fn value(&self, option: &str) -> Option<&str> {
        self.values(option).next()
    }

    pub(crate) fn values(&self, option: &str) -> impl Iterator<Item = &str> {
        self.options
            .iter()
            .filter(move |(name, _)| *name == option)
            .map(|(_, value)| value.as_str())
    }

    /// The names after the command.
    pub(crate) fn names(&self) -> &[String] {
        &self.words
    }

    /// The only NAME after the command. Empty for a command without one.
    pub(crate) fn name(&self) -> &str {
        self.words.first().map_or("", String::as_str)
    }
}

/// The part of a command line that was read so far.
#[derive(Default)]
struct Draft {
    /// `target`, `admin` or `recovery`, whose commands have two words.
    group: String,
    command: Option<&'static Command>,
    wants_help: bool,
    words: Vec<String>,
    options: Vec<(&'static str, String)>,
}

/// Read the arguments that follow the program name.
pub(crate) fn parse(
    commands: &'static [Command],
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Request> {
    let mut parser = lexopt::Parser::from_args(arguments);
    let mut draft = Draft::default();
    while let Some(argument) = parser.next().map_err(|error| draft.error(error))? {
        let option = match argument {
            Arg::Value(word) => {
                draft.add_word(commands, word)?;
                continue;
            }
            Arg::Short('h') | Arg::Long("help") => {
                draft.wants_help = true;
                continue;
            }
            Arg::Short('V') | Arg::Long("version") => return Ok(Request::Version),
            Arg::Short('y') => "yes".to_owned(),
            Arg::Long(name) => name.to_owned(),
            Arg::Short(name) => name.to_string(),
        };
        draft.add_option(&option, &mut parser)?;
    }
    draft.finish()
}

impl Draft {
    fn add_word(&mut self, commands: &'static [Command], word: OsString) -> Result<()> {
        let word = word
            .into_string()
            .or(Err(Error::new("the arguments are not valid UTF-8")))?;
        if self.command.is_some() {
            self.words.push(word);
        } else if word == "help" && self.group.is_empty() {
            self.wants_help = true;
        } else if self.group.is_empty() && matches!(word.as_str(), "target" | "admin" | "recovery")
        {
            self.group = word + " ";
        } else {
            self.command = Some(find(commands, &format!("{}{word}", self.group))?);
        }
        Ok(())
    }

    fn add_option(&mut self, name: &str, parser: &mut lexopt::Parser) -> Result<()> {
        let own = self.command.map_or(&[][..], |command| command.options);
        let known = GLOBAL.iter().chain(own).find(|(known, _)| *known == name);
        let Some(&(name, takes)) = known else {
            let name = name.escape_debug();
            return Err(self.error(format!("unknown option '{name}'")));
        };
        if takes != Takes::Many && self.options.iter().any(|(given, _)| *given == name) {
            return Err(self.error(format!("--{name} is given twice")));
        }
        let value = match takes {
            Takes::Nothing => Ok(String::new()),
            Takes::One | Takes::Many => parser.value().and_then(ValueExt::string),
        };
        let value = value.map_err(|error| self.error(error))?;
        self.options.push((name, value));
        Ok(())
    }

    fn finish(self) -> Result<Request> {
        if self.wants_help {
            return Ok(Request::Help(self.command));
        }
        let Some(command) = self.command else {
            return if self.group.is_empty() && self.options.is_empty() {
                Ok(Request::Help(None))
            } else {
                Err(self.error("the command is incomplete"))
            };
        };
        let least = usize::from(command.usage.starts_with("NAME"));
        let most = if command.usage.starts_with("NAME...") {
            usize::MAX
        } else {
            let is_optional = |usage: &str| usage.starts_with('[') && !usage.starts_with("[-");
            least.max(usize::from(is_optional(command.usage)))
        };
        if self.words.len() < least {
            return Err(self.error("NAME is missing"));
        }
        if self.words.len() > most {
            return Err(self.error("too many arguments"));
        }
        Ok(Request::Run(Args {
            command,
            words: self.words,
            options: self.options,
        }))
    }

    fn error(&self, problem: impl std::fmt::Display) -> Error {
        let command = self
            .command
            .map_or(String::new(), |command| format!(" {}", command.name));
        Error::new(problem.to_string()).next(format!("nix-seal help{command}"))
    }
}

fn find(commands: &'static [Command], name: &str) -> Result<&'static Command> {
    let command = commands.iter().find(|command| command.name == name);
    command.ok_or_else(|| {
        let name = name.escape_debug();
        Error::new(format!("there is no command '{name}'")).next("nix-seal help")
    })
}

/// The overview, or the help of one command.
pub(crate) fn help(commands: &[Command], command: Option<&Command>) -> String {
    let Some(command) = command else {
        let lines = commands
            .iter()
            .map(|command| format!("  {:<18}{}\n", command.name, command.summary));
        return format!("{INTRODUCTION}{}{GLOBAL_HELP}", lines.collect::<String>());
    };
    let details = match command.details {
        "" => String::new(),
        text => format!("\n{text}\n"),
    };
    format!(
        "{}.\n\nUsage:\n  nix-seal {} {}\n{details}\nExample:\n  {}\n",
        command.summary, command.name, command.usage, command.example
    )
}

const INTRODUCTION: &str = "\
nix-seal keeps secrets for NixOS, nix-darwin and Home Manager encrypted in Git.

Start:
  nix-seal init
  nix-seal target add desktop --local
  nix-seal fill desktop      asks for what your configuration needs

Commands:
";

const GLOBAL_HELP: &str = "
Options of every command:
  --dir DIR        the secrets directory (default: your own below secrets/, here or
                   in a parent)
  --identity FILE  your admin key (default: ~/.config/nix-seal/admin/ID.pem)
  --signer SHA512  who must have signed the present state (full fingerprint)
  --yes, -y        do not ask for confirmation

Help and an example for one command: nix-seal help set
";
