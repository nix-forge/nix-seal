//! The commands and their help.

mod admins;
mod check;
mod fill;
mod secrets;
mod targets;
mod wanted;

use seal_core::PartyName;

use crate::args::{Command, Takes};
use crate::context::Context;
use crate::error::{Context as _, Result};

/// The NAME of `target` and `admin` commands.
fn party(context: &Context) -> Result<PartyName> {
    let name = context.args.name();
    PartyName::parse(name).about(format!("'{}'", name.escape_debug()))
}

/// For commands without details or options.
const PLAIN: Command = Command {
    name: "",
    usage: "",
    summary: "",
    details: "",
    example: "",
    options: &[],
    run: check::list,
};

pub(crate) const COMMANDS: &[Command] = &[
    Command {
        name: "init",
        usage: "[OWNER] [--name NAME] [--passphrase]",
        summary: "Create your admin key, the recovery code and secrets/OWNER",
        details: "OWNER is a name for you, by default your user name. In a fork, or a repository\n\
                  that you share, your secrets are beside those of other owners, and nobody can\n\
                  read or change those of somebody else.\n\
                  Prints the recovery code once, on stdout. Write it down: with it and the\n\
                  repository you can restore everything. --passphrase protects the admin key\n\
                  file with a passphrase. --name is the name of the key on this computer.",
        example: "nix-seal init",
        options: &[("name", Takes::One), ("passphrase", Takes::Nothing)],
        run: admins::init,
    },
    Command {
        name: "target add",
        usage: "NAME (--local | --home | --ssh DEST | --pem FILE | --create DIR) [--replace]",
        summary: "Add a machine or Home Manager user, or replace its key",
        details: "--local       this machine (uses sudo if it has no key yet)\n\
                  --home        your Home Manager on this machine\n\
                  --ssh DEST    another machine; for a NAME like alice@desktop, that user\n\
                  --pem FILE    a public key printed by 'nix-seal keygen'\n\
                  --create DIR  a new key in DIR, for nixos-anywhere --extra-files DIR\n\
                  --replace     the target has a new key; encrypt again what it may read",
        example: "nix-seal target add desktop --ssh root@desktop",
        options: &[
            ("local", Takes::Nothing),
            ("home", Takes::Nothing),
            ("ssh", Takes::One),
            ("pem", Takes::One),
            ("create", Takes::One),
            ("replace", Takes::Nothing),
        ],
        run: targets::add,
    },
    Command {
        name: "target remove",
        usage: "NAME",
        summary: "Remove a target and mark what it could read for rotation",
        example: "nix-seal target remove old-laptop",
        run: targets::remove,
        ..PLAIN
    },
    Command {
        name: "fill",
        usage: "[HOST] [--rotate]",
        summary: "Create every secret that a machine and its homes need",
        details: "Reads your Nix configuration, generates the secrets that say 'generate', asks for\n\
                  the others one by one, and saves each at once. HOST is the name of a configuration\n\
                  in flake.nix, by default the one of this machine. --rotate also replaces those\n\
                  that are marked for it, each after a question. Needs a flake. Declare in it\n\
                  what you need: nixSeal.secrets.NAME = { };",
        example: "nix-seal fill desktop",
        options: &[("rotate", Takes::Nothing)],
        run: fill::fill,
    },
    Command {
        name: "set",
        usage: "NAME [--to TARGET]... [--generate]",
        summary: "Create or replace a secret",
        details: "Asks for the value, or reads it unchanged from a pipe. --generate makes a random\n\
                  one of 32 letters and digits. --to adds a reader; the present readers stay.\n\
                  Without it, a new secret asks who needs it.",
        example: "nix-seal set wifi --to desktop --to laptop",
        options: &[("to", Takes::Many), ("generate", Takes::Nothing)],
        run: secrets::set,
    },
    Command {
        name: "edit",
        usage: "NAME [--to TARGET]...",
        summary: "Create or change a secret in $EDITOR",
        details: "Text of several lines keeps its last line end. A single line, such as a password,\n\
                  is stored without the one that editors add.",
        example: "nix-seal edit mail/smtp --to server",
        options: &[("to", Takes::Many)],
        run: secrets::edit,
    },
    Command {
        name: "show",
        usage: "NAME",
        summary: "Print the value of a secret",
        example: "nix-seal show wifi",
        run: secrets::show,
        ..PLAIN
    },
    Command {
        name: "grant",
        usage: "NAME... --to TARGET",
        summary: "Let a target read secrets",
        example: "nix-seal grant wifi mail/smtp --to laptop",
        options: &[("to", Takes::Many)],
        run: secrets::grant,
        ..PLAIN
    },
    Command {
        name: "revoke",
        usage: "NAME... --from TARGET",
        summary: "Stop a target from reading secrets and mark them for rotation",
        details: "The target may have kept the value, so replace the value too.",
        example: "nix-seal revoke wifi --from laptop",
        options: &[("from", Takes::Many)],
        run: secrets::revoke,
    },
    Command {
        name: "remove",
        usage: "NAME",
        summary: "Delete a secret",
        example: "nix-seal remove wifi",
        run: secrets::remove,
        ..PLAIN
    },
    Command {
        name: "list",
        usage: "",
        summary: "Show secrets, readers, dates and rotation marks",
        example: "nix-seal list",
        run: check::list,
        ..PLAIN
    },
    Command {
        name: "check",
        usage: "[--signer SHA512]",
        summary: "Verify everything without a private key, for CI and hooks",
        details: "Fails if any file differs from what an admin signed. With --signer, that admin\n\
                  must have this fingerprint. Use that in CI, which knows no signer of its own.",
        example: "nix-seal check",
        run: check::check,
        ..PLAIN
    },
    Command {
        name: "recover",
        usage: "[--name NAME] [--passphrase]",
        summary: "Make this computer an admin with the recovery code",
        details: "For a lost admin key, or for a second computer. Asks for the code, or reads it\n\
                  from a pipe.",
        example: "nix-seal recover",
        options: &[("name", Takes::One), ("passphrase", Takes::Nothing)],
        run: admins::recover,
    },
    Command {
        name: "admin remove",
        usage: "NAME",
        summary: "Remove another admin and mark everything for rotation",
        details: "Also makes a new recovery code and prints it once, on stdout.",
        example: "nix-seal admin remove old-laptop-admin",
        run: admins::remove,
        ..PLAIN
    },
    Command {
        name: "recovery replace",
        usage: "[--leaked]",
        summary: "Make a new recovery code, for a lost or leaked one",
        details: "Prints the new code once, on stdout. The old one still opens the versions in Git\n\
                  history. --leaked also marks every secret for rotation.",
        example: "nix-seal recovery replace",
        options: &[("leaked", Takes::Nothing)],
        run: admins::replace_code,
    },
    Command {
        name: "keygen",
        usage: "[--home | --path FILE]",
        summary: "Create the key of this machine if absent; print the public key",
        details: "Without an option: /var/lib/nix-seal/target.key, which needs root.\n\
                  --home: ~/.config/nix-seal/target.key, for Home Manager.",
        example: "sudo nix-seal keygen",
        options: &[("home", Takes::Nothing), ("path", Takes::One)],
        run: targets::keygen,
    },
];
