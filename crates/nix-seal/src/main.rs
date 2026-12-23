//! `nix-seal`: the program with which an admin edits the secrets directory.
//!
//! Suggested reading order: `directory` (whose secrets), `repository` (what is
//! verified), `known` (which verified state is accepted), `store` (how changes are
//! written), then `commands`.
//! The behaviour is described in `docs/design.md`.

mod admin;
mod args;
mod commands;
mod context;
mod directory;
mod editor;
mod error;
mod known;
mod process;
mod repository;
mod store;
mod terminal;
mod text;

use std::process::ExitCode;

use args::Request;
use context::{Context, Environment};
use error::Result;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            terminal::say(format!("Error: {error}"));
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    seal_fs::harden_process()?;
    match args::parse(commands::COMMANDS, context::arguments())? {
        Request::Help(command) => terminal::print(args::help(commands::COMMANDS, command)),
        Request::Version => terminal::print(concat!("nix-seal ", env!("CARGO_PKG_VERSION"), "\n")),
        Request::Run(args) => {
            let run = args.command.run;
            run(&Context {
                args,
                environment: Environment::read()?,
            })
        }
    }
}
