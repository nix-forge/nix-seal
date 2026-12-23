//! Bounded reads, atomic private writes and directory handles for nix-seal.
//!
//! Rules that hold for every function here:
//!
//! - The final component of a path is never followed when it is a symbolic
//!   link.
//! - Owner and mode are read and set through the open descriptor, so they apply
//!   to the file that was opened and not to whatever has its name later.
//! - A file gets its name only when its content, owner and mode are final.
//! - Errors name the path and the operation, never the content.
//!
//! The functions taking a [`Path`](std::path::Path) serve files whose directory
//! belongs to the user. [`Dir`] serves the program that runs as root: it checks
//! every directory of a path and then works relative to open descriptors.
//!
//! An audit of what runs as root can skip `admin_only`.

mod admin_only;
mod dir;
mod error;
mod file;
mod process;
#[cfg(test)]
mod testing;

pub use admin_only::{read_optional, remove, write_atomic};
pub use dir::Dir;
pub use error::{Error, Result};
pub use file::{create_dirs, read_bounded, read_private, write_new};
pub use process::harden_process;
