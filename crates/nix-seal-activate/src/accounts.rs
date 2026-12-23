//! Numeric owners of the delivered files.

use nix::unistd::{Group, User};

use crate::document::Entry;
use crate::error::{Error, Result};

/// User and group ID for an entry.
///
/// `root` is 0 without a lookup, because the `users` instance is delivered before
/// `/etc/passwd` exists on a first boot. Without a name, the file belongs to the
/// running user and group; this is explicit because on macOS a new file would
/// otherwise take the group of its directory.
pub(crate) fn owner(entry: &Entry) -> Result<(u32, u32)> {
    let user = match entry.owner.as_deref() {
        None => rustix::process::geteuid().as_raw(),
        Some("root") => 0,
        Some(name) => User::from_name(name)
            .map_err(lookup("user", name))?
            .ok_or_else(|| Error::NoUser(name.to_owned()))?
            .uid
            .as_raw(),
    };
    let group = match entry.group.as_deref() {
        None => rustix::process::getegid().as_raw(),
        Some("root") => 0,
        Some(name) => Group::from_name(name)
            .map_err(lookup("group", name))?
            .ok_or_else(|| Error::NoGroup(name.to_owned()))?
            .gid
            .as_raw(),
    };
    Ok((user, group))
}

fn lookup(kind: &str, name: &str) -> impl FnOnce(nix::errno::Errno) -> Error {
    move |reason| Error::Lookup {
        name: format!("{kind} {name}"),
        reason,
    }
}
