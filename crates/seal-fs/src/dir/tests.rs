#![expect(
    clippy::disallowed_methods,
    reason = "tests prepare and inspect plain files"
)]

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

use seal_core::Secret;

use super::Dir;
use crate::error::Error;
use crate::testing::{Scratch, chmod, mode};

fn open(scratch: &Scratch) -> Dir {
    Dir::open_trusted(&scratch.path("")).unwrap()
}

#[test]
fn a_trusted_path_has_no_links_and_no_other_writers() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.path("a/b")).unwrap();
    chmod(&scratch.path("a"), 0o755);
    let path = scratch.path("a/b");
    chmod(&path, 0o755);
    assert_eq!(Dir::open_trusted(&path).unwrap().path(), path);
    // Search permission is enough above the last directory.
    chmod(&scratch.path("a"), 0o100);
    Dir::open_trusted(&path).unwrap();

    for bits in [0o770, 0o702, 0o777] {
        chmod(&scratch.path("a"), bits);
        assert!(
            matches!(Dir::open_trusted(&path), Err(Error::WritableByOthers { mode, .. }) if mode == bits)
        );
    }
    chmod(&scratch.path("a"), 0o1777); // like /tmp
    Dir::open_trusted(&path).unwrap();
    chmod(&path, 0o1777); // but not where secrets are written
    assert!(matches!(
        Dir::open_trusted(&path),
        Err(Error::WritableByOthers { .. })
    ));

    symlink("b", scratch.path("a/link")).unwrap();
    symlink("a", scratch.path("up")).unwrap();
    for link in ["a/link", "up/b"] {
        assert!(matches!(
            Dir::open_trusted(&scratch.path(link)),
            Err(Error::NotADirectory(_))
        ));
    }
}

#[test]
fn a_trusted_path_is_absolute_and_plain() {
    for path in ["", "tmp", "./tmp", "/../tmp"] {
        assert!(matches!(
            Dir::open_trusted(Path::new(path)),
            Err(Error::NotAbsolute(_))
        ));
    }
    let scratch = Scratch::new();
    let missing = Dir::open_trusted(&scratch.path("none")).unwrap_err();
    assert!(missing.is_not_found());
    assert!(missing.to_string().contains("none"));
}

#[test]
fn children_are_private_at_first() {
    let scratch = Scratch::new();
    let dir = open(&scratch);
    let child = dir.make_child("a").unwrap();
    assert_eq!(mode(&scratch.path("a")), 0o700);
    child.set_mode(0o751).unwrap();
    assert_eq!(mode(&scratch.path("a")), 0o751);
    assert!(matches!(dir.make_child("a"), Err(Error::Exists(_))));
    dir.child_or_make("a").unwrap();
    dir.child_or_make("b").unwrap();
    chmod(&scratch.path("b"), 0o720);
    assert!(matches!(
        dir.child_or_make("b"),
        Err(Error::WritableByOthers { .. })
    ));
    symlink("a", scratch.path("c")).unwrap();
    assert!(matches!(
        dir.child_or_make("c"),
        Err(Error::NotADirectory(_))
    ));
}

#[test]
fn files_are_created_once_with_owner_and_mode() {
    let scratch = Scratch::new();
    let dir = open(&scratch);
    let me = fs::metadata(scratch.path("")).unwrap();
    let me = (me.uid(), rustix::process::getegid().as_raw());
    drop(dir.create_file("f", b"value", Some(me), 0o440).unwrap());
    assert_eq!(mode(&scratch.path("f")), 0o440);
    assert_eq!(fs::read(scratch.path("f")).unwrap(), b"value");
    assert!(matches!(
        dir.create_file("f", b"", None, 0o400),
        Err(Error::Exists(_))
    ));

    let value = |bytes: &[u8]| Secret::new(bytes.to_vec());
    assert!(dir.file_is("f", &value(b"value"), me, 0o440).unwrap());
    for other in [b"valuE".as_slice(), b"valu", b"values", b""] {
        assert!(!dir.file_is("f", &value(other), me, 0o440).unwrap());
    }
    assert!(!dir.file_is("f", &value(b"value"), me, 0o400).unwrap());
    let (user, group) = (me.0.wrapping_add(1), me.1.wrapping_add(1));
    assert!(
        !dir.file_is("f", &value(b"value"), (user, me.1), 0o440)
            .unwrap()
    );
    assert!(
        !dir.file_is("f", &value(b"value"), (me.0, group), 0o440)
            .unwrap()
    );
    let missing = dir.file_is("none", &value(b""), me, 0o440);
    assert!(missing.unwrap_err().is_not_found());
    symlink("f", scratch.path("link")).unwrap();
    assert!(matches!(
        dir.file_is("link", &value(b"value"), me, 0o440),
        Err(Error::Symlink(_))
    ));
}

#[test]
fn an_owner_that_cannot_be_set_is_an_error() {
    if rustix::process::geteuid().is_root() {
        return; // root may give files away
    }
    let scratch = Scratch::new();
    let error = open(&scratch)
        .create_file("f", b"", Some((0, 0)), 0o400)
        .unwrap_err();
    assert!(error.to_string().contains("change the owner of"), "{error}");
}

#[test]
fn links_are_read_and_replaced_but_not_followed() {
    let scratch = Scratch::new();
    let dir = open(&scratch);
    assert_eq!(dir.read_link("now").unwrap(), None);
    let inner = dir.make_child("inner").unwrap();
    for target in ["one", "two"] {
        inner.make_link("new", target).unwrap();
        inner.rename("new", &dir, "now").unwrap();
        assert_eq!(dir.read_link("now").unwrap().unwrap(), target);
    }
    assert_eq!(inner.names().unwrap().len(), 0);
    let error = dir.read_link("inner").unwrap_err();
    assert!(
        error.to_string().contains("read the symbolic link"),
        "{error}"
    );
}

#[test]
fn remove_all_stays_inside() {
    let scratch = Scratch::new();
    let dir = open(&scratch);
    fs::create_dir_all(scratch.path("tree/a/b")).unwrap();
    fs::create_dir_all(scratch.path("outside")).unwrap();
    scratch.write("outside/keep", b"", 0o600);
    scratch.write("tree/a/b/file", b"", 0o000);
    symlink(scratch.path("outside"), scratch.path("tree/a/link")).unwrap();
    symlink("outside", scratch.path("link")).unwrap();
    for name in ["tree", "link", "missing"] {
        dir.remove_all(name).unwrap();
    }
    assert_eq!(dir.names().unwrap(), ["outside"]);
    assert_eq!(fs::read_dir(scratch.path("outside")).unwrap().count(), 1);
}

#[test]
fn remove_all_reports_what_it_cannot_enter() {
    if rustix::process::geteuid().is_root() {
        return; // root may enter everything
    }
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.path("closed")).unwrap();
    chmod(&scratch.path("closed"), 0o000);
    assert!(open(&scratch).remove_all("closed").is_err());
    chmod(&scratch.path("closed"), 0o700);
}

#[test]
fn a_second_holder_waits_for_the_lock() {
    let scratch = Scratch::new();
    let (first, second) = (open(&scratch), open(&scratch));
    first.lock().unwrap();
    assert!(second.file.try_lock().is_err());
    drop(first);
    second.lock().unwrap();
}
