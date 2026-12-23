#![expect(
    clippy::disallowed_methods,
    reason = "tests prepare and inspect plain files"
)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use super::{read_optional, remove, write_atomic};
use crate::error::Error;
use crate::file::read_bounded;
use crate::testing::{Scratch, mode};

#[test]
fn only_a_missing_file_is_optional() {
    let scratch = Scratch::new();
    assert_eq!(read_optional(&scratch.path("none"), 9).unwrap(), None);
    assert!(
        read_bounded(&scratch.path("none"), 9)
            .unwrap_err()
            .is_not_found()
    );
    let path = scratch.write("file", b"x", 0o600);
    assert_eq!(read_optional(&path, 9).unwrap().unwrap(), b"x");
    assert!(!read_optional(&path, 0).unwrap_err().is_not_found());
    symlink("file", scratch.path("link")).unwrap();
    assert!(matches!(
        read_optional(&scratch.path("link"), 9),
        Err(Error::Symlink(_))
    ));
}

#[test]
fn write_atomic_replaces_with_the_exact_mode() {
    let scratch = Scratch::new();
    let path = scratch.path("file");
    for (content, bits) in [(b"one", 0o444), (b"two", 0o600), (b"six", 0o666)] {
        write_atomic(&path, content, bits).unwrap();
        assert_eq!(
            (fs::read(&path).unwrap(), mode(&path)),
            (content.to_vec(), bits)
        );
        assert_eq!(scratch.count(), 1);
    }
}

#[test]
fn write_atomic_replaces_a_link_and_not_its_target() {
    let scratch = Scratch::new();
    let target = scratch.write("target", b"keep", 0o600);
    let link = scratch.path("link");
    symlink(&target, &link).unwrap();
    write_atomic(&link, b"new", 0o600).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(read_bounded(&link, 9).unwrap(), b"new");
}

#[test]
fn a_failed_write_leaves_nothing_behind() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.path("dir")).unwrap();
    assert!(write_atomic(&scratch.path("dir"), b"x", 0o600).is_err());
    assert_eq!(scratch.count(), 1);
    let missing = write_atomic(&scratch.path("none/file"), b"x", 0o600);
    assert!(missing.unwrap_err().is_not_found());
    assert!(write_atomic(Path::new("/"), b"x", 0o600).is_err());
}

#[test]
fn remove_accepts_a_missing_file() {
    let scratch = Scratch::new();
    let path = scratch.write("file", b"", 0o600);
    remove(&path).unwrap();
    assert_eq!(scratch.count(), 0);
    remove(&path).unwrap();
    fs::create_dir_all(&path).unwrap();
    assert!(remove(&path).is_err());
}
