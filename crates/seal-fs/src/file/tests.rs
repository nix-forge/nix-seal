#![expect(
    clippy::disallowed_methods,
    reason = "tests prepare and inspect plain files"
)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use super::{create_dirs, read_bounded, read_private, split, temporary_name, write_new};
use crate::error::Error;
use crate::testing::{Scratch, chmod, mode};

#[test]
fn reads_up_to_the_limit() {
    let scratch = Scratch::new();
    let path = scratch.write("file", b"12345", 0o644);
    for max in [5, 6, 100_000] {
        assert_eq!(read_bounded(&path, max).unwrap(), b"12345");
    }
    assert!(matches!(
        read_bounded(&path, 4),
        Err(Error::TooLarge { max: 4, .. })
    ));
    let empty = scratch.write("empty", b"", 0o644);
    assert_eq!(read_bounded(&empty, 0).unwrap(), b"");
    #[cfg(target_os = "linux")] // reports the size 0
    {
        let mounts = read_bounded(Path::new("/proc/self/mountinfo"), 1 << 24).unwrap();
        assert_ne!(mounts.len(), 0);
    }
}

#[test]
fn refuses_links_and_special_files() {
    let scratch = Scratch::new();
    let path = scratch.write("file", b"x", 0o600);
    let link = scratch.path("link");
    symlink(&path, &link).unwrap();
    assert!(matches!(read_bounded(&link, 9), Err(Error::Symlink(_))));
    assert!(matches!(
        read_private(&link, 9).err(),
        Some(Error::Symlink(_))
    ));
    assert!(matches!(
        read_bounded(&scratch.path(""), 9),
        Err(Error::NotAFile(_))
    ));
    #[cfg(target_os = "linux")] // must not wait for a writer
    {
        use rustix::fs::{CWD, FileType, Mode, mknodat};
        let pipe = scratch.path("pipe");
        mknodat(CWD, &pipe, FileType::Fifo, Mode::RUSR, 0).unwrap();
        assert!(matches!(read_bounded(&pipe, 9), Err(Error::NotAFile(_))));
    }
}

#[test]
fn private_files_have_one_name_and_one_reader() {
    let scratch = Scratch::new();
    let path = scratch.write("key", b"secret", 0o400);
    assert!(read_private(&path, 6).unwrap().matches(b"secret"));
    assert!(matches!(
        read_private(&path, 5).err(),
        Some(Error::TooLarge { .. })
    ));
    for exposed in [0o440, 0o420, 0o410, 0o404, 0o402, 0o401] {
        chmod(&path, exposed);
        assert!(
            matches!(read_private(&path, 6).err(), Some(Error::Exposed { mode, .. }) if mode == exposed)
        );
    }
    chmod(&path, 0o600);
    fs::hard_link(&path, scratch.path("second")).unwrap();
    assert!(matches!(
        read_private(&path, 6).err(),
        Some(Error::Linked(_))
    ));
    // Store optimisation makes hard links of public files.
    assert_eq!(read_bounded(&path, 6).unwrap(), b"secret");
}

#[test]
fn private_files_do_not_belong_to_others() {
    // Somebody else's file that everybody can read: the shell, seen as owned by
    // root, is acceptable to the owner check and fails the next one.
    let shell = fs::canonicalize("/bin/sh").unwrap();
    assert!(matches!(
        read_private(&shell, 9).err(),
        Some(Error::Exposed { .. } | Error::ForeignOwner { .. })
    ));
}

#[test]
fn write_new_never_replaces() {
    let scratch = Scratch::new();
    let path = scratch.path("file");
    write_new(&path, b"first", 0o400).unwrap();
    assert!(matches!(
        write_new(&path, b"second", 0o400),
        Err(Error::Exists(_))
    ));
    assert_eq!(
        (fs::read(&path).unwrap(), mode(&path)),
        (b"first".to_vec(), 0o400)
    );
    let dangling = scratch.path("dangling");
    symlink("nowhere", &dangling).unwrap();
    assert!(matches!(
        write_new(&dangling, b"x", 0o400),
        Err(Error::Exists(_))
    ));
    assert_eq!(scratch.count(), 2);
}

#[test]
fn create_dirs_sets_the_mode_of_new_directories_only() {
    let scratch = Scratch::new();
    create_dirs(&scratch.path("a/b/c"), 0o775).unwrap();
    for name in ["a", "a/b", "a/b/c"] {
        assert_eq!(mode(&scratch.path(name)), 0o775);
    }
    create_dirs(&scratch.path("a/b/d"), 0o700).unwrap();
    assert_eq!(mode(&scratch.path("a/b")), 0o775);
    create_dirs(&scratch.path("a/b/d"), 0o755).unwrap();
    assert_eq!(mode(&scratch.path("a/b/d")), 0o700);
    scratch.write("file", b"", 0o600);
    assert!(matches!(
        create_dirs(&scratch.path("file"), 0o700),
        Err(Error::NotADirectory(_))
    ));
}

#[test]
fn relative_paths_start_in_the_working_directory() {
    assert!(read_bounded(Path::new("Cargo.toml"), 1 << 16).is_ok());
    create_dirs(Path::new("src"), 0o700).unwrap();
    create_dirs(Path::new(""), 0o700).unwrap();
    let (dir, name) = split(Path::new("plain")).unwrap();
    assert_eq!(name, "plain");
    assert!(dir.names().unwrap().iter().any(|name| name == "Cargo.toml"));
}

#[test]
fn temporary_names_never_repeat() {
    assert_ne!(temporary_name().unwrap(), temporary_name().unwrap());
}

#[test]
fn directories_may_be_links_but_not_the_file() {
    let scratch = Scratch::new();
    fs::create_dir_all(scratch.path("real")).unwrap();
    symlink("real", scratch.path("link")).unwrap();
    create_dirs(&scratch.path("link"), 0o700).unwrap();
    create_dirs(&scratch.path("link/a/b"), 0o755).unwrap();
    assert_eq!(mode(&scratch.path("real/a/b")), 0o755);
    write_new(&scratch.path("link/key"), b"key", 0o400).unwrap();
    assert!(
        read_private(&scratch.path("link/key"), 9)
            .unwrap()
            .matches(b"key")
    );
    symlink("nowhere", scratch.path("dangling")).unwrap();
    assert!(create_dirs(&scratch.path("dangling/a"), 0o700).is_err());
    assert_eq!(scratch.count(), 3);
}
