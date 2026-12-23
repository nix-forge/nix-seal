//! `keygen` and the command line.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::process::Command;

use seal_core::{RecipientKey, Secret, TargetIdentity};

use crate::site::{Run, Site, run};

fn program(arguments: &[&str]) -> Run {
    run(Command::new(env!("CARGO_BIN_EXE_nix-seal-activate")).args(arguments))
}

fn keygen(path: &Path) -> Run {
    // The unusual umask must not reach the new files.
    let program = env!("CARGO_BIN_EXE_nix-seal-activate");
    let script = format!("umask 077; exec {program} keygen \"$0\"");
    run(Command::new("sh").arg("-c").arg(script).arg(path))
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn keygen_creates_once_and_repeats_the_public_key() {
    let site = Site::new();
    let (key, public) = (site.path("a/b/key"), site.path("a/b/key.pub"));
    let first = keygen(&key);
    assert!(first.ok, "{}", first.stderr);
    assert_eq!((mode(&key), mode(&public)), (0o400, 0o444));
    assert_eq!(
        (mode(&site.path("a")), mode(&site.path("a/b"))),
        (0o755, 0o755)
    );
    assert_eq!(fs::read_to_string(&public).unwrap(), first.stdout);
    let private = fs::read(&key).unwrap();
    let identity = TargetIdentity::from_pem(&Secret::new(private.clone())).unwrap();
    assert_eq!(
        *identity.recipient(),
        RecipientKey::from_pem(first.stdout.as_bytes()).unwrap()
    );

    assert_eq!(keygen(&key).stdout, first.stdout);
    // A run was killed between the two files.
    fs::remove_file(&public).unwrap();
    assert_eq!(keygen(&key).stdout, first.stdout);
    assert_eq!(fs::read_to_string(&public).unwrap(), first.stdout);
    assert_eq!(fs::read(&key).unwrap(), private);
    assert_eq!(fs::read_dir(site.path("a/b")).unwrap().count(), 2);
}

#[test]
fn keygen_replaces_nothing() {
    let site = Site::new();
    let key = site.path("target.key");
    let original = fs::read(&key).unwrap();
    let refused = |text: &str| {
        let run = keygen(&key);
        assert!(
            !run.ok && run.stdout.is_empty() && run.stderr.contains(text),
            "{}",
            run.stderr
        );
    };

    site.write("target.key.pub", b"other", 0o444);
    refused("does not belong to the private key beside it");
    assert_eq!(fs::read(site.path("target.key.pub")).unwrap(), b"other");
    assert_eq!(fs::read(&key).unwrap(), original);

    site.write("target.key", b"damaged", 0o400);
    refused("the file does not hold the expected PEM blocks");
    assert_eq!(fs::read(&key).unwrap(), b"damaged");
    site.write("target.key", &original, 0o444);
    refused("other users can access");

    fs::remove_file(&key).unwrap();
    symlink("nowhere", &key).unwrap();
    refused("is a symbolic link");
    assert!(!site.path("nowhere").exists());
}

#[test]
fn keygen_follows_linked_directories() {
    let site = Site::new();
    fs::create_dir_all(site.path("dotfiles")).unwrap();
    symlink("dotfiles", site.path(".config")).unwrap();
    let first = keygen(&site.path(".config/nix-seal/target.key"));
    assert!(first.ok, "{}", first.stderr);
    assert!(site.path("dotfiles/nix-seal/target.key.pub").exists());
    symlink("dotfiles/nix-seal", site.path("direct")).unwrap();
    assert_eq!(keygen(&site.path("direct/target.key")).stdout, first.stdout);
    assert!(keygen(&site.path("direct/second.key")).ok);
}

#[test]
fn wrong_arguments_show_the_usage() {
    for arguments in [
        &[][..],
        &["apply"],
        &["apply", "a", "--root"],
        &["apply", "a", "--boot", "b"],
        &["check"],
        &["check", "a", "b"],
        &["keygen"],
        &["mount"],
        &["show", "a"],
    ] {
        let run = program(arguments);
        assert!(!run.ok && run.stdout.is_empty(), "{arguments:?}");
        assert!(
            run.stderr.contains("apply CONFIG [--root DIR]"),
            "{}",
            run.stderr
        );
    }
    let code = |arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_nix-seal-activate"));
        command.args(arguments).output().unwrap().status.code()
    };
    assert_eq!(
        (code(&[]), code(&["check", "/nowhere"])),
        (Some(2), Some(1))
    );
}
