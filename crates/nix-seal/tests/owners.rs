//! Several owners in one repository, as after a fork.
#![expect(
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that changes files on purpose"
)]

mod common;

use std::fs;

use common::{Lab, copy_dir};

/// Run as another user of the same repository, who has files of their own.
fn as_sam<T>(lab: &Lab, act: impl FnOnce() -> T) -> T {
    let sam = lab.0.join("sam");
    fs::create_dir_all(sam).unwrap();
    lab.swap_user("me", Some("sam"));
    let result = act();
    lab.swap_user("sam", Some("me"));
    result
}

#[test]
fn a_fork_has_secrets_of_its_own() {
    let lab = Lab::filled("fork");
    let mine = lab.state();
    let sams = lab.0.join("repo/secrets/sam");
    as_sam(&lab, || {
        // The key of this user is not there, so the other directory is no reason
        // against a new one. The name of the user is taken.
        lab.run(&["init"])
            .failure(&["secrets/me is already set up", "nix-seal init OWNER"]);
        let run = lab.run(&["init", "sam", "--name", "laptop"]).success();
        assert!(run.stderr.contains("directory = ./secrets/sam;"));
        // Now every command finds the own one, with the same names inside.
        lab.add_target("desktop");
        lab.set("wifi", "sams-value", &["--to", "desktop"]);
        assert_eq!(lab.show("wifi"), "sams-value");
        lab.run(&["init", "other"])
            .failure(&["secrets/sam is already set up"]);

        let other = lab.run(&["--dir", "secrets/me", "show", "wifi"]);
        other.failure(&["no admin key for these secrets", "somebody else's"]);
        lab.pipe(&["--dir", "secrets/me", "set", "wifi"], "x")
            .failure(&["no admin key for these secrets"]);
        lab.run(&["--dir", "secrets/me", "check"]).success();
    });
    assert_eq!(lab.state(), mine);
    assert_eq!(lab.show("wifi"), "wifi-value");

    // What happens to the directory of the other one does not matter here.
    fs::write(sams.join("seal.json"), "{").unwrap();
    lab.set("wifi", "new", &[]);
    fs::remove_file(sams.join("seal.json")).unwrap();
    std::os::unix::fs::symlink("/dev/null", sams.join("seal.json")).unwrap();
    assert_eq!(lab.show("wifi"), "new");
}

/// For example `~/secrets` above the clone of a repository in `~/code`.
#[test]
fn a_new_owner_stays_in_the_git_repository() {
    let lab = Lab::filled("nested");
    let inner = lab.0.join("repo/code/inner");
    fs::create_dir_all(inner.join(".git")).unwrap();
    fs::create_dir_all(inner.join("sub")).unwrap();
    let mut command = lab.command(&["init"]);
    command.current_dir(&inner);
    common::finish(command, "").success();
    assert!(inner.join("secrets/me/seal.json").is_file());
    // Also through a link, whose other way up leads out of the repository.
    fs::remove_dir_all(inner.join("secrets")).unwrap();
    let link = lab.0.join("repo/link");
    std::os::unix::fs::symlink(inner.join("sub"), &link).unwrap();
    let mut command = lab.command(&["init"]);
    command.current_dir(&link).env("PWD", &link);
    common::finish(command, "").success();
    assert!(inner.join("sub/secrets/me/seal.json").is_file());
    fs::rename(inner.join("sub/secrets"), inner.join("secrets")).unwrap();
    // Inside, the one that exists is used.
    let mut command = lab.command(&["init"]);
    command.current_dir(inner.join("sub"));
    common::finish(command, "").failure(&["inner/secrets/me is already set up"]);
}

/// Someone who has no key here, such as CI, must say whose directory is meant.
#[test]
fn without_a_key_the_owner_must_be_named() {
    let lab = Lab::filled("no-key");
    as_sam(&lab, || {
        // One directory needs no choice.
        lab.run(&["check"]).success();
        lab.run(&["init", "sam"]).success();
    });
    fs::create_dir_all(lab.0.join("nobody")).unwrap();
    lab.swap_user("me", Some("nobody"));
    let texts = ["secrets/me, ", "secrets/sam", "--dir DIR", "nix-seal init"];
    for command in [&["check"][..], &["list"], &["set", "x", "--generate"]] {
        lab.run(command).failure(&texts);
    }
    lab.run(&["--dir", "secrets/sam", "check"]).success();
    lab.swap_user("nobody", Some("me"));
    // A key file by name does not tell whose directory it is for.
    let mut command = lab.command(&["check"]);
    command.env("NIX_SEAL_IDENTITY", lab.admin_file());
    common::finish(command, "").failure(&texts);
}

/// The other owner copies or moves the directory, so that a command takes a copy.
#[test]
fn a_copy_with_the_same_id_is_not_taken() {
    let lab = Lab::filled("copied-id");
    let secrets = lab.0.join("repo/secrets");
    let set = ["set", "wifi", "--generate", "--yes"];
    copy_dir(&secrets.join("me"), &secrets.join("sam"));
    lab.run(&set).failure(&["several owners"]);
    fs::remove_dir_all(secrets.join("me")).unwrap();
    lab.run(&set)
        .failure(&["this directory is new on this computer", "secrets/me"]);
}

#[test]
fn names_of_owners() {
    let lab = Lab::new("owner-names");
    for name in ["", "../x", "a/b", "Sam", "a@b", ".hidden"] {
        lab.run(&["init", name])
            .failure(&["cannot be the name of an owner"]);
    }
    let mut command = lab.command(&["init"]);
    command.env_remove("USER");
    common::finish(command, "").failure(&["cannot be the name of an owner"]);
    lab.run(&["--dir", "x", "init", "sam"])
        .failure(&["exclude each other"]);
    lab.run(&["init", "a", "b"])
        .failure(&["too many arguments"]);
    assert!(fs::read_dir(lab.0.join("repo")).unwrap().next().is_none());
    // The login name can have capital letters.
    let mut command = lab.command(&["init"]);
    command.env("USER", "Me");
    common::finish(command, "").success();
    lab.run(&["check"]).success();
}

/// A new secret that nobody can read is rarely what the user wants.
#[test]
fn a_new_secret_asks_who_needs_it() {
    let lab = Lab::filled("who");
    lab.add_target("server");
    let ask = "Who needs it? Targets: desktop, server";
    let set = |name, answer| {
        lab.type_in(&["set", name, "--generate"], &[(ask, answer)])
            .0
    };
    let run = set("both", "server, desktop\n").success();
    assert!(run.stderr.contains("Readers: desktop, server."));
    let run = set("none", "\n").success();
    assert!(run.stderr.contains("Readers: only admins."));
    let state = lab.state();
    // What was typed can be the value, so it is not repeated.
    let run = set("typo", "sever\n").failure(&["not all of these are names of targets"]);
    assert!(!run.stderr.contains("sever\n") && !run.stderr.contains("'sever'"));
    assert_eq!(lab.state(), state);
    // Nobody is asked about a secret that exists, or without a terminal.
    let (run, shown) = lab.type_in(&["set", "wifi", "--generate"], &[]);
    run.success();
    assert!(!shown.contains("Who needs it?"), "{shown}");
    lab.run(&["set", "quiet", "--generate"]).success();
}
