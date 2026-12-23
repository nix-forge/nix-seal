//! The same repository in several directories, links, and Git changing files
//! while a command runs.
#![expect(
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that changes files on purpose"
)]

mod common;
mod forge;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use common::{Lab, Run, copy_dir};
use forge::{admin_key, manifest, sign};
use seal_core::Manifest;

const CONTINUE: &str = "Continue? [y/N]";

fn known(lab: &Lab) -> String {
    fs::read_to_string(lab.0.join("home/.config/nix-seal/known.json")).unwrap()
}

fn edit(lab: &Lab, dir: &str, script: &str) -> Run {
    let mut command = lab.command(&["--dir", dir, "edit", "wifi"]);
    command.env("EDITOR", lab.fake("editor", script));
    common::finish(command, "")
}

/// Another admin of B pushes a copy of B to A, where only a new clone sees it.
#[test]
fn a_new_clone_shows_which_repository_it_is() {
    let lab = Lab::filled("clone");
    let set = |dir| ["--dir", dir, "set", "x", "--generate", "--yes"];
    lab.run(&["--dir", "b", "init", "--name", "laptop"])
        .success();
    copy_dir(&lab.0.join("repo/b"), &lab.0.join("repo/clone"));
    let (run, shown) = lab.type_in(&set("clone"), &[(CONTINUE, "n\n")]);
    run.failure(&["nothing was changed"]);
    let b = fs::canonicalize(lab.0.join("repo/b")).unwrap();
    let id = format!("it has the ID of the repository in {}\r\n", b.display());
    assert!(shown.contains(&id), "{shown}");
    assert!(shown.contains("Signer:  laptop ("), "{shown}");
}

/// A pull replaces a directory above `secrets` with a link to B.
#[test]
fn a_link_does_not_lead_to_another_repository() {
    let lab = Lab::new("link");
    let repo = lab.0.join("repo");
    for dir in ["a/nix/secrets/me", "b/nix/secrets/me"] {
        lab.run(&["--dir", dir, "init", "--name", "me"]).success();
    }
    fs::rename(repo.join("a/nix"), repo.join("a/old")).unwrap();
    symlink("../b/nix", repo.join("a/nix")).unwrap();
    let set = |dir| ["--dir", dir, "set", "token", "--generate"];
    let lead = "held another repository before; it leads to ";
    for dir in ["a/nix/secrets/me", "a/old/../nix/./secrets/me"] {
        lab.run(&set(dir)).failure(&[lead, "on a terminal"]);
    }
    // After `cd a/nix`, only the shell knows the way.
    let within = |pwd: &str| {
        let mut command = lab.command(&["set", "token", "--generate"]);
        command.current_dir(repo.join("a/nix")).env("PWD", pwd);
        common::finish(command, "")
    };
    within(repo.join("a/nix").to_str().unwrap()).failure(&[lead, "on a terminal"]);
    assert!(!repo.join("b/nix/secrets/me/files").exists());
    // A wrong or relative PWD is not used.
    for pwd in [repo.join("a").to_str().unwrap(), "a/nix"] {
        within(pwd).success();
    }
    // The system finds b/nix/secrets/me here, but a person may mean ./nix/secrets/me.
    symlink("b/nix", repo.join("c")).unwrap();
    let run = lab.run(&["--dir", "c/../nix/secrets/me", "check"]);
    run.failure(&["has '..' after a link", "use: --dir "]);
}

/// A link that was always there is one question, and the place is shown.
#[test]
fn a_repository_behind_a_link_can_be_used() {
    let lab = Lab::filled("behind-a-link");
    let repo = lab.0.join("repo");
    fs::create_dir_all(repo.join("real")).unwrap();
    copy_dir(&lab.file(""), &repo.join("real/secrets"));
    symlink("real", repo.join("link")).unwrap();
    let set = |dir| ["--dir", dir, "set", "token", "--generate"];
    let ask = "this directory is new on this computer; it leads to ";
    lab.run(&set("link/secrets")).failure(&[ask]);
    let answers = [(CONTINUE, "y\n")];
    lab.type_in(&set("link/secrets"), &answers).0.success();
    let run = lab.run(&set("link/secrets")).success();
    let place = fs::canonicalize(repo.join("real/secrets")).unwrap();
    let place = format!("Saved in {}\n", place.display());
    assert!(run.stderr.contains(&place), "{}", run.stderr);
    // Both names are known now, and are not taken for two repositories.
    lab.run(&set("real/secrets")).success();
    symlink("real", repo.join("other")).unwrap();
    let run = lab.run(&set("other/secrets")).failure(&[ask]);
    assert!(!run.stderr.contains("/link/secrets"), "{}", run.stderr);
}

/// `cfg` leads to `a/hosts`, and the secrets are in `a/secrets/me`.
#[test]
fn both_ways_up_from_a_link_are_searched() {
    let lab = Lab::new("two-ways");
    let repo = lab.0.join("repo");
    fs::create_dir_all(repo.join("a/hosts")).unwrap();
    symlink("a/hosts", repo.join("cfg")).unwrap();
    lab.run(&["--dir", "a/secrets/me", "init", "--name", "me"])
        .success();
    let within = |args: &[&str]| {
        let mut command = lab.command(args);
        command
            .current_dir(repo.join("cfg"))
            .env("PWD", repo.join("cfg"));
        common::finish(command, "")
    };
    let set = ["set", "token", "--generate"];
    within(&set).success();
    within(&["init"]).failure(&["is already set up"]);
    // Another repository beside the link.
    lab.run(&["init", "--name", "me"]).success();
    let state = lab.state();
    for args in [&set[..], &["init"], &["check"]] {
        within(args).failure(&["came here through a link", "a/secrets\n", "--dir DIR"]);
    }
    assert_eq!(lab.state(), state);
    within(&[
        "--dir",
        repo.join("a/secrets/me").to_str().unwrap(),
        "check",
    ])
    .success();
}

/// It would wait for its own lock forever.
#[test]
fn the_settings_are_no_repository() {
    let lab = Lab::filled("settings-dir");
    let config = lab.0.join("home/.config/nix-seal");
    fs::create_dir_all(lab.0.join("elsewhere")).unwrap();
    let elsewhere = lab.0.join("elsewhere/key.pem");
    let known = config.join("known.json");
    fs::rename(config.join("admin"), lab.0.join("elsewhere/admin")).unwrap();
    fs::remove_file(&known).unwrap();
    let args = ["--dir", config.to_str().unwrap(), "--identity"];
    let args = [&args[..], &[elsewhere.to_str().unwrap(), "init"]].concat();
    let run = lab.run(&args);
    assert!(
        !run.ok && run.stderr.contains("holds the settings"),
        "{}",
        run.stderr
    );
    assert!(!elsewhere.exists() && !config.join("seal.json").exists());
}

#[test]
fn settings_may_be_behind_a_link() {
    let lab = Lab::filled("linked-settings");
    let config = lab.0.join("home/.config/nix-seal");
    fs::rename(&config, lab.0.join("dotfiles")).unwrap();
    symlink(lab.0.join("dotfiles"), &config).unwrap();
    lab.set("wifi", "new", &[]);
    assert!(config.is_symlink());
    lab.set("wifi", "newer", &[]);
}

/// While an editor is open, a reader is removed: by a pull into this directory,
/// or by a command in another clone.
#[test]
fn a_change_does_not_undo_a_newer_one() {
    let lab = Lab::filled("meanwhile");
    let repo = lab.0.join("repo");
    copy_dir(&lab.file(""), &repo.join("clone"));
    let signer = lab.signer("laptop");
    lab.run(&["--dir", "clone", "list", "--signer", &signer])
        .success();
    let program = lab.command(&[]);
    let program = program.get_args().next().unwrap_or(program.get_program());
    let program = format!("cd '{}' && '{}'", repo.display(), program.display());

    let script = format!(
        "{program} target remove desktop --yes && rm -r clone && cp -r secrets/me clone && \
         echo new > \"$1\""
    );
    edit(&lab, "clone", &script).failure(&["changed meanwhile, perhaps by Git"]);
    let clone = || common::files(&repo.join("clone"));
    assert_eq!(clone().len(), lab.state().len());
    let run = edit(&lab, "clone", "echo new > \"$1\"").success();
    assert!(run.stderr.contains("Readers: only admins"));

    fs::remove_dir_all(lab.file("")).unwrap();
    copy_dir(&repo.join("clone"), &lab.file(""));
    let before = clone();
    let script = format!("{program} remove token --yes && echo newer > \"$1\"");
    edit(&lab, "clone", &script).failure(&["changed in another directory meanwhile"]);
    assert_eq!(clone(), before);
}

/// The same while the question is open: the answer is about what was shown.
#[test]
fn an_answer_does_not_undo_a_newer_change() {
    let lab = Lab::filled("answer");
    let clone = lab.0.join("repo/clone");
    copy_dir(&lab.file(""), &clone);
    let before = common::files(&clone);
    let set = ["--dir", "clone", "set", "wifi", "--generate"];
    let remove = || {
        lab.run(&["target", "remove", "desktop", "--yes"]).success();
    };
    let (run, _) = lab.type_after(&set, &[(CONTINUE, "y\n")], remove);
    run.failure(&["knows about the repository changed meanwhile"]);
    assert_eq!(common::files(&clone), before);
    lab.run(&set).failure(&["not the last state", "terminal"]);
}

/// On a conflict, Git leaves `seal.json` as it was, so its hash still fits.
#[test]
fn a_merge_while_an_editor_is_open_is_not_hidden() {
    let lab = Lab::new("merge-meanwhile");
    let user = "[user]\nname = t\nemail = t@example.org\n";
    fs::write(lab.0.join("home/.gitconfig"), user).unwrap();
    lab.git(&["init", "-q", "--initial-branch=main"]);
    lab.run(&["init", "--name", "laptop"]).success();
    lab.add_target("desktop");
    lab.set("wifi", "one", &["--to", "desktop"]);
    lab.git(&["commit", "-qm", "base"]);
    lab.git(&["switch", "-qc", "other"]);
    lab.run(&["revoke", "wifi", "--from", "desktop"]).success();
    lab.git(&["commit", "-qm", "revoke"]);
    lab.git(&["switch", "-q", "main"]);
    let (run, _) = lab.type_in(
        &["set", "local", "--generate", "--yes"],
        &[(CONTINUE, "y\n")],
    );
    run.success();
    lab.git(&["commit", "-qm", "local"]);
    let state = lab.read("seal.json");
    let script = format!(
        "unset GIT_DIR; git -C '{}' merge -q other >&2; echo two > \"$1\"",
        lab.0.join("repo").display()
    );
    edit(&lab, "secrets/me", &script).failure(&["Git reports a conflict"]);
    assert_eq!(lab.read("seal.json"), state);
    assert!(
        lab.git(&["status", "--short"])
            .contains("UU secrets/me/seal.json")
    );
}

/// The state that removes an admin comes from an admin who is new here.
#[test]
fn a_state_that_was_not_recorded_says_so() {
    let lab = Lab::filled("not-recorded");
    let laptop = lab.signer("laptop");
    lab.swap_user("laptop", None);
    let recover = ["recover", "--name", "tower", "--signer", &laptop];
    lab.pipe(&recover, &lab.code()).success();
    let tower = lab.signer("tower");
    lab.swap_user("tower", Some("laptop"));
    lab.run(&["list", "--signer", &tower]).success();

    lab.swap_user("laptop", None);
    let recover = ["recover", "--name", "third", "--signer", &tower];
    lab.pipe(&recover, &lab.code()).success();
    let run = lab.run(&["admin", "remove", "tower", "--yes"]).success();
    let third = lab.signer("third");
    let list = format!("nix-seal list --signer {third}");
    assert!(run.stderr.contains(&list), "{}", run.stderr);

    lab.swap_user("third", Some("laptop"));
    let run = lab.run(&["list"]).success();
    for text in ["was not recorded", "nix-seal list --signer FINGERPRINT"] {
        assert!(run.stderr.contains(text), "{}", run.stderr);
    }
    assert!(known(&lab).contains(&tower));
    let run = lab.run(&["list", "--signer", &third]).success();
    assert!(!run.stderr.contains("not recorded"));
    assert!(!known(&lab).contains(&tower));
}

/// An older state brings back a recovery code that leaked.
#[test]
fn an_older_recovery_key_is_shown() {
    let lab = Lab::filled("old-code");
    copy_dir(&lab.file(""), &lab.0.join("old"));
    let key = manifest(&lab, &admin_key(&lab)).recovery.encryption;
    lab.run(&["recovery", "replace", "--leaked", "--yes"])
        .success();
    fs::remove_dir_all(lab.file("")).unwrap();
    copy_dir(&lab.0.join("old"), &lab.file(""));
    let run = lab.run(&["set", "wifi", "--generate"]);
    let short: String = key.to_string().chars().take(32).collect();
    let right = format!("\n  whoever has the recovery code, key {short}\n");
    let run = run.failure(&[&right]);
    assert!(!run.stderr.contains("nobody can read more"));
}

/// The advice for a key that is there must never cost a key.
#[test]
fn an_admin_key_is_never_overwritten() {
    let lab = Lab::filled("backup-names");
    let key = lab.admin_file();
    let older = format!("{}.old1", key.display());
    fs::write(&older, "older").unwrap();
    let hint = format!("mv {} {}.old2 && ", key.display(), key.display());
    lab.run(&["recover"])
        .failure(&[&hint, "'recover' that was interrupted"]);

    // This file may be the key of another repository.
    let mine = lab.0.join("mine.pem");
    fs::rename(&key, &mine).unwrap();
    let args = ["--identity", mine.to_str().unwrap(), "recover"];
    let run = lab
        .run(&args)
        .failure(&["choose a file that does not exist"]);
    assert!(!run.stderr.contains("mv "));
    let mut command = lab.command(&["recover"]);
    command.env("NIX_SEAL_IDENTITY", &mine);
    let run = common::finish(command, "").failure(&["unset NIX_SEAL_IDENTITY"]);
    assert!(!run.stderr.contains("mv "));
}

/// The two common ways in which the configuration of a repository names programs.
#[test]
fn git_runs_no_hooks_and_no_monitor() {
    let lab = Lab::filled("planted");
    let mark = lab.0.join("executed");
    lab.git(&["init", "-q", "secrets/me"]);
    let hook = lab.file(".git/hook.sh");
    fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", mark.display())).unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let config = fs::read_to_string(lab.file(".git/config")).unwrap();
    let config = config + "[core]\n\tfsmonitor = .git/hook.sh\n";
    lab.write(".git/config", config);
    fs::copy(&hook, lab.file(".git/hooks/post-index-change")).unwrap();
    // The attack works against a plain call of git.
    lab.git(&["-C", "secrets/me", "ls-files", "--modified"]);
    assert!(mark.exists());
    fs::remove_file(&mark).unwrap();
    lab.run(&["check"]).success();
    lab.set("wifi", "new", &[]);
    assert!(!mark.exists());
}

/// A command that is killed while it stages leaves a complete directory, but the
/// next commit would not be.
#[test]
fn check_tells_what_a_commit_would_miss() {
    let lab = Lab::new("unstaged");
    lab.git(&["init", "-q"]);
    fs::write(lab.0.join("repo/.gitignore"), "*.cms\n").unwrap();
    lab.run(&["init", "--name", "laptop"]).success();
    lab.set("wifi", "one", &[]);
    let note = "Note: not everything here is staged";
    let check = || lab.run(&["check"]).success().stderr;
    assert!(!check().contains(note), "{}", check());

    lab.git(&["rm", "-q", "--cached", "secrets/me/files/wifi.cms"]);
    let shown = check();
    let command = "git add --all --force -- ";
    assert!(shown.contains(note), "{shown}");
    let dir = shown.split_once(command).unwrap().1.lines().next().unwrap();
    lab.git(&["add", "--all", "--force", "--", dir]);
    assert!(!check().contains(note));

    // A file that belongs to an older state.
    let index = lab.0.join("repo/.git/index");
    let old = fs::read(&index).unwrap();
    lab.set("wifi", "two", &[]);
    fs::write(index, old).unwrap();
    assert!(check().contains(note));
}

/// The number of an accepted state also counts for the check of the record.
#[test]
fn a_known_state_in_a_new_place_can_be_changed() {
    let lab = Lab::filled("moved");
    let signer = lab.signer("laptop");
    fs::rename(lab.file(""), lab.0.join("repo/moved")).unwrap();
    let set = ["--dir", "moved", "set", "wifi", "--generate"];
    lab.run(&[&set[..], &["--signer", &signer]].concat())
        .success();
    lab.run(&set).success();
    let bytes = |file: &str| fs::read(lab.0.join("repo/moved").join(file)).unwrap();
    let key = admin_key(&lab);
    let signature = bytes("seal.json.sig");
    let state = Manifest::verify(&bytes("seal.json"), &signature, &[key_of(&key)]).unwrap();
    assert_eq!(state.serial, 7);
    copy_dir(Path::new(&lab.0.join("repo/moved")), &lab.file(""));
    sign(&lab, &state, &key);
    lab.run(&["set", "wifi", "--generate"]).success();
}

fn key_of(key: &seal_core::SigningIdentity) -> seal_core::SignerKey {
    seal_core::SignerKey::from_pem(key.signer().to_pem().as_bytes()).unwrap()
}
