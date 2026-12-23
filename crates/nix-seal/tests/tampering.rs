//! Changed, swapped, forged, extra and half-written files.
#![expect(
    clippy::disallowed_methods,
    clippy::string_slice,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that damages files on purpose"
)]

mod common;
mod forge;

use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::Lab;
use forge::{admin_key, manifest, sign};
use seal_core::{
    Admin, Digest, PartyName, RecipientKey, RecoveryCode, Secret, SecretName, SigningIdentity,
    TargetIdentity,
};

/// Every kind of change; none may alter a file.
const CHANGES: &[&[&str]] = &[
    &["set", "wifi", "--generate"],
    &["set", "new", "--generate"],
    &["grant", "token", "--to", "desktop"],
    &["revoke", "wifi", "--from", "desktop"],
    &["remove", "token", "--yes"],
    &["target", "remove", "desktop", "--yes"],
    &["target", "add", "other", "--create", "../other"],
    &["recovery", "replace", "--yes"],
];

/// `check` names the problem, and all changes are refused.
#[track_caller]
fn refused(lab: &Lab, problem: &str) {
    refuses(lab, problem, "git restore -- ", CHANGES);
}

#[track_caller]
fn refuses(lab: &Lab, problem: &str, hint: &str, changes: &[&[&str]]) {
    let state = lab.state();
    lab.run(&["check"]).failure(&[problem, hint]);
    for change in changes {
        lab.run(change).failure(&[problem, hint]);
    }
    assert_eq!(lab.state(), state);
}

#[test]
fn damage_to_any_file_is_found() {
    let lab = Lab::filled("damage");
    let root = lab.0.join("repo/secrets/me");
    let good = lab.state();
    assert_eq!(good.len(), 10);
    // One kind of change for each damage; other tests try all of them.
    let mut kinds = CHANGES.chunks(1).cycle();
    for (path, content) in &good {
        let name = path.strip_prefix(&root).unwrap().to_str().unwrap();
        // Without the key of the signer, nothing can be said about the others.
        let shown = match name {
            "seal.json" | "seal.json.sig" => "seal.json",
            "keys/laptop.pem" => "keys/ do not belong together",
            other => other,
        };
        let mut refused = || refuses(&lab, shown, "git restore -- ", kinds.next().unwrap());
        let mut damaged = content.clone();
        let middle = damaged.len() / 2;
        *damaged.get_mut(middle).unwrap() ^= 1;
        fs::write(path, damaged).unwrap();
        refused();
        fs::remove_file(path).unwrap();
        // Without this file, the directory is not recognised at all.
        let is_manifest = name == "seal.json";
        if is_manifest {
            lab.run(&["check"])
                .failure(&["there is no secrets/OWNER/seal.json"]);
            lab.run(&["init", "--yes"]).failure(&["holds other files"]);
        } else {
            refused();
        }
        symlink("/dev/null", path).unwrap();
        if is_manifest {
            lab.run(&["check"]).failure(&["is a symbolic link"]);
        } else {
            refused();
        }
        fs::remove_file(path).unwrap();
        fs::write(path, content).unwrap();
    }
    lab.run(&["check"]).success();
}

/// The only backup: nobody notices damage in daily use, and a wrong file must
/// not look like a wrong code.
#[test]
fn damage_to_the_recovery_key_is_found_before_asking_for_the_code() {
    let lab = Lab::filled("recovery-key");
    let good = lab.read("keys/recovery.key.pem");
    let signer = lab.signer("laptop");
    fs::remove_dir_all(lab.0.join("home/.config/nix-seal")).unwrap();
    let recover = ["recover", "--name", "tower", "--signer", &signer];

    let changed = (0..good.len()).step_by(499).chain([good.len() - 1]);
    let changed = changed.map(|at| {
        let mut bad = good.clone();
        *bad.get_mut(at).unwrap() ^= 1;
        bad
    });
    // An intact file, but with another key.
    let code = RecoveryCode::generate().unwrap();
    let other = TargetIdentity::generate().unwrap();
    let other = other.to_encrypted_pem(code.as_password()).unwrap();
    let shorter = good.split_last().unwrap().1.to_vec();
    for bad in changed.chain([other, shorter, [&good[..], b"\n"].concat()]) {
        lab.write("keys/recovery.key.pem", bad);
        let found = "keys/recovery.key.pem is not the file";
        lab.run(&["check"]).failure(&[found, "git restore -- "]);
        // This is no code at all, and nobody reads it.
        let run = lab.pipe(&recover, "wrong");
        let run = run.failure(&[found, "git restore -- "]);
        assert!(!run.stderr.contains("code"), "{}", run.stderr);
    }
    lab.write("keys/recovery.key.pem", good);
    lab.pipe(&recover, &lab.code()).success();
}

/// The file is the signed one and opens, but holds another key.
#[test]
fn recover_compares_the_key_with_the_manifest() {
    let lab = Lab::filled("recovery-other");
    let key = admin_key(&lab);
    let mut manifest = manifest(&lab, &key);
    let code = RecoveryCode::generate().unwrap();
    let other = TargetIdentity::generate().unwrap();
    let other = other.to_encrypted_pem(code.as_password()).unwrap();
    manifest.recovery.file = Digest::of(&other);
    lab.write("keys/recovery.key.pem", other);
    sign(&lab, &manifest, &key);
    let signer = lab.signer("laptop");
    lab.swap_user("old", None);
    let recover = ["recover", "--signer", &signer];
    let code = std::str::from_utf8(code.as_password().expose()).unwrap();
    lab.pipe(&recover, code)
        .failure(&["not the one in seal.json"]);
}

#[test]
fn moved_files_are_found() {
    let lab = Lab::filled("moved");
    let wifi = lab.read("files/wifi.cms");
    lab.write("files/token.cms", &wifi);
    refused(&lab, "files/token.cms is not the file");
    // A healthy secret can still be read.
    assert_eq!(lab.show("wifi"), "wifi-value");
    lab.run(&["show", "token"]).failure(&["files/token.cms"]);
}

/// The envelope is bound to its name and readers even when the manifest is
/// wrong, for example after a mistake in this program.
#[test]
fn a_wrong_manifest_does_not_move_envelopes() {
    let lab = Lab::filled("moved-signed");
    let key = admin_key(&lab);
    let mut manifest = manifest(&lab, &key);
    let wifi = manifest.secrets.get("wifi").unwrap().clone();
    let token = SecretName::parse("token").unwrap();
    manifest.secrets.insert(token, wifi);
    lab.write("files/token.cms", lab.read("files/wifi.cms"));
    sign(&lab, &manifest, &key);
    refused(&lab, "made for the name wifi");
}

#[test]
fn a_wrong_manifest_does_not_change_readers() {
    let lab = Lab::filled("readers-signed");
    let key = admin_key(&lab);
    let mut manifest = manifest(&lab, &key);
    manifest.secrets.get_mut("wifi").unwrap().targets.clear();
    sign(&lab, &manifest, &key);
    refused(&lab, "files/wifi.cms has other readers");
}

#[test]
fn a_manifest_signed_by_an_attacker_is_refused() {
    let lab = Lab::filled("attacker");
    let genuine = lab.signer("laptop");
    let mut manifest = manifest(&lab, &admin_key(&lab));
    let attacker = SigningIdentity::generate().unwrap();
    let encryption = TargetIdentity::generate().unwrap();
    let pem = encryption.recipient().to_pem() + &attacker.signer().to_pem();
    lab.write("keys/evil.pem", pem);

    // Not listed as an admin.
    sign(&lab, &manifest, &attacker);
    refused(&lab, "not one of its admins");

    // Listed: consistent in itself, so only a comparison of the signer helps.
    // The attacker also makes every envelope readable for the new admin.
    let name = PartyName::parse("evil").unwrap();
    let entry = Admin {
        encryption: encryption.recipient().fingerprint(),
        signing: attacker.signer().fingerprint(),
    };
    manifest.admins.insert(name, entry);
    let readers: Vec<RecipientKey> = ["laptop", "desktop", "recovery", "evil"]
        .map(|party| {
            let pem = lab.read(&format!("keys/{party}.pem"));
            RecipientKey::from_party_pem(&pem).unwrap()
        })
        .into();
    for (name, secret) in &mut manifest.secrets {
        secret.targets = [PartyName::parse("desktop").unwrap()].into();
        let envelope = seal_core::seal(name, &Secret::new(b"x".to_vec()), &readers).unwrap();
        secret.sha512 = Digest::of(&envelope);
        lab.write(&format!("files/{name}.cms"), envelope);
    }
    sign(&lab, &manifest, &attacker);
    let evil = lab.signer("evil");
    let check = lab.run(&["check"]).success().stderr;
    assert!(check.contains("not accepted the signer 'evil'"), "{check}");
    assert!(check.contains(&evil), "{check}");
    lab.run(&["check", "--signer", &genuine])
        .failure(&["'evil'", "not by the key given"]);
    let state = lab.state();
    for change in CHANGES {
        // This accepts no signer.
        let change = [change, &["--yes"][..]].concat();
        let change: Vec<&str> = match change.as_slice() {
            [rest @ .., "--yes", "--yes"] => [rest, &["--yes"]].concat(),
            all => all.to_vec(),
        };
        lab.run(&change)
            .failure(&["not accepted the signer 'evil'", "\n  admin evil, keys "]);
    }
    lab.run(&["show", "wifi", "--signer", &genuine])
        .failure(&["'evil'", "find out who"]);
    let set = ["set", "wifi", "--generate"];
    let (run, shown) = lab.type_in(&set, &[("Continue? [y/N]", "\n")]);
    run.failure(&["nothing was changed"]);
    assert!(shown.contains(&evil[..32]), "{shown}");
    assert_eq!(lab.state(), state);
}

/// No change starts while something is there that no admin signed.
#[test]
fn stray_files_stop_every_change() {
    let lab = Lab::filled("stray");
    let strays = ["notes.txt", "files/old.cms", "files/it's \u{1b}[2J", "HEAD"];
    for stray in strays {
        lab.write(stray, "x");
    }
    fs::create_dir_all(lab.file("empty")).unwrap();
    symlink("/dev/null", lab.file("keys/link.pem")).unwrap();
    // `secrets/` may be a repository of its own.
    fs::create_dir_all(lab.file(".git")).unwrap();
    lab.write(".git/config", "x");
    let state = lab.state();
    for command in CHANGES.iter().chain(&[&["check"][..]]) {
        let run = lab.run(command).failure(&[
            "notes.txt belongs to nothing",
            "files/old.cms",
            "HEAD",
            "empty",
            "keys/link.pem",
            "rm -r -- ",
        ]);
        assert!(!run.stderr.contains('\u{1b}') && !run.stderr.contains(".git"));
    }
    assert_eq!(lab.state(), state);
    assert_eq!(lab.show("wifi"), "wifi-value");

    // The command in the message removes exactly these.
    lab.write("two\nlines", "x");
    repair(&lab, "rm -r -- ");
    lab.run(&["check"]).success();
    assert!(lab.file(".git/config").exists());

    // A linked directory would send files elsewhere.
    let elsewhere = lab.0.join("elsewhere");
    fs::rename(lab.file("files/mail"), &elsewhere).unwrap();
    symlink(&elsewhere, lab.file("files/mail")).unwrap();
    refuses(&lab, "files/mail belongs to nothing", "rm -r -- ", CHANGES);
}

/// Run the command that `check` prints, from its first word on.
#[track_caller]
fn repair(lab: &Lab, command: &str) {
    let run = lab.run(&["check"]).failure(&[command]);
    let rest = run.stderr.split_once(command).unwrap().1;
    let line = format!("{command}{}", rest.lines().next().unwrap());
    // Not `sh`: it may not know the quotes of a name with control characters.
    let status = Command::new("bash")
        .args(["-c", &line])
        .current_dir(lab.0.join("repo"))
        .status();
    assert!(status.unwrap().success(), "{line}");
}

/// Git takes a directory with these files for a repository and runs the program
/// in its configuration. A commit can bring them.
#[test]
fn git_runs_nothing_from_the_secrets_directory() {
    let lab = Lab::filled("bare");
    let mark = lab.0.join("executed");
    let evil = lab.0.join("evil");
    for dir in ["objects", "refs", "info"] {
        fs::create_dir_all(evil.join(dir)).unwrap();
    }
    fs::write(evil.join("info/attributes"), "* filter=x\n").unwrap();
    fs::write(evil.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let config = "[core]\nrepositoryformatversion=0\nbare=false\nworktree=.\n\
                  fsmonitor=./hook.sh\nhooksPath=.\n[filter \"x\"]\nclean=./hook.sh\n";
    fs::write(evil.join("config"), config).unwrap();
    let hook = format!("#!/bin/sh\ntouch '{}'\n", mark.display());
    for name in ["hook.sh", "post-index-change"] {
        fs::write(evil.join(name), &hook).unwrap();
        fs::set_permissions(evil.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let plant = format!("cp -r {}/. {}", evil.display(), lab.file("").display());

    // The attack works against a plain call of git.
    let attack = format!("{plant} && git -C {} add .", lab.file("").display());
    let mut shell = Command::new("sh");
    shell.args(["-c", &attack]).env_remove("GIT_DIR");
    let output = shell.env("HOME", lab.0.join("home")).output().unwrap();
    assert!(mark.exists(), "{output:?}");
    fs::remove_file(&mark).unwrap();
    refuses(&lab, "config belongs to nothing", "rm -r -- ", CHANGES);
    assert!(!mark.exists());

    // The second defence: the files appear while the program runs.
    repair(&lab, "rm -r -- ");
    let editor = lab.fake("editor", &format!("{plant} && echo new > \"$1\""));
    let mut edit = lab.command(&["edit", "wifi"]);
    edit.env("EDITOR", editor);
    common::finish(edit, "").success();
    assert_eq!(lab.show("wifi"), "new");
    assert!(lab.file("config").exists() && !mark.exists());
}

/// The states that a crash can leave, made by mixing two complete states.
#[test]
fn an_interrupted_change_is_found_and_repaired() {
    let lab = Lab::filled("interrupted");
    let old = lab.state();
    lab.set("wifi", "second", &[]);
    lab.set("added", "x", &[]);
    let new = lab.state();
    let content = |state: &[(PathBuf, Vec<u8>)], name: &str| {
        let path = lab.file(name);
        let entry = state.iter().find(|(found, _)| *found == path);
        entry.unwrap().1.clone()
    };
    let restore = |state: &[(PathBuf, Vec<u8>)]| {
        fs::remove_dir_all(lab.file("files")).unwrap();
        fs::create_dir_all(lab.file("files/mail")).unwrap();
        for (path, content) in state {
            fs::write(path, content).unwrap();
        }
    };

    // Killed after a new secret.
    restore(&old);
    lab.write("files/added.cms", content(&new, "files/added.cms"));
    lab.run(&["check"])
        .failure(&["files/added.cms belongs to nothing"]);
    repair(&lab, "rm -r -- ");
    lab.run(&["check"]).success();

    // Killed after a replaced secret.
    restore(&old);
    lab.write("files/wifi.cms", content(&new, "files/wifi.cms"));
    refused(&lab, "files/wifi.cms");

    // Killed between signature and manifest.
    lab.write("seal.json.sig", content(&new, "seal.json.sig"));
    refused(&lab, "do not belong together");

    // Killed before the deletion of a removed file.
    restore(&new);
    lab.run(&["remove", "added", "--yes"]).success();
    lab.write("files/added.cms", content(&new, "files/added.cms"));
    lab.run(&["check"])
        .failure(&["files/added.cms belongs to nothing"]);
}

/// A directory that nobody can write to, until this value is dropped. Otherwise
/// a failed test would leave one that the next run cannot delete.
struct ReadOnly(PathBuf);

impl ReadOnly {
    fn new(path: PathBuf) -> Self {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        Self(path)
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn a_failed_write_is_undone() {
    let lab = Lab::filled("undo");
    lab.set("zone/a", "x", &[]);
    let zone = ReadOnly::new(lab.file("files/zone"));
    // Root could write anyway.
    if File::create(zone.0.join("probe")).is_ok() {
        return;
    }
    let state = lab.state();
    lab.run(&["grant", "zone/a", "--to", "desktop"])
        .failure(&["files/zone"]);
    // The first envelopes are written before the one that fails.
    let run = lab.run(&["recovery", "replace", "--yes"]);
    assert!(!run.ok && run.stderr.contains("code above is void"));
    assert_eq!(lab.state(), state);
    lab.swap_user("old", None);
    let signer = lab.signer("laptop");
    let recover = ["recover", "--name", "tower", "--signer", &signer];
    lab.pipe(&recover, &lab.code()).failure(&["files/zone"]);
    // The new key was for nothing, and would be in the way of the next try.
    let mut keys = fs::read_dir(lab.0.join("home/.config/nix-seal/admin")).unwrap();
    assert!(keys.next().is_none());
    assert_eq!(lab.state(), state);
    lab.run(&["check"]).success();
}

/// The change is complete before a file is deleted.
#[test]
fn a_failed_deletion_is_only_a_warning() {
    let lab = Lab::filled("deletion");
    lab.set("zone/a", "x", &[]);
    lab.fake("git", "exit 0");
    let zone = ReadOnly::new(lab.file("files/zone"));
    if File::create(zone.0.join("probe")).is_ok() {
        return;
    }
    let run = lab.run(&["remove", "zone/a", "--yes"]).success();
    assert!(run.stderr.contains("Warning: cannot delete"));
    assert!(run.stderr.contains("Deleted zone/a"));
    let log = lab.log();
    assert!(log.contains("<rm>") && log.contains("<files/zone/a.cms>"));
    drop(zone);
    repair(&lab, "rm -r -- ");
    lab.run(&["check"]).success();
}

#[test]
fn only_one_change_at_a_time() {
    let lab = Lab::filled("concurrent");
    let mut children = Vec::new();
    for value in 0..12 {
        let name = format!("s{value}");
        let mut command = lab.command(&["set", &name, "--generate"]);
        command.stdin(Stdio::null()).stderr(Stdio::piped());
        children.push((name, command.spawn().unwrap()));
    }
    let mut saved = 0;
    for (name, child) in children {
        let output = child.wait_with_output().unwrap();
        if output.status.success() {
            saved += 1;
            assert_eq!(lab.show(&name).len(), 32);
        } else {
            let error = String::from_utf8(output.stderr).unwrap();
            assert!(error.contains("another nix-seal command"), "{error}");
        }
    }
    assert!(saved > 0);
    lab.run(&["check"]).success();

    let handle = File::open(lab.file("")).unwrap();
    handle.lock().unwrap();
    lab.run(&["set", "wifi", "--generate"])
        .failure(&["another nix-seal command"]);
    assert_eq!(lab.show("wifi"), "wifi-value");
}
