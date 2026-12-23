//! Which signed states are accepted, and what is remembered about them.
#![expect(
    clippy::disallowed_methods,
    clippy::string_slice,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that changes files on purpose"
)]

mod common;
mod forge;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{Lab, copy_dir};
use forge::{admin_key, manifest, sign};
use seal_core::{Admin, Manifest, PartyName, SignerKey, SigningIdentity, TargetIdentity};

fn known(lab: &Lab) -> String {
    fs::read_to_string(lab.0.join("home/.config/nix-seal/known.json")).unwrap()
}

/// Another admin of repository B gives it a target key of A. What the user signs
/// in B must not count on the machines of A.
#[test]
fn a_signature_counts_in_one_repository() {
    let lab = Lab::filled("two-repositories");
    lab.run(&["--dir", "b", "init", "--name", "laptop"])
        .success();
    let add = ["--dir", "b", "target", "add", "desktop", "--pem"];
    lab.run(&[&add[..], &["../desktop.key.pub"]].concat())
        .success();
    lab.pipe(&["--dir", "b", "set", "wifi", "--to", "desktop"], "evil")
        .success();
    let signer = SignerKey::from_party_pem(&lab.read("keys/laptop.pem")).unwrap();
    let b = |file: &str| fs::read(lab.0.join("repo/b").join(file)).unwrap();
    let result = Manifest::verify(&b("seal.json"), &b("seal.json.sig"), &[signer]);
    assert_eq!(result.unwrap_err(), seal_core::Error::ManifestSignature);
}

/// An admin of B gives it the ID of A, and the user names him with `--signer`.
#[test]
fn a_forged_id_makes_nobody_an_admin_elsewhere() {
    let lab = Lab::filled("forged-id");
    let id = manifest(&lab, &admin_key(&lab)).repository;
    let own = lab.read("keys/laptop.pem");
    let laptop = manifest(&lab, &admin_key(&lab)).admins["laptop"].clone();
    let before = known(&lab);

    // Someone else makes B, here in the same place.
    lab.swap_user("user", None);
    fs::rename(lab.file(""), lab.0.join("a")).unwrap();
    let init = lab.run(&["init", "--name", "mallory"]).success();
    let key = admin_key(&lab);
    let mut forged = manifest(&lab, &key);
    forged.repository = id;
    forged.serial = 100;
    sign(&lab, &forged, &key);
    fs::rename(lab.file(""), lab.0.join("repo/b")).unwrap();
    fs::rename(lab.0.join("a"), lab.file("")).unwrap();
    lab.swap_user("mallory", Some("user"));
    let signer = key.signer().fingerprint().to_string();
    let in_b = ["--dir", "b", "--signer", &signer];

    lab.pipe(&[&in_b[..], &["recover"]].concat(), &init.stdout)
        .failure(&["admin key for this repository already"]);
    // B also lists the public key of the user, so the one of A would fit.
    forged
        .admins
        .insert(PartyName::parse("laptop").unwrap(), laptop);
    let (bytes, signature) = forged.sign(&key).unwrap();
    for (file, content) in [
        ("seal.json", bytes),
        ("seal.json.sig", signature),
        ("keys/laptop.pem", own),
    ] {
        fs::write(lab.0.join("repo/b").join(file), content).unwrap();
    }
    lab.run(&[&in_b[..], &["set", "x", "--generate", "--yes"]].concat())
        .failure(&["has the ID of the repository in", "on a terminal"]);
    let run = lab.run(&[&in_b[..], &["check"]].concat()).success();
    assert!(run.stderr.contains("not accepted the signer 'mallory'"));
    // Also without the key of A.
    fs::remove_file(lab.admin_file()).unwrap();
    lab.pipe(&[&in_b[..], &["recover"]].concat(), &init.stdout)
        .failure(&["has the ID of the repository in", "on a terminal"]);
    assert_eq!(known(&lab), before);
}

/// Each computer forgets a removed admin when it sees the state without him.
#[test]
fn a_removed_admin_is_forgotten_everywhere() {
    let lab = Lab::filled("removed-admin");
    let laptop = lab.signer("laptop");
    lab.swap_user("laptop", None);
    let recover = ["recover", "--name", "tower", "--signer", &laptop];
    lab.pipe(&recover, &lab.code()).success();
    let tower = lab.signer("tower");
    let with_tower = copy(&lab, "with-tower");
    lab.swap_user("tower", Some("laptop"));
    // Enough to accept him, as the only new admin.
    lab.run(&["list", "--signer", &tower]).success();
    assert!(known(&lab).contains(&tower));

    lab.swap_user("laptop", None);
    let recover = ["recover", "--name", "third", "--signer", &tower];
    lab.pipe(&recover, &lab.code()).success();
    lab.run(&["admin", "remove", "tower", "--yes"]).success();
    let third = lab.signer("third");
    lab.swap_user("third", Some("laptop"));
    lab.run(&["list", "--signer", &third]).success();
    assert!(!known(&lab).contains(&tower) && known(&lab).contains(&third));

    // The removed admin goes on from the state that he had.
    let kept = copy(&lab, "kept");
    put(&lab, &with_tower);
    lab.swap_user("laptop", Some("tower"));
    let key = admin_key(&lab);
    let mut forged = manifest(&lab, &key);
    forged.serial = 50;
    sign(&lab, &forged, &key);
    lab.swap_user("tower", Some("laptop"));
    lab.run(&["set", "wifi", "--generate", "--yes"])
        .failure(&["not accepted the signer 'tower'", "\n  admin tower, keys "]);

    // An accepted signer brings an admin that was never seen.
    put(&lab, &kept);
    let key = admin_key(&lab);
    let mut state = manifest(&lab, &key_of(&lab, "third"));
    let (encryption, signing) = (
        TargetIdentity::generate().unwrap(),
        SigningIdentity::generate().unwrap(),
    );
    let pem = encryption.recipient().to_pem() + &signing.signer().to_pem();
    lab.write("keys/guest.pem", pem);
    let guest = Admin {
        encryption: encryption.recipient().fingerprint(),
        signing: signing.signer().fingerprint(),
    };
    state
        .admins
        .insert(PartyName::parse("guest").unwrap(), guest);
    state.serial = 60;
    state.secrets.clear();
    fs::remove_dir_all(lab.file("files")).unwrap();
    sign(&lab, &state, &key);
    let set = ["set", "wifi", "--generate", "--yes", "--signer", &laptop];
    for command in [&["list"][..], &["check"]] {
        let run = lab.run(command).success();
        assert!(run.stderr.contains("not seen the admin 'guest'"));
    }
    lab.run(&set)
        .failure(&["not seen the admin 'guest'", "on a terminal"]);
    lab.type_in(&set, &[("Continue? [y/N]", "y\n")]).0.success();
    lab.run(&set).success();
}

/// The signing key of a user whose files are kept under `name`.
fn key_of(lab: &Lab, name: &str) -> SigningIdentity {
    lab.swap_user("aside", Some(name));
    let key = admin_key(lab);
    lab.swap_user(name, Some("aside"));
    key
}

#[test]
fn the_question_comes_once_and_leaves_stdin_alone() {
    let lab = Lab::filled("question-once");
    let file = lab.0.join("home/.config/nix-seal/known.json");
    fs::remove_file(&file).unwrap();
    // The answer counts, although the command fails after it.
    let answers = [("Continue? [y/N]", "y\n"), ("Value of wifi", "\u{3}")];
    lab.type_in(&["set", "wifi"], &answers)
        .0
        .failure(&["cancelled"]);
    lab.set("wifi", "piped", &[]);

    fs::remove_file(&file).unwrap();
    let answers = [("Continue? [y/N]", "y\n")];
    let set = ["set", "wifi"];
    let Some((run, shown)) = lab.type_beside_file(&set, "from a file", &answers) else {
        return;
    };
    run.success();
    // The fingerprint is there, because the signer is in doubt.
    assert!(shown.contains(&lab.signer("laptop")[..32]), "{shown}");
    assert_eq!(lab.show("wifi"), "from a file");
}

/// Old signed states and other repositories of the same admin.
#[test]
fn replaced_states_are_found() {
    let lab = Lab::filled("replay");
    lab.add_target("laptop2");
    lab.set("wifi", "two", &["--to", "laptop2"]);
    let old = copy(&lab, "old");
    lab.run(&["target", "remove", "laptop2", "--yes"]).success();
    let new = copy(&lab, "new");
    let signer = lab.signer("laptop");
    let set = ["set", "wifi", "--generate", "--yes", "--signer", &signer];

    put(&lab, &old);
    let state = lab.state();
    let found = ["(number 7, last 8)", "\n  laptop2 can read wifi\n"];
    lab.run(&set).failure(&[found[0], found[1], "terminal"]);
    for command in [&["show", "wifi"][..], &["check"], &["list"]] {
        let run = lab.run(command).success();
        assert!(run.stderr.contains("Warning: this is not the last state"));
    }
    let answer = |answer| lab.type_in(&set, &[("Continue? [y/N]", answer)]).0;
    answer("\n").failure(&["nothing was changed"]);
    assert_eq!(lab.state(), state);
    // Accepted, the new state is above both.
    answer("y\n").success();
    assert!(lab.run(&["check"]).success().stderr.contains("number 9."));
    let accepted = copy(&lab, "accepted");

    // The same number with another content, signed by the same admin.
    let key = admin_key(&lab);
    let mut manifest = manifest(&lab, &key);
    manifest.secrets.get_mut("token").unwrap().rotate = Some("other".into());
    sign(&lab, &manifest, &key);
    lab.run(&set).failure(&["(number 9, last 9)"]);
    put(&lab, &accepted);

    // Another repository of the same admin in this place.
    lab.run(&["--dir", "other", "init", "--name", "laptop"])
        .success();
    lab.run(&["--dir", "other", "set", "x", "--generate"])
        .success();
    put(&lab, &lab.0.join("repo/other"));
    let other = lab.signer("laptop");
    lab.run(&["set", "x", "--generate", "--yes", "--signer", &other])
        .failure(&["held another repository", "repo/other"]);

    // The own key is no reason to accept a repository that is new here.
    put(&lab, &accepted);
    let known = lab.0.join("home/.config/nix-seal/known.json");
    let kept = fs::read(&known).unwrap();
    assert_eq!(
        fs::metadata(&known).unwrap().permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(&known).unwrap();
    let plain = ["set", "wifi", "--generate", "--yes"];
    lab.run(&plain)
        .failure(&["this directory is new", "not accepted the signer 'laptop'"]);
    lab.run(&set).success();
    lab.run(&plain).success();

    // Damage is not the same as no record.
    let state = lab.state();
    fs::write(&known, "{").unwrap();
    for command in [&plain[..], &["check"], &["show", "wifi"]] {
        lab.run(command).failure(&["known.json", "rm "]);
    }
    assert_eq!(lab.state(), state);
    // A record that knows a newer state of this repository.
    fs::write(&known, kept).unwrap();
    put(&lab, &new);
    lab.run(&set).failure(&["not the last state"]);
}

fn copy(lab: &Lab, name: &str) -> PathBuf {
    let to = lab.0.join(name);
    copy_dir(&lab.file(""), &to);
    to
}

fn put(lab: &Lab, from: &Path) {
    fs::remove_dir_all(lab.file("")).unwrap();
    copy_dir(from, &lab.file(""));
}
