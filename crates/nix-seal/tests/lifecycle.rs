//! The whole life of a repository, as an admin sees it.
#![expect(
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    reason = "integration test that runs a program on files"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::Lab;

#[test]
fn init_prints_the_code_on_stdout_only() {
    let lab = Lab::new("init");
    let run = lab.run(&["init"]).success();
    let code = run.stdout.trim_end();
    assert_eq!(code.len(), 64);
    assert!(!run.stderr.contains(code));
    assert!(run.stderr.contains("directory = ./secrets/me;"));
    let mode = fs::metadata(lab.admin_file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    lab.run(&["check"]).success();

    lab.run(&["init"]).failure(&["already set up"]);
    fs::create_dir_all(lab.0.join("repo/sub")).unwrap();
    let mut below = lab.command(&["init"]);
    below.current_dir(lab.0.join("repo/sub"));
    common::finish(below, "").failure(&["already set up"]);
}

#[test]
fn init_never_replaces_anything() {
    let lab = Lab::new("init-existing");
    lab.run(&["init"]).success();
    let admin = lab.admin_file();
    let key = fs::read(&admin).unwrap();

    // A second repository gets its own key, also with a file of the user's choice.
    let other = ["--dir", "other", "init", "--identity"];
    lab.run(&[&other[..], &[admin.to_str().unwrap()]].concat())
        .failure(&["exists already", "choose another --identity"]);
    assert_eq!(fs::read(&admin).unwrap(), key);
    lab.run(&[&other[..], &["../key"]].concat()).success();
    assert_ne!(fs::read(lab.0.join("key")).unwrap(), key);
    lab.run(&["--dir", "other", "check"]).success();

    // The directory of another tool.
    fs::create_dir_all(lab.0.join("repo/age")).unwrap();
    fs::write(lab.0.join("repo/age/wifi.age"), "x").unwrap();
    lab.run(&["--dir", "age", "init", "--yes"])
        .failure(&["wifi.age"]);

    // What an interrupted `init` left is used again.
    fs::create_dir_all(lab.0.join("repo/half/keys")).unwrap();
    fs::write(lab.0.join("repo/half/keys/me.pem"), "x").unwrap();
    lab.run(&["--dir", "half", "init", "--yes", "--name", "me"])
        .success();
    lab.run(&["--dir", "half", "check"]).success();
}

#[test]
fn full_life() {
    let lab = Lab::filled("life");
    assert_eq!(lab.show("wifi"), "wifi-value");
    assert_eq!(lab.show("mail/smtp"), "smtp-value");
    lab.run(&["check"]).success();

    // A replaced value keeps its readers; piped input stays unchanged.
    let run = lab.pipe(&["set", "wifi"], "second\n").success();
    assert!(run.stderr.contains("Replaced wifi."), "{}", run.stderr);
    assert!(run.stderr.contains("ends with a line end"));
    assert_eq!(lab.show("wifi"), "second\n");
    let run = lab.pipe(&["set", "text"], "a\nb\n").success();
    assert!(run.stderr.contains("Created text."), "{}", run.stderr);
    assert!(!run.stderr.contains("line end"));
    lab.run(&["set", "random", "--to", "desktop", "--generate"])
        .success();
    assert_eq!(lab.show("random").len(), 32);

    lab.add_target("alice@desktop");
    let grant = ["grant", "wifi", "random", "--to", "alice@desktop"];
    let run = lab.run(&grant).success();
    assert!(run.stderr.contains("random, wifi can now be read"));
    assert!(run.stderr.contains("rebuild: alice@desktop"));
    let run = lab.run(&grant).success();
    assert!(run.stderr.contains("Nothing to do"));
    let list = lab.run(&["list"]).success().stdout;
    assert_eq!(list.matches("alice@desktop, desktop").count(), 2, "{list}");

    lab.run(&["revoke", "wifi", "token", "--from", "desktop"])
        .failure(&["token is not granted to desktop"]);
    lab.run(&["revoke", "wifi", "random", "--from", "desktop"])
        .success();
    let list = lab.run(&["list"]).success().stdout;
    let marks = list.matches("REPLACE: access was revoked on 2").count();
    assert_eq!(marks, 2, "{list}");
    let check = lab.run(&["check"]).success();
    assert!(check.stderr.contains("Values to replace: random, wifi"));
    lab.set("random", "third", &[]);
    lab.set("wifi", "third", &[]);
    assert!(!lab.run(&["list"]).success().stdout.contains("REPLACE"));

    lab.run(&["remove", "random", "--yes"]).success();
    assert!(!lab.file("files/random.cms").exists());
    lab.run(&["show", "random"])
        .failure(&["no secret 'random'"]);
    lab.run(&["check"]).success();
}

#[test]
fn targets_come_and_go() {
    let lab = Lab::filled("targets");
    let public = lab.0.join("desktop.key.pub");
    let public = public.to_str().unwrap();
    let add = ["target", "add", "desktop", "--pem", public];
    lab.run(&add).failure(&["exists already", "--replace"]);
    lab.run(&[&add[..], &["--replace"]].concat())
        .failure(&["belongs to target 'desktop'"]);
    lab.run(&["target", "add", "laptop", "--pem", public])
        .failure(&["name of an admin"]);
    lab.run(&["target", "add", "desktpo", "--pem", public, "--replace"])
        .failure(&["no target 'desktpo'", "nix-seal list"]);
    lab.run(&["target", "add", "new"]).failure(&["--local"]);

    let before = lab.read("files/wifi.cms");
    let new = ["target", "add", "desktop", "--create", "../extra"];
    lab.run(&[&new[..], &["--replace", "--yes"]].concat())
        .success();
    assert_ne!(lab.read("files/wifi.cms"), before);
    let key = lab.0.join("extra/var/lib/nix-seal/target.key");
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(key.clone()), 0o400);
    assert_eq!(
        mode(lab.0.join("extra/var/lib/nix-seal/target.key.pub")),
        0o444
    );
    assert_eq!(mode(lab.0.join("extra/var/lib/nix-seal")), 0o755);
    lab.run(&["check"]).success();

    // The new key opens the envelope, as nix-seal-activate would do it.
    let pem = seal_core::Secret::new(fs::read(&key).unwrap());
    let identity = seal_core::TargetIdentity::from_pem(&pem).unwrap();
    let name = seal_core::SecretName::parse("wifi").unwrap();
    let envelope = seal_core::Envelope::parse(&lab.read("files/wifi.cms")).unwrap();
    assert!(
        envelope
            .open(&name, &identity)
            .unwrap()
            .matches(b"wifi-value")
    );

    let run = lab.run(&["target", "remove", "desktop", "--yes"]).success();
    assert!(run.stderr.contains("mail/smtp, wifi"), "{}", run.stderr);
    assert!(!lab.file("keys/desktop.pem").exists());
    let list = lab.run(&["list"]).success().stdout;
    assert_eq!(list.matches("target desktop was removed").count(), 2);
    let envelope = seal_core::Envelope::parse(&lab.read("files/wifi.cms")).unwrap();
    assert!(envelope.open(&name, &identity).is_err());
    lab.run(&["check"]).success();
}

#[test]
fn keygen_is_repeatable() {
    let lab = Lab::new("keygen");
    let first = lab.run(&["keygen", "--home"]).success();
    let key = lab.0.join("home/.config/nix-seal/target.key");
    assert_eq!(
        fs::read_to_string(key.with_extension("key.pub")).unwrap(),
        first.stdout
    );
    fs::remove_file(key.with_extension("key.pub")).unwrap();
    assert_eq!(
        lab.run(&["keygen", "--home"]).success().stdout,
        first.stdout
    );
    assert_eq!(
        fs::read_to_string(key.with_extension("key.pub")).unwrap(),
        first.stdout
    );
    fs::remove_file(&key).unwrap();
    lab.run(&["keygen", "--home"])
        .failure(&["belongs to another key"]);
}

#[test]
fn recover_and_remove_the_old_admin() {
    let lab = Lab::filled("recover");
    lab.run(&["recover"])
        .failure(&["has an admin key for this repository already", "mv "]);
    let config = lab.0.join("home/.config/nix-seal");
    lab.swap_user("old", None);
    lab.run(&["show", "wifi"]).failure(&["nix-seal recover"]);

    let laptop = lab.signer("laptop");
    let recover = ["recover", "--name", "tower", "--signer", &laptop];
    // Without a comparison, a pipe is not enough.
    lab.pipe(&["recover", "--name", "tower", "--yes"], &lab.code())
        .failure(&["--signer FINGERPRINT", "trustedSigners"]);
    lab.run(&["recover", "--name", "laptop", "--signer", &laptop])
        .failure(&["'laptop' is taken", "--name"]);
    lab.pipe(&recover, "wrong")
        .failure(&["not a recovery code"]);
    let wrong = lab.code().replacen(|c| c != '0', "0", 1);
    lab.pipe(&recover, &wrong).failure(&["does not open"]);
    assert!(!config.join("admin").exists());

    let run = lab.pipe(&recover, &format!("{}\n", lab.code().to_uppercase()));
    let tower = lab.signer("tower");
    assert!(run.success().stderr.contains(&tower));
    assert_eq!(lab.show("wifi"), "wifi-value");
    lab.run(&["check", "--signer", &tower]).success();
    lab.run(&["check", "--signer", &laptop])
        .failure(&["not by the key given with --signer"]);

    // The first computer must accept the new admin once, before a change.
    lab.swap_user("tower", Some("old"));
    let run = lab.run(&["show", "wifi"]).success();
    assert!(
        run.stderr.contains("not accepted the signer 'tower'"),
        "{}",
        run.stderr
    );
    lab.pipe(&["set", "wifi"], "new")
        .failure(&["not accepted the signer 'tower'", "\n  admin tower, keys "]);
    lab.set("wifi", "new", &["--signer", &tower]);
    lab.run(&["admin", "remove", "laptop"])
        .failure(&["admin key of this computer"]);

    // A removed admin is forgotten, and an old code opens nothing new.
    let run = lab.run(&["admin", "remove", "tower", "--yes"]).success();
    assert!(run.stderr.contains(&format!("delete \"{tower}\"")));
    assert!(run.stderr.contains(&format!("keep   \"{laptop}\"")));
    let known = fs::read_to_string(config.join("known.json")).unwrap();
    assert!(known.contains(&laptop) && !known.contains(&tower));
    assert!(run.stderr.contains("Keep the old recovery code until"));
    assert!(
        run.stderr
            .contains("Success: the new recovery code is valid")
    );
    assert!(run.stderr.contains("nix-seal list --signer"));
    let old_code = lab.code();
    lab.keep_code(&run);
    let list = lab.run(&["list"]).success().stdout;
    assert_eq!(list.matches("admin tower was removed").count(), 3);
    lab.run(&["check"]).success();
    lab.run(&["admin", "remove", "laptop"])
        .failure(&["it is the only admin"]);
    lab.swap_user("old", Some("tower"));
    lab.run(&["show", "wifi"]).failure(&["is not an admin"]);
    lab.swap_user("tower", None);
    lab.pipe(&recover, &old_code).failure(&["does not open"]);
    lab.pipe(&recover, &lab.code()).success();
    assert_eq!(lab.show("wifi"), "new");
}

#[test]
fn recover_on_the_same_computer() {
    let lab = Lab::new("recover-same");
    let init = lab.run(&["init"]).success();
    lab.set("wifi", "x", &[]);
    // The message for a damaged key gives the way out.
    fs::write(lab.admin_file(), "damaged").unwrap();
    lab.run(&["show", "wifi"])
        .failure(&["admin key", "nix-seal recover"]);
    let run = lab.run(&["recover"]);
    let run = run.failure(&["Only if the key is damaged"]);
    let command = run.stderr.split_once("mv ").unwrap().1;
    let mut words = command.split(' ');
    fs::rename(words.next().unwrap(), words.next().unwrap()).unwrap();
    // The name is free of its own accord, and the state is known here.
    let run = lab.pipe(&["recover"], &init.stdout).success();
    assert!(run.stderr.contains("-admin-2'"), "{}", run.stderr);
    assert_eq!(lab.show("wifi"), "x");
}

#[test]
fn replace_the_recovery_code() {
    let lab = Lab::filled("code");
    let replace = ["recovery", "replace"];
    lab.run(&replace).failure(&["not open new values", "--yes"]);
    let old = lab.code();
    let run = lab.run(&["recovery", "replace", "--yes"]).success();
    assert!(run.stderr.contains("replace --leaked"), "{}", run.stderr);
    lab.keep_code(&run);
    assert_ne!(lab.code(), old);
    assert!(!run.stderr.contains(lab.code().trim_end()));
    lab.run(&["check"]).success();
    assert!(!lab.run(&["list"]).success().stdout.contains("REPLACE"));

    lab.swap_user("old", None);
    let signer = lab.signer("laptop");
    let recover = ["recover", "--name", "tower", "--signer", &signer];
    lab.pipe(&recover, &old).failure(&["does not open"]);
    lab.pipe(&recover, &lab.code()).success();
    assert_eq!(lab.show("mail/smtp"), "smtp-value");

    lab.run(&["recovery", "replace", "--yes", "--leaked"])
        .success();
    let list = lab.run(&["list"]).success().stdout;
    assert_eq!(list.matches("recovery code leaked").count(), 3);
}

#[test]
fn mistakes_get_an_answer() {
    let lab = Lab::new("mistakes");
    lab.run(&["set", "x"]).failure(&["nix-seal init"]);
    lab.run(&["--dir", "x", "list"])
        .failure(&["nix-seal init --dir x"]);
    let help = lab.run(&[]).success().stdout;
    for command in ["init", "target add", "set", "recover", "keygen"] {
        assert!(help.contains(command));
        let words: Vec<&str> = ["help"].into_iter().chain(command.split(' ')).collect();
        assert!(lab.run(&words).success().stdout.contains("Example:"));
    }
    lab.run(&["shwo"])
        .failure(&["no command 'shwo'", "nix-seal help"]);
    lab.run(&["show"])
        .failure(&["NAME is missing", "help show"]);
    lab.run(&["target"]).failure(&["incomplete"]);
    lab.run(&["list", "--to", "x"]).failure(&["unknown option"]);
    lab.run(&["show", "a", "b"]).failure(&["too many"]);

    let lab = Lab::filled("mistakes-filled");
    let state = lab.state();
    lab.run(&["show", "wfi"])
        .failure(&["no secret 'wfi'", "nix-seal list"]);
    lab.run(&["grant", "wifi", "--to", "desktob"])
        .failure(&["no target 'desktob'", "nix-seal list"]);
    lab.run(&["grant", "wifi"]).failure(&["--to TARGET"]);
    lab.run(&["set", "x"]).failure(&["is empty"]);
    lab.run(&["set", "UPPER"]).failure(&["invalid secret name"]);
    lab.pipe(&["set", "mail"], "x").failure(&["mail/smtp"]);
    lab.pipe(&["set", "x"], &"x".repeat(70_000))
        .failure(&["more than 65536 bytes"]);
    lab.run(&["revoke", "token", "--from", "desktop"])
        .failure(&["not granted"]);
    assert_eq!(lab.state(), state);
}
