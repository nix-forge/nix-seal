//! `fill` with a fake `nix`. The Nix side has tests in `nix/tests/modules.nix`,
//! which reads the same `wanted.json`.
#![expect(
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that changes files on purpose"
)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;

use common::Lab;

const HIDDEN: &str = "Value (hidden; Enter skips it)";

/// `desktop` with `alice@desktop`, and what their configuration wants.
fn lab(test: &str) -> Lab {
    let lab = Lab::filled(test);
    lab.add_target("alice@desktop");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    let wanted = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/wanted.json");
    want(&lab, &fs::read_to_string(wanted).unwrap());
    lab
}

/// Answer with this JSON, as if it came from the repository of the test.
fn want(lab: &Lab, json: &str) {
    let manifest = String::from_utf8(lab.read("seal.json")).unwrap();
    let id = manifest.split_once("\"repository\": \"").unwrap().1;
    let id = id.split_once('"').unwrap().0;
    let json = json.replace("00112233445566778899aabbccddeeff", id);
    fs::write(lab.0.join("wanted"), format!("[{json}]")).unwrap();
    lab.fake("nix", "cat ../wanted");
}

/// One target of the test repository with these secrets.
fn desktop(secrets: &str) -> String {
    format!(
        "[{{\"target\": \"desktop\", \"repository\": \"00112233445566778899aabbccddeeff\", \
         \"secrets\": {{{secrets}}}}}]"
    )
}

fn wish(name: &str, description: &str, generate: &str, optional: bool) -> String {
    format!(
        "\"{name}\": {{\"description\": \"{description}\", \"generate\": {generate}, \
         \"optional\": {optional}}}"
    )
}

#[test]
fn a_configuration_gets_what_it_asks_for() {
    let lab = lab("fill");
    // From another directory of the repository, and with the host by name.
    fs::create_dir_all(lab.0.join("repo/sub")).unwrap();
    let answers = [
        ("Share it? [y/N]", "y\n"),
        (HIDDEN, "typed\n"),
        (HIDDEN, "\n"),
    ];
    let (run, shown) = lab.type_in(&["fill", "desktop"], &answers);
    assert!(
        shown.contains("  token  new: alice@desktop  now: only admins"),
        "{shown}"
    );
    let run = run.success();
    let said = &run.stderr;
    for text in [
        "Generated: hex, session",
        "\ndns for desktop (2 to go)\n  Cloudflare, API Tokens, Edit DNS\n",
        "\nlater for desktop (1 to go, optional)\n",
    ] {
        assert!(said.contains(text), "{text}: {said}");
    }
    assert!(said.contains("Shared: token"), "{said}");
    assert!(said.contains("rebuild: alice@desktop, desktop"), "{said}");
    assert!(
        said.contains("Nothing is missing for alice@desktop, desktop."),
        "{said}"
    );
    assert_eq!(said.matches("Saved in ").count(), 1, "{said}");
    assert!(!format!("{said}{shown}").contains("typed"));

    assert_eq!(lab.show("dns"), "typed");
    let session = lab.show("session");
    assert!(session.len() == 32 && session.chars().all(|c| c.is_ascii_alphanumeric()));
    let hex = lab.show("hex");
    assert!(hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()));
    lab.run(&["check"]).success();
    let list = lab.run(&["list"]).success().stdout;
    let row = |name: &str| {
        let mut rows = list
            .lines()
            .map(|row| row.split("  ").filter(|cell| !cell.is_empty()));
        rows.find_map(|mut row| {
            (row.next() == Some(name)).then(|| row.next().unwrap().trim().to_owned())
        })
    };
    assert_eq!(
        row("session").as_deref(),
        Some("alice@desktop, desktop"),
        "{list}"
    );
    assert_eq!(row("hex").as_deref(), Some("desktop"), "{list}");
    assert_eq!(row("token").as_deref(), Some("alice@desktop"), "{list}");

    // The name is data in a Nix list, and Nix runs where flake.nix is.
    let log = lab.log();
    assert!(log.contains(") [ \"desktop\" ]>"), "{log}");
    assert!(log.contains(&format!(
        "PWD={}",
        fs::canonicalize(lab.0.join("repo")).unwrap().display()
    )));
}

#[test]
fn a_second_time_there_is_nothing_to_do() {
    let lab = lab("fill-twice");
    let first = [("Share it?", "y\n"), (HIDDEN, "typed\n"), (HIDDEN, "\n")];
    lab.type_in(&["fill"], &first).0.success();
    let state = lab.state();
    // Except for the optional one.
    lab.type_in(&["fill"], &[(HIDDEN, "\n")]).0.success();
    lab.run(&["fill"]).success();
    assert_eq!(lab.state(), state);
    assert!(lab.log().contains("[ \"me@"));
}

#[test]
fn nothing_typed_is_lost_when_the_user_stops() {
    let lab = Lab::filled("fill-stop");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    let wishes = ["a", "b", "c"].map(|name| wish(name, "", "null", false));
    want(&lab, &desktop(&wishes.join(",")));
    let (run, _) = lab.type_in(&["fill"], &[(HIDDEN, "one\n"), (HIDDEN, "tw\u{3}")]);
    run.failure(&["Saved.", "cancelled"]);
    assert_eq!(lab.show("a"), "one");
    lab.run(&["check"]).success();
    lab.run(&["fill"])
        .failure(&["still missing: b, c", "run this on a terminal"]);
    let (run, _) = lab.type_in(&["fill"], &[(HIDDEN, "two\n"), (HIDDEN, "\n")]);
    run.failure(&["still missing: c", "run this again"]);
    assert_eq!(lab.show("b"), "two");
}

/// The configuration may come from someone who wants to read a secret.
#[test]
fn a_new_reader_needs_a_yes() {
    let lab = Lab::filled("fill-share");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    lab.set("other", "x", &[]);
    let state = lab.state();
    // `generate` must not replace a value that exists.
    let wishes = ["other", "token"].map(|name| wish(name, "", "\"password\"", false));
    want(&lab, &desktop(&wishes.join(",")));
    for args in [
        &["fill"][..],
        &["fill", "--yes"],
        &["fill", "--yes", "--rotate"],
    ] {
        lab.run(args).failure(&["still missing: other, token"]);
    }
    let answers = [
        ("Share all 2 of them?", "\n"),
        ("Share it?", "\n"),
        ("Share it?", "n\n"),
    ];
    let (run, shown) = lab.type_in(&["fill", "--yes"], &answers);
    run.failure(&["still missing: other, token"]);
    assert!(
        shown.contains("  other  new: desktop  now: only admins"),
        "{shown}"
    );
    assert_eq!(lab.state(), state);

    let answers = [
        ("Share all 2 of them?", "n\n"),
        ("Share it?", "n\n"),
        ("Share it?", "y\n"),
    ];
    lab.type_in(&["fill"], &answers)
        .0
        .failure(&["Shared: token", "still missing: other"]);
    assert_eq!(lab.show("token"), "token-value");
    lab.run(&["check"]).success();

    // A new value for a secret that was not shared is not a way around the question.
    lab.run(&["grant", "other", "--to", "desktop"]).success();
    lab.run(&["revoke", "other", "--from", "desktop"]).success();
    let answers = [
        ("Share it?", "n\n"),
        ("Replace it with a new random value?", "y\n"),
    ];
    let (run, shown) = lab.type_in(&["fill", "--rotate"], &answers);
    run.failure(&["Replaced.", "still missing: other"]);
    assert!(shown.contains("other for only admins: "), "{shown}");
    let list = lab.run(&["list"]).success().stdout;
    let row = list.lines().find(|row| row.contains("other")).unwrap();
    assert!(row.contains("only admins"), "{row}");
}

/// Reading the configuration takes a while, and people go on typing.
#[test]
fn keys_before_a_question_are_no_answer() {
    let lab = Lab::filled("fill-early");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    want(&lab, &desktop(&wish("token", "", "null", false)));
    lab.fake("nix", "sleep 0.5; cat ../wanted");
    let state = lab.state();
    let (run, _) = lab.type_in(&["fill"], &[("", "y\n"), ("Share it?", "\n")]);
    run.failure(&["still missing: token"]);
    assert_eq!(lab.state(), state);
}

/// `wifi` is a file, so there can be no directory with this name.
#[test]
fn what_cannot_be_saved_is_not_asked_for() {
    let lab = Lab::filled("fill-early-errors");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    let state = lab.state();
    let wishes = ["a", "wifi/guest"].map(|name| wish(name, "", "null", false));
    want(&lab, &desktop(&wishes.join(",")));
    let (run, shown) = lab.type_in(&["fill"], &[]);
    run.failure(&["wifi/guest lies below another secret"]);
    assert!(!shown.contains(HIDDEN), "{shown}");
    assert_eq!(lab.state(), state);

    // If this computer cannot remember a state, it refuses the next change.
    let wishes = ["a", "b"].map(|name| wish(name, "", "null", false));
    want(&lab, &desktop(&wishes.join(",")));
    let config = lab.0.join("home/.config/nix-seal");
    let mode = |mode| fs::set_permissions(&config, fs::Permissions::from_mode(mode)).unwrap();
    let meanwhile = || mode(0o500);
    let (run, _) = lab.type_after(&["fill"], &[(HIDDEN, "one\n")], meanwhile);
    mode(0o700);
    run.failure(&["could not remember", "everything up to here is saved"]);
}

/// Someone who types a value again does not have to start again.
#[test]
fn a_bad_value_can_be_typed_again() {
    let lab = Lab::filled("fill-again");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    want(&lab, &desktop(&wish("key", "", "null", false)));
    let bad = "\u{1b}[200~a\n<pause>b\u{1b}[201~<pause>c\n";
    let answers = [(HIDDEN, bad), (HIDDEN, "ab\n")];
    let run = lab.type_in(&["fill"], &answers).0.success();
    let hint = "Not saved: that was more than one line.";
    assert!(run.stderr.contains(hint), "{}", run.stderr);
    let edit = "\n  nix-seal edit key --to desktop\n";
    assert!(run.stderr.contains(edit), "{}", run.stderr);
    assert_eq!(lab.show("key"), "ab");
    // Without marks, the rest of the paste could answer the next question.
    want(&lab, &desktop(&wish("other", "", "null", false)));
    let (run, _) = lab.type_in(&["fill"], &[(HIDDEN, "a\nb\nc\n")]);
    run.failure(&["more than one line", "nix-seal edit"]);
}

#[test]
fn which_flake_is_read() {
    let lab = Lab::filled("fill-flake");
    want(&lab, &desktop(""));
    let repo = lab.0.join("repo");
    let fill_from = |dir: &str| {
        let mut command = lab.command(&["fill", "desktop"]);
        command.current_dir(repo.join(dir));
        common::finish(command, "")
    };
    // Nobody expects Nix code there, so it is never run.
    fs::write(repo.join("secrets/flake.nix"), "").unwrap();
    for dir in [".", "secrets", "secrets/me"] {
        fill_from(dir).failure(&["no flake.nix in"]);
    }
    fs::create_dir_all(repo.join("nixos/hosts")).unwrap();
    fs::write(repo.join("nixos/flake.nix"), "").unwrap();
    lab.fake("nix", "cat '../../wanted' 2>/dev/null || cat ../wanted");
    fill_from(".").failure(&["go to its directory"]);
    fill_from("nixos/hosts").success();
    let ran_in = |dir: &str| {
        lab.log()
            .contains(&format!("PWD={}{dir}\n", repo.display()))
    };
    assert!(ran_in("/nixos") && !ran_in(""));
    fs::write(repo.join("flake.nix"), "").unwrap();
    fill_from("nixos").success();
    assert!(ran_in(""));
    assert!(!ran_in("/secrets"));
    // One inside the Git repository is nearer than one around it.
    fs::remove_file(lab.0.join("log")).unwrap();
    fs::rename(repo.join("flake.nix"), lab.0.join("flake.nix")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fill_from("nixos").success();
    assert!(ran_in("/nixos"));
    fs::remove_file(repo.join("nixos/flake.nix")).unwrap();
    lab.fake("nix", "cat wanted");
    fill_from("nixos").success();
    let outside = format!("PWD={}\n", lab.0.display());
    assert!(lab.log().contains(&outside));
    // A file that no admin signed stops everything before Nix runs.
    fs::remove_file(lab.0.join("log")).unwrap();
    fs::write(repo.join("secrets/me/flake.nix"), "").unwrap();
    fill_from(".").failure(&["flake.nix"]);
    assert_eq!(lab.log(), "");
}

#[test]
fn rotation_asks_about_each_value() {
    let lab = Lab::filled("fill-rotate");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    lab.set("unused", "x", &["--to", "desktop"]);
    let wishes = [
        wish("mail/smtp", "", "null", false),
        wish("token", "", "\"hex\"", false),
        wish("wifi", "", "\"password\"", false),
    ];
    want(&lab, &desktop(&wishes.join(",")));
    lab.run(&["grant", "token", "--to", "desktop"]).success();
    lab.add_target("server");
    lab.run(&["grant", "mail/smtp", "--to", "server"]).success();
    lab.add_target("old");
    let grant = [
        "grant",
        "wifi",
        "token",
        "mail/smtp",
        "unused",
        "--to",
        "old",
    ];
    lab.run(&grant).success();
    lab.run(&["target", "remove", "old", "--yes"]).success();
    let state = lab.state();
    // Without the option, and without a person, nothing is replaced.
    let run = lab.run(&["fill"]).success();
    let left = "To replace, with --rotate: mail/smtp, token, wifi";
    assert!(run.stderr.contains(left), "{}", run.stderr);
    let run = lab
        .run(&["fill", "--rotate", "--yes"])
        .failure(&["still to replace: mail/smtp, token, wifi"]);
    assert!(
        run.stderr.contains("not used here: unused"),
        "{}",
        run.stderr
    );
    assert_eq!(lab.state(), state);

    let ask = "Replace it with a new random value?";
    let answers = [(HIDDEN, "new\n"), (ask, "\n"), (ask, "y\n")];
    let (run, shown) = lab.type_in(&["fill", "--rotate"], &answers);
    // The new value goes to everyone who has the old one, not only to those who ask.
    run.failure(&[
        "mail/smtp for desktop, server (replace it: target old was removed on ",
        "still to replace: token\n",
    ]);
    assert!(
        shown.contains("wifi for desktop: target old was"),
        "{shown}"
    );
    assert_eq!(lab.show("mail/smtp"), "new");
    assert_eq!(lab.show("token"), "token-value");
    assert_ne!(lab.show("wifi"), "wifi-value");
    let list = lab.run(&["list"]).success().stdout;
    let marked: Vec<&str> = list
        .lines()
        .filter(|row| row.contains("REPLACE"))
        .filter_map(|row| row.split_whitespace().next())
        .collect();
    assert_eq!(marked, ["token", "unused"]);
}

/// What the configuration says is data from outside.
#[test]
fn only_enrolled_targets_of_this_directory() {
    let lab = Lab::filled("fill-targets");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    let state = lab.state();
    let x = wish("x", "", "\"password\"", false);
    let of = |target: &str, id: &str| {
        format!("{{\"target\": \"{target}\", \"repository\": {id}, \"secrets\": {{{x}}}}}")
    };
    let own = "\"00112233445566778899aabbccddeeff\"";
    want(
        &lab,
        &format!(
            "[{}]",
            of("sam@desktop", "\"ffffffffffffffffffffffffffffffff\"")
        ),
    );
    lab.run(&["fill"])
        .failure(&["does not use the secrets in", "secrets/me"]);
    want(&lab, &format!("[{}]", of("desktop", "null")));
    lab.run(&["fill"])
        .failure(&["Git knows no seal.json", "does not use the secrets in"]);
    // The ID decides, not a name that is enrolled here too.
    let other = "\"ffffffffffffffffffffffffffffffff\"";
    want(&lab, &format!("[{}]", of("desktop", other)));
    lab.run(&["fill"]).failure(&["does not use the secrets in"]);
    // The home of another owner on this machine.
    let homes = of("sam@desktop", "\"ffffffffffffffffffffffffffffffff\"");
    let machine = desktop(&wish("wifi", "", "null", false));
    want(
        &lab,
        &format!("{}, {homes}]", machine.trim_end_matches(']')),
    );
    let run = lab.run(&["fill"]).success();
    assert!(run.stderr.contains("Left out sam@desktop"));
    want(&lab, &format!("[{}]", of("server", own)));
    lab.run(&["fill", "server"]).failure(&[
        "no key yet, so no secrets: server",
        "on server: nix-seal target add server --local",
    ]);
    want(&lab, &format!("[{}]", of("bob@server", own)));
    lab.run(&["fill", "server"])
        .failure(&["on server, as bob: nix-seal target add bob@server --home"]);
    let versions = "may have different versions";
    for (json, problem) in [
        ("[]".to_owned(), "sets nixSeal.directory"),
        ("[{\"new\": 1}]".to_owned(), versions),
        // It would be shown as a part of a command.
        (format!("[{}]", of("x; rm -r x", own)), versions),
        (desktop(&x.replace("\"x\"", "\"../x\"")), "'../x'"),
        (desktop(&x.replace("\"password\"", "\"sh\"")), versions),
        (
            format!(
                "[{}, {}]",
                of("desktop", own),
                of("desktop", own).replace("\"password\"", "\"hex\"")
            ),
            "secret 'x': two targets want it in different formats",
        ),
    ] {
        want(&lab, &json);
        lab.run(&["fill"]).failure(&[problem]);
    }
    assert_eq!(lab.state(), state);
}

#[test]
fn when_nix_cannot_answer() {
    let lab = Lab::filled("fill-nix");
    lab.run(&["fill"])
        .failure(&["no flake.nix in", "nix-seal set"]);
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    want(&lab, "");
    for name in ["a\"b", "${x}", "a b", ""] {
        lab.run(&["fill", name])
            .failure(&["is not the name of a configuration"]);
    }
    assert_eq!(lab.log(), "");
    lab.run(&["fill", "other"])
        .failure(&["flake.nix has no configuration other"]);
    lab.fake("nix", "echo 'error: broken' >&2; exit 1");
    lab.run(&["fill"]).failure(&["error: broken", "nix failed"]);
    lab.fake("nix", "yes | head -c 5000000");
    lab.run(&["fill"])
        .failure(&["nix: more than 4194304 bytes"]);
    // Without the key, nothing of this is of use.
    fs::remove_file(lab.0.join("log")).unwrap();
    lab.swap_user("me", None);
    lab.run(&["fill"]).failure(&["no admin key"]);
    assert_eq!(lab.log(), "");
}

/// It could imitate a message, or hide one.
#[test]
fn a_description_is_one_harmless_line() {
    let lab = Lab::filled("fill-description");
    fs::write(lab.0.join("repo/flake.nix"), "").unwrap();
    let long = format!("a\\u001b[2J\\nSaved.{}{}", " ".repeat(90), "x".repeat(500));
    let evil = wish("y", &long, "null", false);
    want(&lab, &desktop(&evil));
    let (run, shown) = lab.type_in(&["fill"], &[(HIDDEN, "\n")]);
    let line = format!("  a\\u{{1b}}[2J Saved. {}\n", "x".repeat(75 - 18));
    let said = run.failure(&[&line]).stderr;
    // Apart from the marks of a paste, which this program turns on and off.
    let shown = shown.replace("\u{1b}[?2004h", "");
    let shown = shown.replace("\u{1b}[?2004l", "");
    assert!(!format!("{said}{shown}").contains('\u{1b}'));
}
