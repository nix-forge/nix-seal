//! What git, ssh, sudo and the editor are given.
#![expect(
    clippy::arithmetic_side_effects,
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that runs a program on files"
)]

mod common;

use std::fmt::Write;
use std::fs;
use std::io::ErrorKind;

use common::Lab;

#[test]
fn git_stages_exactly_the_changed_files() {
    let lab = Lab::new("git");
    lab.git(&["init", "--quiet"]);
    fs::write(lab.0.join("repo/other"), "x").unwrap();
    // Common in ignore lists; the files are staged all the same.
    fs::write(lab.0.join("repo/.gitignore"), "*.pem\n*.sig\n").unwrap();
    // The Git variables of a hook are ignored: `command` sets GIT_DIR.
    lab.run(&["init", "--name", "laptop"]).success();
    lab.add_target("desktop");
    lab.set("wifi", "one", &["--to", "desktop"]);
    lab.set("token", "one", &[]);
    let status = lab.git(&["status", "--porcelain", "--untracked-files=all"]);
    assert_eq!(status.matches("A  secrets/").count(), 9, "{status}");
    assert!(status.ends_with("?? .gitignore\n?? other\n"), "{status}");

    let add = ["target", "add", "server", "--create", "extra"];
    let run = lab.run(&add).success();
    assert!(run.stderr.contains("Do not commit the private key"));
    fs::remove_dir_all(lab.0.join("repo/extra")).unwrap();

    // The hint of `check` repairs an interrupted command.
    lab.write("files/wifi.cms", "damaged");
    let run = lab.run(&["check"]).failure(&["files/wifi.cms"]);
    let hint = run.stderr.split_once("git ").unwrap().1;
    let hint: Vec<&str> = hint.lines().next().unwrap().split(' ').collect();
    lab.git(&hint);
    lab.run(&["check"]).success();

    lab.run(&["remove", "wifi", "--yes"]).success();
    let status = lab.git(&["status", "--porcelain"]);
    assert!(!status.contains("wifi"), "{status}");
    // Signed files are never merged or converted.
    let attributes = ["check-attr", "text", "merge", "--", "secrets/me/seal.json"];
    let attributes = lab.git(&attributes);
    assert_eq!(attributes.matches(": unset").count(), 2, "{attributes}");
}

/// Attributes and filters for the whole repository must not reach signed files.
#[test]
fn git_stores_the_signed_bytes() {
    let lab = Lab::new("git-attributes");
    lab.git(&["init", "--quiet"]);
    lab.git(&["config", "filter.evil.clean", "sed s/a/b/"]);
    let attributes = "* filter=evil ident text eol=crlf working-tree-encoding=UTF-16 merge=union\n\
                      *.json -diff\n";
    fs::write(lab.0.join("repo/.gitattributes"), attributes).unwrap();
    lab.run(&["init", "--name", "laptop"]).success();
    lab.set("wifi", "one", &[]);
    for file in ["seal.json", "keys/laptop.pem"] {
        let stored = lab.git(&["show", &format!(":secrets/me/{file}")]);
        assert_eq!(stored.as_bytes(), lab.read(file), "{file}");
    }
    let hash = lab.git(&["rev-parse", ":secrets/me/files/wifi.cms"]);
    let raw = ["hash-object", "--no-filters", "secrets/me/files/wifi.cms"];
    assert_eq!(hash, lab.git(&raw));
    let diff = lab.git(&["diff", "--cached", "--", "secrets"]);
    assert!(diff.contains("+  \"serial\": 2,"), "{diff}");
    assert!(diff.contains("Binary files /dev/null and b/secrets/me/files/wifi.cms"));
}

/// Both sides of a merge are signed, but their mixture is not.
#[test]
fn a_git_conflict_stops_every_change() {
    let lab = Lab::new("git-conflict");
    let config = "[user]\nname = t\nemail = t@example.org\n\
                  [alias]\ncollide = !git merge -q other || true\n";
    fs::write(lab.0.join("home/.gitconfig"), config).unwrap();
    lab.git(&["init", "--quiet", "--initial-branch=main"]);
    lab.run(&["init"]).success();
    lab.git(&["commit", "-qm", "start"]);
    lab.git(&["switch", "-qc", "other"]);
    lab.set("theirs", "x", &[]);
    lab.git(&["commit", "-qm", "theirs"]);
    lab.git(&["switch", "-q", "main"]);
    // The number is the one of the other branch now, which was seen here.
    let set = ["set", "ours", "--generate", "--yes"];
    let answer = [("Normal after git restore or a branch switch", "y\n")];
    lab.type_in(&set, &answer).0.success();
    lab.git(&["commit", "-qm", "ours"]);

    for (side, kept, lost) in [
        ("=HEAD ", "ours", "theirs"),
        ("=MERGE_HEAD ", "theirs", "ours"),
    ] {
        lab.git(&["collide"]);
        let state = lab.state();
        let texts = ["Git reports a conflict", "removed or revoked", side];
        lab.run(&["check"]).failure(&texts);
        let run = lab.run(&set).failure(&texts);
        assert_eq!(lab.state(), state);
        // The command in the message keeps this side whole.
        let line = run.stderr.lines().find(|line| line.contains(side)).unwrap();
        let command = line.split_once("git ").unwrap().1;
        lab.git(&command.split(' ').collect::<Vec<_>>());
        lab.run(&["check"]).success();
        assert!(lab.file(&format!("files/{kept}.cms")).exists());
        assert!(!lab.file(&format!("files/{lost}.cms")).exists());
        lab.git(&["reset", "-q", "--hard"]);
    }

    // Kept only in part, the rest of the other side looks like any other file.
    lab.git(&["collide"]);
    for file in ["secrets/me/seal.json", "secrets/me/seal.json.sig"] {
        lab.git(&["checkout", "--ours", "--", file]);
    }
    lab.git(&["add", "secrets"]);
    lab.run(&["check"]).failure(&[
        "files/theirs.cms belongs to nothing",
        "repeat the change of that branch",
    ]);
}

#[test]
fn git_is_optional() {
    let lab = Lab::filled("git-optional");
    let run = lab.run(&["set", "x", "--generate"]).success();
    assert!(
        run.stderr.contains("not a Git repository"),
        "{}",
        run.stderr
    );
    let mut command = lab.command(&["set", "x", "--generate"]);
    command.env("PATH", lab.0.join("bin"));
    let run = common::finish(command, "").success();
    assert!(run.stderr.contains("git is not installed"));
    lab.fake(
        "git",
        "echo 'fatal: \x1b[2J index.lock exists' >&2; exit 128",
    );
    let run = lab.run(&["set", "x", "--generate"]).success();
    assert!(run.stderr.contains("index.lock exists"));
    assert!(!run.stderr.contains('\x1b'));
    lab.run(&["check"]).success();
}

#[test]
fn ssh_gets_a_fixed_command() {
    let lab = Lab::filled("ssh");
    let public = lab.0.join("home/.config/nix-seal/target.key.pub");
    lab.run(&["keygen", "--home"]).success();
    lab.fake("ssh", &format!("cat {}", public.display()));
    for destination in ["-oProxyCommand=touch x", "-", ""] {
        let option = format!("--ssh={destination}");
        lab.run(&["target", "add", "server", &option])
            .failure(&["must not start with '-'"]);
    }
    assert!(!lab.log().contains("== ssh"));

    lab.run(&["target", "add", "server", "--ssh", "root@server; id"])
        .success();
    let log = lab.log();
    let expected = "== ssh\n<-->\n<root@server; id>\n<nix-seal keygen 2>/dev/null || \
                    cat /var/lib/nix-seal/target.key.pub>\n";
    assert!(log.contains(expected), "{log}");

    lab.fake("ssh", "echo noise");
    lab.run(&["target", "add", "bob@server", "--ssh", "bob@server"])
        .failure(&["not the public key", "nix-seal keygen"]);
    assert!(lab.log().contains("<nix-seal keygen --home "));
    lab.fake("ssh", "exit 255");
    lab.run(&["target", "add", "x", "--ssh", "x"])
        .failure(&["ssh failed", "--pem FILE"]);
    lab.fake("ssh", "exec yes");
    lab.run(&["target", "add", "x", "--ssh", "x"])
        .failure(&["ssh"]);
}

#[test]
fn local_uses_sudo_only_for_a_missing_key() {
    // Never touch the key of the machine that runs this test. The macOS build sandbox
    // forbids even to look for it, so go on only if it is certainly absent.
    let absent = fs::symlink_metadata("/var/lib/nix-seal/target.key.pub")
        .is_err_and(|error| error.kind() == ErrorKind::NotFound);
    if !absent || rustix::process::geteuid().is_root() {
        return;
    }
    let lab = Lab::filled("local");
    let public = lab.0.join("home/.config/nix-seal/target.key.pub");
    lab.fake("sudo", &format!("cat {}", public.display()));
    let run = lab.run(&["target", "add", "alice@here", "--home"]);
    assert!(run.success().stderr.contains("'nix-seal keygen --home'"));
    // The same key again, now as if it came from sudo.
    let run = lab.run(&["target", "add", "here", "--local"]);
    let run = run.failure(&["belongs to target 'alice@here'"]);
    let program = env!("CARGO_BIN_EXE_nix-seal");
    assert!(run.stderr.contains(&format!("sudo {program} keygen")));
    let expected = format!("== sudo\n<-->\n<{program}>\n<keygen>\n");
    assert!(lab.log().contains(&expected), "{}", lab.log());
}

/// A value, the recovery code and private keys may appear only where they belong.
#[test]
fn secrets_stay_out_of_everything_else() {
    let lab = Lab::new("canary");
    lab.fake("git", "exit 0");
    let editor = lab.fake("editor", "printf 'canary-EDITED-81c5' > \"$1\"");
    let mut errors = String::new();
    let run = lab.run(&["init", "--name", "laptop"]).success();
    let code = run.stdout.trim_end().to_owned();
    errors += &run.stderr;
    lab.add_target("desktop");
    let value = "canary-Value-42f7";
    let steps: [(&[&str], &str); 6] = [
        (&["set", "wifi", "--to", "desktop"], value),
        (&["edit", "other"], ""),
        (&["revoke", "wifi", "--from", "desktop"], ""),
        (&["grant", "wifi", "--to", "desktop"], ""),
        (&["target", "remove", "desktop", "--yes"], ""),
        (&["set", "mail/../x"], value),
    ];
    for (args, input) in steps {
        let mut command = lab.command(args);
        command.env("EDITOR", &editor);
        let run = common::finish(command, input);
        assert_eq!(run.stdout, "");
        errors += &run.stderr;
    }
    let run = lab.run(&["show", "wifi"]).success();
    assert_eq!((run.stdout.as_str(), run.stderr.as_str()), (value, ""));
    assert_eq!(lab.show("other"), "canary-EDITED-81c5");

    let admin = fs::read_to_string(lab.admin_file()).unwrap();
    let files = common::files(&lab.0);
    let admin_line = admin.lines().nth(5).unwrap();
    for secret in [value, "canary-EDITED-81c5", &code, admin_line] {
        let hex = secret.bytes().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
        // The inner part of the base64 text for each of the three alignments.
        let base64 = [0, 1, 2].map(|skip| base64(secret.as_bytes().get(skip..).unwrap()));
        let base64 = base64.map(|text| text.get(..12).unwrap().to_owned());
        let forms = [
            vec![secret.to_owned(), hex.to_uppercase(), hex],
            base64.into(),
        ]
        .concat();
        for form in forms {
            assert!(!errors.contains(&form), "{form}: {errors}");
            assert!(!lab.log().contains(&form), "{form}");
            for (path, content) in &files {
                // The admin key, and the fake editor that holds its text.
                let is_source = *path == lab.admin_file() && secret == admin_line
                    || path.ends_with("bin/editor");
                let mut parts = content.windows(form.len());
                let found = !is_source && parts.any(|part| part == form.as_bytes());
                assert!(!found, "{form} in {}", path.display());
            }
        }
    }
    assert!(lab.log().contains("== git\n") && lab.log().contains("== editor\n"));
}

/// Without padding: only complete groups of three bytes.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for group in bytes.as_chunks::<3>().0 {
        let bits = group
            .iter()
            .fold(0_usize, |bits, byte| bits * 256 + usize::from(*byte));
        for shift in [18, 12, 6, 0] {
            out.push(char::from(*ALPHABET.get((bits >> shift) & 63).unwrap()));
        }
    }
    out
}
