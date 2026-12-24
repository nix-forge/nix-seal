//! Questions, hidden input and editors.
#![expect(
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that runs a program on files"
)]

mod common;

use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::{Lab, Run};

#[test]
fn hidden_input() {
    let lab = Lab::filled("hidden");
    let set = |typed: &str| lab.type_in(&["set", "wifi"], &[("Value of wifi", typed)]);
    for (typed, saved) in [
        ("hunter2\n", "hunter2"),
        ("  spaces kept \r", "  spaces kept "),
        ("wrong\u{15}right\n", "right"),
        ("a\u{e9}\u{7f}bc\u{8}\n", "ab"),
        // A terminal marks a paste. Copied lines often bring their end with them.
        ("\u{1b}[200~pasted\r\n\u{1b}[201~\n", "pasted"),
        ("a\u{1b}[200~b\tc\u{1b}[201~d\n", "ab\tcd"),
        ("\u{1b}<pause>[200~slow\u{1b}[2<pause>01~\n", "slow"),
        ("\u{1b}[200~no\n\u{1b}[201~\u{15}yes\n", "yes"),
    ] {
        let (run, shown) = set(typed);
        run.success();
        assert_eq!(lab.show("wifi"), saved);
        assert!(!shown.contains(saved), "{shown}");
        assert!(!shown.contains("paste"), "{shown}");
    }
    let state = lab.state();
    // Half of a private key would be worse than none.
    let (run, shown) = set("first\nrest of a paste\n");
    run.failure(&["more than one line", "nix-seal edit"]);
    assert!(!shown.contains("paste"), "{shown}");
    // It ends only with Enter, so that nothing of it goes to the shell.
    let (run, shown) = set("\u{1b}[200~first\nrest <pause>of a paste\u{1b}[201~<pause>\n");
    run.failure(&["more than one line", "nothing was changed"]);
    assert!(!shown.contains("paste"), "{shown}");
    assert!(shown.contains("\u{1b}[?2004h"), "{shown}");
    assert!(shown.contains("\u{1b}[?2004l"), "{shown}");
    set("\u{1b}[200~pw\n\u{1b}[201~\u{1b}[200~pw\n\u{1b}[201~\n")
        .0
        .failure(&["more than one line"]);
    // The cursor does not move, so the value would not be what the user thinks.
    for typed in [
        "ab\u{1b}[D<pause>tail\n",
        "ab\u{1b}OD<pause>tail\n",
        "ab\u{1b}\n",
        "ab\u{17}<pause>tail\n",
        "ab\u{13}<pause>tail\n",
        "ab\u{16}\u{11}tail\n",
        "\u{1b}[200~ab\u{4}<pause>tail\u{1b}[201~\n",
        "\u{1b}[200~a\u{7f}\u{1b}[201~\n",
        "\u{1b}[200~red\u{1b}[0m\u{1b}[201~\n",
        "\u{1b}[200~cut\u{1b}[\u{1b}[201~\n",
        "\u{1b}[201~a\n",
    ] {
        let (run, shown) = set(typed);
        run.failure(&["does not work here", "nothing was changed"]);
        assert!(!shown.contains("tail"), "{shown}");
    }
    set("abc\u{3}").0.failure(&["cancelled"]);
    // The rest would be a command in the shell; `type_in` looks for it.
    set("abc\u{3}rest\n").0.failure(&["cancelled"]);
    set("\u{4}").0.failure(&["cancelled"]);
    set("\n").0.failure(&["is empty"]);
    assert_eq!(lab.state(), state);
}

#[test]
fn passphrase() {
    let lab = Lab::new("passphrase");
    let init = ["init", "--passphrase", "--name", "me"];
    let first = "New passphrase";
    let again = "same passphrase again";
    lab.type_in(&init, &[(first, "one\n"), (again, "two\n")])
        .0
        .failure(&["passphrases differ"]);
    assert!(!lab.0.join("home/.config").exists());
    let (run, shown) = lab.type_in(
        &init,
        &[(first, "correct horse\n"), (again, "correct horse\n")],
    );
    run.success();
    assert!(!shown.contains("horse"));
    let pem = fs::read(lab.admin_file()).unwrap();
    assert!(pem.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"));

    let ask = "Passphrase of your admin key";
    let set = ["set", "wifi", "--generate"];
    lab.type_in(&set, &[(ask, "wrong\n")])
        .0
        .failure(&["wrong password"]);
    lab.type_in(&set, &[(ask, "correct horse\n")]).0.success();
    lab.type_in(&["show", "wifi"], &[(ask, "correct horse\n")])
        .0
        .success();
    // No key is needed for these.
    lab.run(&["check"]).success();
    lab.run(&["list"]).success();
}

#[test]
fn passphrase_from_a_pipe() {
    let lab = Lab::new("passphrase-pipe");
    lab.pipe(&["init", "--passphrase"], "piped\n").success();
    let ask = "Passphrase of your admin key";
    lab.type_in(&["set", "x", "--generate"], &[(ask, "piped\n")])
        .0
        .success();
    let lab = Lab::new("passphrase-empty");
    lab.run(&["init", "--passphrase"])
        .failure(&["password is empty"]);
}

#[test]
fn questions_show_what_will_change() {
    let lab = Lab::filled("questions");
    let state = lab.state();
    let remove = ["target", "remove", "desktop"];
    for answer in ["\n", "n\n", "yess\n"] {
        let (run, shown) = lab.type_in(&remove, &[("[y/N]", answer)]);
        run.failure(&["nothing was changed"]);
        assert!(shown.contains("mail/smtp, wifi"), "{shown}");
    }
    assert_eq!(lab.state(), state);
    lab.type_in(&remove, &[("[y/N]", "Yes\n")]).0.success();
    assert!(!lab.file("keys/desktop.pem").exists());
}

#[test]
fn recover_on_a_terminal() {
    let lab = Lab::filled("recover-terminal");
    let config = lab.0.join("home/.config/nix-seal");
    fs::remove_dir_all(&config).unwrap();
    let signer = lab.signer("laptop");
    let code = lab.code() + "\n";
    let recover = ["recover", "--name", "new"];
    let answers = [
        ("expect? Continue? [y/N]", "y\n"),
        ("Recovery code", &*code),
    ];
    let (run, shown) = lab.type_in(&recover, &answers);
    run.success();
    let short: String = signer.chars().take(32).collect();
    assert!(shown.contains(&short), "{shown}");
    assert!(!shown.contains(lab.code().as_str()));
    assert_eq!(lab.show("token"), "token-value");
}

/// Run `edit` with a script as editor.
fn edit(lab: &Lab, name: &str, script: &str) -> Run {
    let editor = lab.fake("editor", script);
    let mut command = lab.command(&["edit", name]);
    command.env("EDITOR", format!("{editor} --wait"));
    common::finish(command, "")
}

/// `--wait` comes first, so the file is `$2`.
#[test]
fn edit_through_a_program() {
    let lab = Lab::filled("edit");
    // The program sees the old value in a private directory in memory.
    let look = format!(
        "[ \"$1\" = --wait ] && cat \"$2\" > {0}/seen && \
         stat -c %a \"$2\" \"$(dirname \"$2\")\" >> {0}/seen && \
         echo backup > \"$2~\" && echo new > \"$2\"",
        lab.0.display()
    );
    edit(&lab, "mail/smtp", &look).success();
    let seen = fs::read_to_string(lab.0.join("seen")).unwrap();
    assert_eq!(seen, "smtp-value600\n700\n");
    // The added line end is gone, and so are the files.
    assert_eq!(lab.show("mail/smtp"), "new");
    assert_no_plaintext(&lab);

    // Text of several lines, such as a private key, keeps its line end.
    edit(&lab, "key", "printf 'a\\nb\\n' > \"$2\"").success();
    assert_eq!(lab.show("key"), "a\nb\n");

    let state = lab.state();
    let run = edit(&lab, "wifi", "exit 0").success();
    assert!(run.stderr.contains("nothing was changed"));
    edit(&lab, "wifi", "echo x > \"$2\"; exit 3").failure(&["editor failed"]);
    edit(&lab, "wifi", ": > \"$2\"").failure(&["the text is empty"]);
    edit(&lab, "wifi", "rm \"$2\"").failure(&["cannot open"]);
    assert_eq!(lab.state(), state);
    assert_no_plaintext(&lab);

    let mut command = lab.command(&["edit", "wifi"]);
    command.env("VISUAL", "/nonexistent/editor");
    common::finish(command, "").failure(&["cannot run", "EDITOR=nano"]);
}

#[test]
#[cfg(target_os = "linux")]
fn edit_keeps_what_is_too_large_and_cleans_up() {
    let lab = Lab::filled("edit-large");
    // A value that a killed program left. No process can have this number.
    let left = Path::new("/dev/shm/nix-seal-edit-2147483646");
    fs::create_dir_all(left).unwrap();
    fs::write(left.join("wifi"), "x").unwrap();
    let run = edit(&lab, "wifi", "yes | head -c 70000 > \"$2\"");
    let run = run.failure(&["larger than 65536 bytes", "delete it: rm -r "]);
    assert!(!left.exists());
    let dir = run.stderr.split_once("rm -r ").unwrap().1.trim_end();
    assert!(dir.starts_with("/dev/shm/nix-seal-kept-"));
    assert_eq!(fs::read(Path::new(dir).join("wifi")).unwrap().len(), 70_000);
    fs::remove_dir_all(dir).unwrap();
    assert_no_plaintext(&lab);
    assert_eq!(lab.show("wifi"), "wifi-value");
}

/// The plaintext must not reach a disk, whatever the environment says.
#[test]
#[cfg(target_os = "linux")]
fn edit_only_in_memory() {
    let lab = Lab::filled("edit-memory");
    let editor = lab.fake("editor", "echo new > \"$1\"");
    // Neither is in memory; in /proc it could not even be created.
    for dir in ["/proc", "/nonexistent"] {
        let mut command = lab.command(&["edit", "--", "wifi"]);
        command.env("EDITOR", &editor).env("XDG_RUNTIME_DIR", dir);
        common::finish(command, "").success();
    }
    assert_eq!(lab.show("wifi"), "new");
    assert!(lab.log().contains("</dev/shm/nix-seal-edit-"));
}

/// `vi` is often a link to Vim, which writes swap and undo files elsewhere.
#[test]
fn vim_is_recognised_by_its_real_name() {
    let lab = Lab::filled("edit-vim");
    let real = lab.fake("vim.basic", "for file; do :; done; echo new > \"$file\"");
    let nvim = lab.fake("nvim", "for file; do :; done; echo new2 > \"$file\"");
    symlink(real, lab.0.join("bin/vi")).unwrap();
    symlink(nvim, lab.0.join("bin/my-editor")).unwrap();
    for editor in [None, Some("my-editor -R")] {
        let mut command = lab.command(&["edit", "wifi"]);
        if let Some(editor) = editor {
            command.env("EDITOR", editor);
        }
        let run = common::finish(command, "").success();
        assert!(!run.stderr.contains("undo files"), "{}", run.stderr);
    }
    let flags = "<-n>\n<-i>\n<NONE>\n<-c>\n<set noswapfile nobackup nowritebackup noundofile>";
    assert_eq!(lab.log().matches(flags).count(), 2, "{}", lab.log());
    let run = edit(&lab, "wifi", "exit 0").success();
    assert!(run.stderr.contains("undo files"));
}

/// Ctrl-C in an editor reaches the whole process group.
#[test]
fn edit_survives_an_interrupt() {
    let lab = Lab::filled("edit-interrupt");
    // PPID is nix-seal, which must outlive the signals.
    let script = "kill -INT $PPID; kill -HUP $PPID; kill -TERM $PPID; sleep 0.2; echo new > \"$2\"";
    edit(&lab, "wifi", script).success();
    assert_eq!(lab.show("wifi"), "new");
    assert_no_plaintext(&lab);
}

#[track_caller]
fn assert_no_plaintext(lab: &Lab) {
    let log = lab.log();
    let paths = log.lines().filter_map(|line| line.strip_prefix('<'));
    let paths: Vec<&str> = paths
        .filter(|path| path.contains("nix-seal-edit-"))
        .collect();
    assert!(!paths.is_empty(), "{log}");
    for path in paths {
        let path = Path::new(path.trim_end_matches('>'));
        assert!(!path.parent().unwrap().exists(), "{}", path.display());
    }
}

#[test]
fn colours_only_on_a_terminal_that_wants_them() {
    let lab = Lab::filled("colours");
    // The name of the directory tries to colour the message itself.
    let args = ["--dir", "\u{1b}[32mSaved.", "list"];
    let xterm = ("TERM", "xterm-256color");
    let shown = lab.messages_on_terminal(&args, &[xterm]);
    assert!(shown.starts_with("\u{1b}[1;31mError:\u{1b}[0m "), "{shown}");
    assert!(shown.contains("\\u{1b}[32mSaved."), "{shown}");
    assert!(!shown.contains("\u{1b}[32m"), "{shown}");
    for variables in [&[("TERM", "dumb")][..], &[xterm, ("NO_COLOR", "1")]] {
        let shown = lab.messages_on_terminal(&args, variables);
        assert!(shown.starts_with("Error: "), "{shown}");
        assert!(!shown.contains('\u{1b}'), "{shown}");
    }
    let shown = lab.messages_on_terminal(&args, &[xterm, ("NO_COLOR", "")]);
    assert!(shown.contains("\u{1b}[1;31m"), "{shown}");
    let mut command = lab.command(&args);
    command.env("TERM", "xterm");
    let run = common::finish(command, "").failure(&["Error: "]);
    assert!(!run.stderr.contains('\u{1b}'), "{}", run.stderr);
}
