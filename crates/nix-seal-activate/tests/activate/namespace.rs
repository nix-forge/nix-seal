//! What needs root, in a user namespace. Where the host allows none, as in a Nix
//! build, these tests print SKIPPED and pass.
//!
//! The kernel gives `noswap` to real root only, so a successful `mount` is
//! tested in `nix/tests/vm.nix`.

use std::fs;
use std::process::Command;

use serde_json::json;

use crate::site::{Run, Site, run};

/// Root is the only user that exists.
const ROOT: &[&str] = &["--map-root-user"];
/// Other users exist too. Needs subordinate IDs and `newuidmap`.
const USERS: &[&str] = &["--map-root-user", "--map-auto"];

fn unshare(options: &[&str], script: &str) -> Command {
    let mut command = Command::new("unshare");
    // NixOS keeps the set-user-ID `newuidmap` here.
    let path = std::env::var("PATH").unwrap();
    command.env("PATH", format!("/run/wrappers/bin:{path}"));
    command
        .args(options)
        .args(["--mount", "--", "sh", "-euc", script]);
    command
}

/// Whether the host lets this user make such a namespace and mount in it.
fn possible(options: &[&str]) -> bool {
    let mut probe = unshare(options, "command -v setpriv; mount -t tmpfs none /dev/shm");
    let possible = probe.output().is_ok_and(|output| output.status.success());
    if !possible {
        eprintln!(
            "SKIPPED: this host does not allow unshare {}",
            options.join(" ")
        );
    }
    possible
}

/// Run a shell script as root of a namespace; `$0` is the program, `$1` the
/// directory `run` of the site and `$2` its document.
fn as_root(site: &Site, options: &[&str], script: &str) -> Run {
    let mut command = unshare(options, script);
    command.arg(env!("CARGO_BIN_EXE_nix-seal-activate"));
    run(command
        .arg(site.path("run"))
        .arg(site.path("document.json")))
}

#[test]
fn mount_refuses_what_it_did_not_make() {
    if !possible(ROOT) {
        return;
    }
    for (options, problem) in [
        ("nosuid,nodev,noexec,mode=0751", "option noswap is missing"),
        ("nosuid,noexec,mode=0751", "option nodev is missing"),
        ("mode=0777", "other users can write to the directory"),
    ] {
        let site = Site::new();
        let script = format!("mount -t tmpfs -o {options} tmpfs \"$1\"; exec \"$0\" mount \"$1\"");
        let run = as_root(&site, ROOT, &script);
        assert!(!run.ok && run.stderr.contains(problem), "{}", run.stderr);
    }
    let site = Site::new();
    let bind = "mkdir \"$1/a\"; mount --bind \"$1\" \"$1/a\"; exec \"$0\" mount \"$1/a\"";
    let run = as_root(&site, ROOT, bind);
    assert!(
        !run.ok && run.stderr.contains("is missing"),
        "{}",
        run.stderr
    );
}

#[test]
fn mount_asks_for_a_tmpfs_without_swap() {
    if !possible(ROOT) {
        return;
    }
    let site = Site::new();
    let run = as_root(&site, ROOT, "exec \"$0\" mount \"$1/new\"");
    assert!(
        !run.ok,
        "this kernel gives noswap to a namespace: test the success too"
    );
    assert!(
        run.stderr.contains("cannot mount a tmpfs with noswap"),
        "{}",
        run.stderr
    );
}

#[test]
fn files_go_to_their_owners() {
    if !possible(USERS) {
        return;
    }
    let mut site = Site::new();
    site.document["secrets"][0]["owner"] = json!("app");
    site.document["secrets"][0]["group"] = json!("app");
    site.document["secrets"][1]["group"] = json!("app");
    site.document["secrets"][1]["owner"] = json!("root");
    drop(site.command("apply")); // writes the document
    fs::write(
        site.path("passwd"),
        "root:x:0:0::/:/bin/sh\napp:x:7:8::/:/bin/sh\n",
    )
    .unwrap();
    fs::write(site.path("group"), "root:x:0:\napp:x:8:\n").unwrap();
    // The files are given back at the end, so that the test can delete them.
    let script = r#"
        site=${1%/run}
        mount --bind "$site/passwd" /etc/passwd
        mount --bind "$site/group" /etc/group
        ! test -d /run/nscd || mount -t tmpfs none /run/nscd # would answer for the host
        chmod 0711 "$site" "$1"
        "$0" apply "$2"
        stat -c '%u:%g %a %n' "$1"/system/secrets/wifi "$1"/system/secrets/mail/smtp
        setpriv --reuid 7 --regid 8 --clear-groups cat "$1/system/secrets/wifi" > /dev/null
        ! setpriv --reuid 9 --regid 9 --clear-groups cat "$1/system/secrets/wifi" 2> /dev/null
        ! setpriv --reuid 7 --regid 8 --clear-groups ls "$1/system/secrets" 2> /dev/null
        sed -i 's/"group":"app"/"group":"root"/g' "$2"
        "$0" apply "$2"
        chown -R root:root "$1"
    "#;
    let run = as_root(&site, USERS, script);
    assert!(run.ok, "{}", run.stderr);
    let run_path = site.path("run").to_str().unwrap().to_owned();
    let expected = format!(
        "7:8 400 {run_path}/system/secrets/wifi\n0:8 400 {run_path}/system/secrets/mail/smtp\n\
         restart mail-smtp.service\nrestart wifi.service\n"
    );
    assert_eq!(run.stdout, expected);
}

#[test]
fn another_user_owns_nothing_that_is_trusted() {
    if !possible(USERS) {
        return;
    }
    for (place, path) in [
        ("$site", ""),           // above the root
        ("$1", "run"),           // the root
        ("$1/.gen", "run/.gen"), // the generations
        ("$site/target.key", "target.key"),
    ] {
        let site = Site::new();
        site.apply();
        // Given back at the end, so that the test can delete it.
        let script = format!(
            "site=${{1%/run}}; chown 7 \"{place}\"
             ! \"$0\" apply \"$2\"
             chown root \"{place}\""
        );
        let run = as_root(&site, USERS, &script);
        let expected = format!(
            "{} belongs to user 7, not to root or the running user",
            site.path(path).to_str().unwrap().trim_end_matches('/')
        );
        assert!(run.ok && run.stderr.contains(&expected), "{}", run.stderr);
    }
}

#[test]
fn a_full_disk_leaves_the_current_generation() {
    if !possible(ROOT) {
        return;
    }
    let site = Site::new();
    drop(site.command("apply")); // writes the document
    // Each of the three files takes a page. The second generation finds two.
    let script = r#"
        page=$(getconf PAGESIZE)
        mount -t tmpfs -o "mode=0751,size=$((10 * page))" none "$1"
        head -c $((5 * page)) /dev/zero > "$1/fill"
        state() { cd "$1"; find . -printf '%p %m %l %i\n' | sort; sha512sum system/*/app.env; }
        "$0" apply "$2"
        before=$(state "$1")
        sed -i 's/"mode":"0400"/"mode":"0440"/g' "$2"
        ! "$0" apply "$2"
        test "$before" = "$(state "$1")"
        rm "$1/fill"
        "$0" apply "$2"
    "#;
    let run = as_root(&site, ROOT, script);
    assert!(run.ok, "{}", run.stderr);
    assert!(run.stderr.contains("cannot write "), "{}", run.stderr);
    assert!(
        run.stderr.contains("No space left on device"),
        "{}",
        run.stderr
    );
    let all = "restart app.env.service\nrestart mail-smtp.service\nrestart wifi.service\n";
    assert_eq!(run.stdout, all);
}
