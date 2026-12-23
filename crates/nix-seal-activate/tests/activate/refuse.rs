//! Every refusal names its reason and leaves the current generation alone.

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use seal_core::SigningIdentity;
use serde_json::{Value, json};

use crate::site::Site;

/// Deliver once, spoil something, and expect the same refusal from `check` and
/// `apply`, with nothing changed on disk.
fn refused(spoil: impl FnOnce(&mut Site), expected: &[&str]) {
    let mut site = Site::new();
    site.apply();
    // So that a wrongly accepted input would show as a new generation.
    site.seal("mail/smtp", "changed", &["desktop", "other"]);
    let before = site.snapshot();
    spoil(&mut site);
    for command in ["check", "apply"] {
        let run = site.run(command);
        assert!(
            !run.ok && run.stdout.is_empty(),
            "{command} accepted: {expected:?}"
        );
        for text in expected {
            assert!(
                run.stderr.contains(text),
                "{command}: {text:?} not in: {}",
                run.stderr
            );
        }
        assert_eq!(site.snapshot(), before);
    }
}

fn append(site: &Site, name: &str) {
    let mut bytes = fs::read(site.path(name)).unwrap();
    bytes.push(b'\n');
    site.write(name, &bytes, 0o444);
}

#[test]
fn a_manifest_without_a_trusted_signature() {
    let untrusted = "is not signed by a trusted admin";
    refused(
        |site| append(site, "seal.json"),
        &["seal.json: ", untrusted],
    );
    refused(|site| append(site, "seal.json.sig"), &[untrusted]);
    refused(|site| site.write("seal.json.sig", b"", 0o444), &[untrusted]);
    refused(
        |site| {
            // A valid signature by somebody else, whose key is beside ours.
            let other = SigningIdentity::generate().unwrap();
            let (bytes, signature) = site.manifest.sign(&other).unwrap();
            site.write("seal.json", &bytes, 0o444);
            site.write("seal.json.sig", &signature, 0o444);
            let admin = fs::read_to_string(site.path("laptop.pem")).unwrap();
            let encryption: String = admin
                .split_inclusive("-----END PUBLIC KEY-----\n")
                .take(2)
                .collect();
            let pem = format!("{encryption}{}", other.signer().to_pem());
            site.write("other.pem", pem.as_bytes(), 0o444);
            let path = json!(site.path("other.pem"));
            site.document["signers"].as_array_mut().unwrap().push(path);
        },
        &[untrusted],
    );
}

#[test]
fn signers_that_are_not_trusted() {
    let nobody = "none of the signers is listed in nixSeal.trustedSigners";
    let zero = json!(["0".repeat(128)]);
    refused(|site| site.document["trustedSigners"] = zero, &[nobody]);
    refused(
        |site| site.document["trustedSigners"] = json!([]),
        &[nobody],
    );
    refused(|site| site.document["signers"] = json!([]), &[nobody]);
    refused(
        |site| site.write("laptop.pem", b"x", 0o444),
        &["laptop.pem: the file does not hold the expected PEM blocks"],
    );
}

#[test]
fn all_failing_entries_are_named_at_once() {
    refused(
        |site| {
            site.seal("foreign", "x", &["other"]);
            let names = ["wifi", "mail/smtp", "foreign", "absent"];
            site.document["secrets"] = names.iter().map(|name| site.entry(name)).collect();
            append(site, "files/wifi.cms");
            fs::remove_file(site.path("files/mail/smtp.cms")).unwrap();
            site.write("templates/app.env", b"{{nix-seal:elsewhere}}", 0o444);
        },
        &[
            "nothing was changed",
            "\n  secret wifi: ",
            "files/wifi.cms does not have the hash in the manifest",
            "\n  secret mail/smtp: cannot open ",
            "\n  secret foreign: not granted to desktop",
            "\n  secret absent: the manifest has no secret named absent",
            "\n  template app.env: the template needs secret elsewhere",
        ],
    );
}

#[test]
fn envelopes_that_do_not_fit_the_manifest() {
    refused(
        |site| {
            let other = fs::read(site.path("files/mail/smtp.cms")).unwrap();
            site.write("files/wifi.cms", &other, 0o444);
            site.trust_file("wifi");
        },
        &["secret wifi: ", "exactly the recipients"],
    );
    let everybody = &["desktop", "other", "admin", "recovery"];
    refused(
        |site| site.seal_for("wifi", "x", &["desktop"], everybody),
        &[
            "secret wifi: ",
            "is not encrypted to exactly the recipients in the manifest",
        ],
    );
    refused(
        |site| site.seal_for("wifi", "x", &["desktop"], &["desktop", "recovery"]),
        &["is not encrypted to exactly the recipients in the manifest"],
    );
    refused(
        |site| {
            // The same recipients, but made for another name.
            site.seal("other-name", "x", &["desktop"]);
            let bytes = fs::read(site.path("files/other-name.cms")).unwrap();
            site.write("files/wifi.cms", &bytes, 0o444);
            site.trust_file("wifi");
        },
        &["files/wifi.cms: the envelope belongs to another secret name"],
    );
}

#[test]
fn damaged_envelopes() {
    let change = |change: fn(&mut Vec<u8>)| {
        move |site: &mut Site| {
            let mut bytes = fs::read(site.path("files/wifi.cms")).unwrap();
            change(&mut bytes);
            site.write("files/wifi.cms", &bytes, 0o444);
            site.trust_file("wifi");
        }
    };
    let invalid = &["files/wifi.cms: the file is not a valid envelope"];
    refused(change(|bytes| bytes.truncate(bytes.len() / 2)), invalid);
    refused(change(Vec::clear), invalid);
    refused(change(|bytes| bytes.push(0)), invalid);
    refused(
        change(|bytes| *bytes.last_mut().unwrap() ^= 1),
        &["files/wifi.cms: the envelope is damaged"],
    );
    refused(
        change(|bytes| bytes.resize(192 * 1024 + 1, 0)),
        &["files/wifi.cms is larger than 196608 bytes"],
    );
}

#[test]
fn an_identity_that_cannot_be_used() {
    refused(
        |site| site.install_identity("other"),
        &[
            "is not the one enrolled as desktop",
            "nix-seal target add desktop and --replace",
        ],
    );
    refused(
        |site| fs::remove_file(site.path("target.key")).unwrap(),
        &[
            "there is no private key at",
            "run: nix-seal-activate keygen",
        ],
    );
    refused(
        |site| site.document["target"] = json!("laptop2"),
        &["target laptop2 has no key in the manifest"],
    );
    refused(
        |site| site.write("target.key", b"", 0o400),
        &["target.key: the file does not hold the expected PEM blocks"],
    );
    refused(
        |site| {
            fs::rename(site.path("target.key"), site.path("real.key")).unwrap();
            symlink(site.path("real.key"), site.path("target.key")).unwrap();
        },
        &["target.key is a symbolic link"],
    );
    for mode in [0o440, 0o404, 0o420] {
        let permissions = fs::Permissions::from_mode(mode);
        refused(
            |site| fs::set_permissions(site.path("target.key"), permissions).unwrap(),
            &["other users can access"],
        );
    }
}

#[test]
fn public_files_that_are_links_or_too_large() {
    for name in [
        "seal.json",
        "seal.json.sig",
        "laptop.pem",
        "files/wifi.cms",
        "templates/app.env",
    ] {
        refused(
            |site| {
                let content = fs::read(site.path(name)).unwrap();
                site.write("real", &content, 0o444);
                fs::remove_file(site.path(name)).unwrap();
                symlink(site.path("real"), site.path(name)).unwrap();
            },
            &[name, "is a symbolic link"],
        );
        let zeros = vec![0; 4 * 1024 * 1024 + 1];
        refused(
            move |site| site.write(name, &zeros, 0o444),
            &[name, "is larger than"],
        );
    }
}

#[test]
fn templates_that_cannot_be_rendered() {
    for (text, expected) in [
        (&b"\xff"[..], "app.env is not UTF-8 text"),
        (
            b"{{nix-seal:wifi",
            "the template has an invalid placeholder",
        ),
    ] {
        refused(
            |site| site.write("templates/app.env", text, 0o444),
            &["template app.env: ", expected],
        );
    }
    let huge = "{{nix-seal:wifi}}".repeat(40_000);
    refused(
        move |site| site.write("templates/app.env", huge.as_bytes(), 0o444),
        &["the rendered template is larger than 1 MiB"],
    );
}

#[test]
fn documents_with_unknown_fields() {
    refused(
        |site| site.document["surprise"] = json!(1),
        &["document.json is not a valid activation document: unknown field `surprise`"],
    );
    refused(
        |site| site.document = Value::Null,
        &["is not a valid activation document"],
    );
}

/// Like [`refused`], for what only `apply` looks at, on a first delivery.
fn apply_refused(spoil: impl FnOnce(&mut Site), expected: &str) {
    let mut site = Site::new();
    spoil(&mut site);
    let before = site.snapshot();
    let run = site.run("apply");
    assert!(!run.ok && run.stdout.is_empty(), "accepted: {expected}");
    assert!(
        run.stderr.contains(expected),
        "{expected:?} not in: {}",
        run.stderr
    );
    let mut after = site.snapshot();
    if !before.contains_key(&site.path("run/.gen")) {
        after.remove(&site.path("run/.gen")); // may be created, but stays empty
    }
    assert_eq!(after, before);
}

#[test]
fn accounts_that_do_not_exist() {
    apply_refused(
        |site| {
            site.document["secrets"][0]["owner"] = json!("no-such-user");
            append(site, "files/mail/smtp.cms");
        },
        "secret wifi: there is no user no-such-user",
    );
    apply_refused(
        |site| site.document["templates"][0]["group"] = json!("no-such-group"),
        "template app.env: there is no group no-such-group",
    );
}

#[test]
fn places_that_others_control() {
    let mode = |path, mode| {
        move |site: &mut Site| {
            fs::create_dir_all(site.path(path)).unwrap();
            fs::set_permissions(site.path(path), fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    apply_refused(
        mode("run", 0o1777),
        "other users can write to the directory",
    );
    apply_refused(mode("run", 0o770), "other users can write to the directory");
    apply_refused(
        mode("run/.gen", 0o777),
        "other users can write to the directory",
    );
    apply_refused(mode("", 0o777), "other users can write to the directory");
    apply_refused(
        |site| {
            fs::create_dir_all(site.path("real")).unwrap();
            symlink("../real", site.path("run/.gen")).unwrap();
        },
        ".gen is not a directory; symbolic links are refused",
    );
    apply_refused(
        |site| {
            symlink("run", site.path("link")).unwrap();
            site.document["root"] = json!(site.path("link"));
        },
        "link is not a directory; symbolic links are refused",
    );
    apply_refused(
        |site| {
            symlink(".", site.path("above")).unwrap();
            site.document["root"] = json!(site.path("above/run"));
        },
        "above is not a directory",
    );
    apply_refused(
        |site| site.document["root"] = json!("run"),
        "is not an absolute path",
    );
}

#[test]
fn an_instance_that_is_no_link() {
    apply_refused(
        |site| {
            // Prepared, so that the run has nothing left to create.
            fs::create_dir_all(site.path("run/.gen")).unwrap();
            fs::set_permissions(site.path("run/.gen"), fs::Permissions::from_mode(0o751)).unwrap();
            fs::create_dir_all(site.path("run/system/keep")).unwrap();
        },
        "cannot read the symbolic link",
    );
}

#[test]
#[cfg(target_os = "linux")]
fn a_root_on_a_disk() {
    use rustix::fs::{CWD, fstatfs};
    let disk = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .canonicalize()
        .unwrap();
    let file = rustix::fs::openat(
        CWD,
        &disk,
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    );
    if fstatfs(file.unwrap()).unwrap().f_type == 0x0102_1994 {
        eprintln!("SKIPPED: the target directory is on tmpfs, so there is no disk to refuse");
        return;
    }
    apply_refused(
        |site| site.document["root"] = json!(disk),
        "is not on tmpfs or ramfs; refusing to write secrets to a disk",
    );
    assert!(!disk.join(".gen").exists());
}

#[test]
fn a_failed_switch_leaves_no_new_generation() {
    let mut site = Site::new();
    site.apply();
    let before = site.snapshot();
    site.seal("wifi", "changed", &["desktop"]);
    fs::set_permissions(site.path("run"), fs::Permissions::from_mode(0o500)).unwrap();
    let run = site.run("apply"); // everything is written, but the link cannot change
    fs::set_permissions(site.path("run"), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!run.ok && run.stdout.is_empty());
    assert!(run.stderr.contains("cannot replace"), "{}", run.stderr);
    assert_eq!(site.snapshot(), before);
}

/// Replace the templates by five of `len` bytes.
fn five_templates(site: &mut Site, len: usize) {
    site.write("templates/large", &vec![b'x'; len], 0o444);
    let entry = |number| {
        let mut entry = site.entry(&format!("large{number}"));
        entry["file"] = json!(site.path("templates/large"));
        entry
    };
    site.document["templates"] = (0..5).map(entry).collect();
}

#[test]
fn more_than_the_ram_disk_can_hold_twice() {
    // Both secrets take a page each, so five times 1 MiB is just too much.
    refused(
        |site| five_templates(site, 1024 * 1024),
        &["all files together: ", "are sure to fit on the RAM disk"],
    );
    let mut site = Site::new();
    five_templates(&mut site, 1024 * 1024 - 32 * 1024);
    assert!(site.run("check").ok);
    site.apply();
}
