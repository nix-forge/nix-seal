//! What a successful `apply` leaves behind and reports.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::json;

use crate::site::{Site, has_canary, run, walk};

#[test]
fn delivers_files_with_exact_content_and_modes() {
    let mut site = Site::new();
    site.document["secrets"][1]["mode"] = json!("0440");
    assert_eq!(site.apply(), "", "the first generation reports nothing");
    assert_eq!(site.delivered("secrets/wifi"), Site::value("one"));
    assert_eq!(site.delivered("secrets/mail/smtp"), Site::value("two"));
    let rendered = format!("A={}\nB={}\n", Site::value("one"), Site::value("two"));
    assert_eq!(site.delivered("templates/app.env"), rendered);
    assert_eq!(site.current(), ".gen/system-1");
    for (name, mode) in [
        ("run/.gen", 0o751),
        ("run/system/", 0o751),
        ("run/system/secrets", 0o751),
        ("run/system/secrets/mail", 0o751),
        ("run/system/templates", 0o751),
        ("run/system/secrets/wifi", 0o400),
        ("run/system/secrets/mail/smtp", 0o440),
        ("run/system/templates/app.env", 0o400),
    ] {
        let found = fs::metadata(site.path(name)).unwrap().mode() & 0o7777;
        assert_eq!(found, mode, "{name}: {found:o}");
    }
}

#[test]
fn values_are_only_in_the_delivered_files() {
    let mut site = Site::new();
    site.apply();
    site.seal("wifi", "changed", &["desktop"]);
    site.apply();
    let mut found = Vec::new();
    walk(&site.path(""), &mut |path| {
        if fs::symlink_metadata(path).unwrap().is_file() && has_canary(&fs::read(path).unwrap()) {
            found.push(
                path.strip_prefix(site.path("run/.gen/system-2"))
                    .unwrap()
                    .to_owned(),
            );
        }
    });
    found.sort();
    let expected = ["secrets/mail/smtp", "secrets/wifi", "templates/app.env"];
    assert_eq!(found, expected.map(PathBuf::from));
}

#[test]
fn a_second_run_changes_nothing() {
    let site = Site::new();
    site.apply();
    let before = site.snapshot();
    assert_eq!(site.apply(), "");
    assert_eq!(site.snapshot(), before);
    assert_eq!(site.run("check").stdout, "");
    assert_eq!(site.snapshot(), before);
}

#[test]
fn check_writes_nothing() {
    let mut site = Site::new();
    // The switch that follows a check may create this user.
    site.document["secrets"][0]["owner"] = json!("nobody-has-this-name");
    let run = site.run("check");
    assert!(run.ok, "{}", run.stderr);
    assert!(site.snapshot().is_empty());
    assert!(
        site.run("apply")
            .stderr
            .contains("there is no user nobody-has-this-name")
    );
}

#[test]
fn reports_exactly_the_changed_entries() {
    let mut site = Site::new();
    site.document["templates"][0]["restart"] = json!(["both.service"]);
    site.document["templates"][0]["reload"] = json!(["app.service", "both.service"]);
    site.apply();
    // Content: also of the template that uses it. No reload of what restarts.
    site.seal("wifi", "changed", &["desktop"]);
    assert_eq!(
        site.apply(),
        "restart both.service\nrestart wifi.service\nreload app.service\n"
    );
    assert_eq!(site.delivered("secrets/wifi"), Site::value("changed"));
    // Mode only.
    site.document["secrets"][1]["mode"] = json!("0444");
    assert_eq!(site.apply(), "restart mail-smtp.service\n");
    // Another envelope with the same value is no change.
    site.seal("wifi", "changed", &["desktop"]);
    assert_eq!(site.apply(), "");
    assert_eq!(site.current(), ".gen/system-3");
    // A new entry.
    site.seal("new", "x", &["desktop"]);
    let entry = site.entry("new");
    site.document["secrets"].as_array_mut().unwrap().push(entry);
    assert_eq!(site.apply(), "restart new.service\n");
    // A removed entry reports nothing, but its file goes away.
    site.document["templates"] = json!([]);
    assert_eq!(site.apply(), "");
    assert!(!site.path("run/system/templates").exists());
    assert_eq!(site.generations(), ["system-5".to_owned()].into());
}

#[test]
fn an_empty_document_needs_no_key_and_empties_the_instance() {
    let mut site = Site::new();
    site.apply();
    site.document["secrets"] = json!([]);
    site.document["templates"] = json!([]);
    site.document["target"] = json!("not-enrolled");
    fs::remove_file(site.path("target.key")).unwrap();
    assert!(site.run("check").ok);
    assert_eq!(site.apply(), "");
    assert_eq!(fs::read_dir(site.path("run/system/")).unwrap().count(), 0);
    assert_eq!(site.generations().len(), 1);
    let before = site.snapshot();
    site.apply();
    assert_eq!(site.snapshot(), before);
    // A template without placeholders needs no key either.
    site.write("templates/app.env", b"plain", 0o444);
    let mut entry = site.entry("app.env");
    entry["file"] = json!(site.path("templates/app.env"));
    site.document["templates"] = json!([entry]);
    assert_eq!(site.apply(), "restart app.env.service\n");
    assert_eq!(site.delivered("templates/app.env"), "plain");
}

#[test]
fn root_option_replaces_the_root() {
    let site = Site::new();
    fs::create_dir_all(site.path("elsewhere")).unwrap();
    let mut command = site.command("apply");
    assert!(run(command.arg("--root").arg(site.path("elsewhere"))).ok);
    assert!(site.snapshot().is_empty());
    assert!(site.path("elsewhere/system/secrets/wifi").exists());
    let missing = run(site
        .command("apply")
        .arg("--root")
        .arg(site.path("missing")));
    assert!(!missing.ok);
    assert!(
        missing.stderr.contains("No such file"),
        "{}",
        missing.stderr
    );
}

#[test]
fn instances_share_a_root_without_touching_each_other() {
    let mut site = Site::new();
    site.apply();
    site.document["instance"] = json!("sys"); // a prefix of the other name
    assert_eq!(site.apply(), "");
    site.document["secrets"][0]["mode"] = json!("0440");
    site.apply();
    assert_eq!(
        site.generations(),
        ["sys-2", "system-1"].map(Into::into).into()
    );
}

#[test]
fn remains_of_a_killed_run_disappear() {
    let mut site = Site::new();
    site.apply();
    // As text, 10 sorts before 9. The current one must survive in any case.
    fs::rename(
        site.path("run/.gen/system-1"),
        site.path("run/.gen/system-9"),
    )
    .unwrap();
    fs::remove_file(site.path("run/system")).unwrap();
    symlink(".gen/system-9", site.path("run/system")).unwrap();
    let remains = || {
        fs::create_dir_all(site.path("run/.gen/system-10/secrets")).unwrap();
        site.write("run/.gen/system-10/secrets/wifi", b"part", 0o600);
        symlink(".gen/system-10", site.path("run/.gen/system-10.link")).unwrap();
    };
    remains();
    assert_eq!(site.apply(), "", "nothing changed");
    assert_eq!(site.generations(), ["system-9".to_owned()].into());
    remains();
    site.seal("wifi", "changed", &["desktop"]);
    assert_eq!(
        site.apply(),
        "restart app.env.service\nrestart wifi.service\n"
    );
    assert_eq!(site.generations(), ["system-10".to_owned()].into());
    assert_eq!(site.delivered("secrets/wifi"), Site::value("changed"));
}

#[test]
fn a_damaged_current_generation_is_replaced_and_reported() {
    let all = "restart app.env.service\nrestart mail-smtp.service\nrestart wifi.service\n";
    let site = Site::new();
    site.apply();
    for target in [
        ".gen/system-1",   // deleted below
        ".gen/system-007", // not the form we write
        ".gen/system-1/../system-1",
        ".gen/other-1",
        "../laptop.pem",
        "/etc",
    ] {
        fs::remove_dir_all(site.path("run/.gen")).unwrap();
        fs::remove_file(site.path("run/system")).unwrap();
        symlink(target, site.path("run/system")).unwrap();
        assert_eq!(site.apply(), all, "{target}");
        assert_eq!(site.delivered("secrets/wifi"), Site::value("one"));
        assert_eq!(site.generations().len(), 1);
    }
    // One file was changed, one replaced by a link.
    let wifi = site.path("run/system/secrets/wifi");
    fs::remove_file(&wifi).unwrap();
    symlink(site.path("run/system/templates/app.env"), &wifi).unwrap();
    assert_eq!(site.apply(), "restart wifi.service\n");
    assert!(!fs::symlink_metadata(wifi).unwrap().is_symlink());
}

#[test]
fn an_extra_file_makes_a_new_generation() {
    let site = Site::new();
    site.apply();
    site.write("run/system/secrets/extra", b"", 0o600);
    assert_eq!(site.apply(), "");
    assert!(!site.path("run/system/secrets/extra").exists());
}

#[test]
fn a_private_generation_directory_is_opened_again() {
    // A run was killed between creating `.gen` and setting its mode.
    let site = Site::new();
    fs::create_dir_all(site.path("run/.gen")).unwrap();
    let mode = |mode| {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(site.path("run/.gen"), fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o700);
    site.apply();
    assert_eq!(
        fs::metadata(site.path("run/.gen")).unwrap().mode() & 0o7777,
        0o751
    );
}

#[test]
fn runs_at_the_same_time_take_turns() {
    let mut site = Site::new();
    site.apply();
    site.seal("wifi", "changed", &["desktop"]);
    let mut command = site.command("apply");
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let runs: Vec<_> = (0..8).map(|_| command.spawn().unwrap()).collect();
    let outputs: Vec<_> = runs
        .into_iter()
        .map(|run| run.wait_with_output().unwrap())
        .collect();
    for output in &outputs {
        assert!(
            output.status.success() && output.stderr == site.storage_warning().as_bytes(),
            "{output:?}"
        );
    }
    // One did the work, the others found it done.
    assert_eq!(
        outputs
            .iter()
            .filter(|output| !output.stdout.is_empty())
            .count(),
        1
    );
    assert_eq!(site.current(), ".gen/system-2");
    assert_eq!(site.generations().len(), 1);
}

#[test]
fn a_run_can_be_killed_at_any_time() {
    let mut site = Site::new();
    site.apply();
    for round in 0..40_u64 {
        let old = site.delivered("secrets/wifi");
        site.seal("wifi", &round.to_string(), &["desktop"]);
        let mut child = site.command("apply").stdout(Stdio::null()).spawn().unwrap();
        std::thread::sleep(Duration::from_micros(round * 100));
        drop(child.kill());
        child.wait().unwrap();
        // The old or the new state, complete.
        let now = site.delivered("secrets/wifi");
        assert!(now == old || now == Site::value(&round.to_string()));
        assert!(site.delivered("templates/app.env").contains(&now));
        // Anything unfinished is in a directory that nobody else can enter.
        for generation in site.generations() {
            let path = site.path("run/.gen").join(&generation);
            let data = fs::symlink_metadata(&path).unwrap();
            let is_complete = path.join("templates/app.env").exists();
            assert!(data.is_symlink() || is_complete || data.mode() & 0o7777 == 0o700);
        }
        site.apply();
        assert_eq!(site.generations().len(), 1);
        assert_eq!(
            site.delivered("secrets/wifi"),
            Site::value(&round.to_string())
        );
    }
}
