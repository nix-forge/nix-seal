//! Source rules that Clippy cannot express. A change here is a policy change.
#![expect(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    reason = "integration test that reads the repository"
)]

use std::fs;
use std::path::{Path, PathBuf};

/// The only files that may lift `clippy::disallowed_methods`: they touch
/// plaintext, the environment, the clock or other processes.
const BOUNDARIES: &[&str] = &[
    "nix-seal-activate/src/generation.rs",
    "nix-seal-activate/src/keygen.rs",
    "nix-seal-activate/src/main.rs",
    "nix-seal/src/admin.rs",
    "nix-seal/src/commands/targets.rs",
    "nix-seal/src/context.rs",
    "nix-seal/src/editor.rs",
    "nix-seal/src/known/record.rs",
    "nix-seal/src/process.rs",
    "nix-seal/src/terminal.rs",
    "seal-core/src/envelope.rs",
    "seal-core/src/identity.rs",
    "seal-core/src/pkcs8.rs",
    "seal-core/src/random.rs",
    "seal-core/src/recovery.rs",
    "seal-core/src/template.rs",
    "seal-fs/src/dir.rs",
    "seal-fs/src/file.rs",
];
const MAX_FILE_LINES: usize = 400;
/// All crates without tests. The same number is in `docs/design.md`.
const MAX_TOTAL_LINES: usize = 9_100;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// Test modules in files of their own, and helpers that only they use.
fn is_test_file(name: &str) -> bool {
    name.ends_with("/tests.rs") || name.ends_with("/testing.rs")
}

#[test]
fn source_policy() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut boundaries = Vec::new();
    let mut total = 0_usize;
    for krate in fs::read_dir(crates).unwrap() {
        let krate = krate.unwrap().path();
        let manifest = fs::read_to_string(krate.join("Cargo.toml")).unwrap();
        let name = krate.display();
        assert!(manifest.contains("[lints]\nworkspace = true"), "{name}");
        let mut files = Vec::new();
        rust_files(&krate.join("src"), &mut files);
        for file in files {
            let name = file.strip_prefix(crates).unwrap().display().to_string();
            if is_test_file(&name) {
                continue;
            }
            let text = fs::read_to_string(&file).unwrap();
            // Unit tests are at the end of a file.
            let code = text.split("\n#[cfg(test)]\n").next().unwrap();
            let lines = code.lines().count();
            assert!(lines <= MAX_FILE_LINES, "{name}: {lines} lines");
            total = total.checked_add(lines).unwrap();
            if code.contains("clippy::disallowed_methods") {
                boundaries.push(name);
            }
        }
    }
    boundaries.sort();
    assert_eq!(boundaries, BOUNDARIES);
    assert!(total <= MAX_TOTAL_LINES, "{total} lines in total");
}
