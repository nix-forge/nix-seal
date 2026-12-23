//! A repository, a target and a RAM disk in a private directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use seal_core::{
    Admin, Digest, Manifest, PartyName, RecipientKey, Recovery, RepositoryId, Secret, SecretEntry,
    SecretName, SigningIdentity, TargetIdentity, random_text, seal,
};
use serde_json::{Value, json};

/// Part of every secret value here. [`Site::run`] checks that no output has it.
pub(crate) const CANARY: &str = "CANARY-dont-print-this-value";

pub(crate) struct Site {
    dir: PathBuf,
    signer: SigningIdentity,
    recipients: BTreeMap<&'static str, TargetIdentity>,
    pub(crate) manifest: Manifest,
    pub(crate) document: Value,
}

/// What a run printed and whether it succeeded.
#[derive(Debug)]
pub(crate) struct Run {
    pub(crate) ok: bool,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

fn party(name: &str) -> PartyName {
    PartyName::parse(name).unwrap()
}

/// A RAM-backed directory, because the program refuses to write to a disk.
fn memory() -> PathBuf {
    if cfg!(target_os = "linux") {
        PathBuf::from("/dev/shm")
    } else {
        fs::canonicalize(std::env::temp_dir()).unwrap()
    }
}

impl Site {
    /// `wifi` and `mail/smtp` for `desktop`, and the template `app.env`.
    pub(crate) fn new() -> Self {
        let name = String::from_utf8(random_text(16).unwrap().expose().to_vec()).unwrap();
        let dir = memory().join(format!("nix-seal-test-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        for inner in ["files/mail", "run", "templates"] {
            fs::create_dir_all(dir.join(inner)).unwrap();
        }
        let recipients: BTreeMap<_, _> = ["admin", "recovery", "desktop", "other"]
            .map(|name| (name, TargetIdentity::generate().unwrap()))
            .into();
        let signer = SigningIdentity::generate().unwrap();
        let key = |name| recipients[name].recipient().fingerprint();
        let admin = Admin {
            encryption: key("admin"),
            signing: signer.signer().fingerprint(),
        };
        let manifest = Manifest {
            admins: [(party("laptop"), admin.clone())].into(),
            recovery: Recovery {
                encryption: key("recovery"),
                file: Digest::of(b"unused"),
            },
            repository: RepositoryId::generate().unwrap(),
            serial: 1,
            targets: ["desktop", "other"]
                .map(|name| (party(name), key(name)))
                .into(),
            secrets: BTreeMap::new(),
        };
        let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let document = json!({
            "version": 1, "target": "desktop",
            "manifest": path("seal.json"), "signature": path("seal.json.sig"),
            "signers": [path("laptop.pem")],
            "trustedSigners": [admin.signing.to_string()],
            "identity": path("target.key"), "root": path("run"), "instance": "system",
            "secrets": [], "templates": [],
        });
        let mut site = Self {
            dir,
            signer,
            recipients,
            manifest,
            document,
        };
        let public = site.recipients["admin"].recipient().to_pem() + &site.signer.signer().to_pem();
        site.write("laptop.pem", public.as_bytes(), 0o444);
        site.install_identity("desktop");
        site.seal("wifi", "one", &["desktop"]);
        site.seal("mail/smtp", "two", &["desktop", "other"]);
        site.write(
            "templates/app.env",
            b"A={{nix-seal:wifi}}\nB={{nix-seal:mail/smtp}}\n",
            0o444,
        );
        site.document["secrets"] = json!([site.entry("wifi"), site.entry("mail/smtp")]);
        site.document["templates"] = json!([site.entry("app.env")]);
        site.document["templates"][0]["file"] = json!(site.path("templates/app.env"));
        site
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn write(&self, name: &str, bytes: &[u8], mode: u32) {
        let path = self.path(name);
        drop(fs::remove_file(&path)); // may be read-only
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn install_identity(&self, name: &str) {
        let pem = self.recipients[name].to_pem().unwrap();
        self.write("target.key", pem.expose(), 0o400);
    }

    pub(crate) fn entry(&self, name: &str) -> Value {
        json!({
            "name": name, "file": self.path(&format!("files/{name}.cms")),
            "owner": null, "group": null, "mode": "0400",
            "restart": [format!("{}.service", name.replace('/', "-"))], "reload": [],
        })
    }

    /// The full value that [`Self::seal`] stores.
    pub(crate) fn value(short: &str) -> String {
        format!("{CANARY}-{short}")
    }

    /// Encrypt a value for the given targets and update the manifest.
    pub(crate) fn seal(&mut self, name: &str, short: &str, targets: &[&str]) {
        let readers: Vec<&str> = targets
            .iter()
            .copied()
            .chain(["admin", "recovery"])
            .collect();
        self.seal_for(name, short, targets, &readers);
    }

    /// Like [`Self::seal`], but encrypt to other readers than the manifest says.
    pub(crate) fn seal_for(&mut self, name: &str, short: &str, targets: &[&str], to: &[&str]) {
        let id = SecretName::parse(name).unwrap();
        let keys: Vec<RecipientKey> = to
            .iter()
            .map(|name| self.recipients[name].recipient().clone())
            .collect();
        let value = Secret::new(Self::value(short).into_bytes());
        let envelope = seal(&id, &value, &keys).unwrap();
        self.write(&format!("files/{name}.cms"), &envelope, 0o444);
        let entry = SecretEntry {
            rotate: None,
            sha512: Digest::of(&envelope),
            targets: targets.iter().map(|name| party(name)).collect(),
            updated: "2026-12-21".to_owned(),
        };
        self.manifest.secrets.insert(id, entry);
        self.sign();
    }

    /// Accept the current content of an envelope file, whatever it is.
    pub(crate) fn trust_file(&mut self, name: &str) {
        let bytes = fs::read(self.path(&format!("files/{name}.cms"))).unwrap();
        self.manifest.secrets.get_mut(name).unwrap().sha512 = Digest::of(&bytes);
        self.sign();
    }

    pub(crate) fn sign(&self) {
        let (bytes, signature) = self.manifest.sign(&self.signer).unwrap();
        self.write("seal.json", &bytes, 0o444);
        self.write("seal.json.sig", &signature, 0o444);
    }

    /// The program with this site's document, ready to run.
    pub(crate) fn command(&self, command: &str) -> Command {
        self.write("document.json", self.document.to_string().as_bytes(), 0o444);
        let mut process = Command::new(env!("CARGO_BIN_EXE_nix-seal-activate"));
        process.arg(command).arg(self.path("document.json"));
        process
    }

    /// Run the program. Whatever the test, its output must not have a value.
    pub(crate) fn run(&self, command: &str) -> Run {
        run(&mut self.command(command))
    }

    pub(crate) fn apply(&self) -> String {
        let run = self.run("apply");
        assert!(run.ok, "{}", run.stderr);
        assert_eq!(run.stderr, self.storage_warning());
        run.stdout
    }

    /// What every delivery says on macOS, where the tests have no RAM disk.
    pub(crate) fn storage_warning(&self) -> String {
        if cfg!(target_os = "macos") {
            format!(
                "nix-seal-activate: warning: {} is not on a RAM disk; decrypted secrets are \
                 written to disk\n",
                self.path("run").display()
            )
        } else {
            String::new()
        }
    }

    /// A delivered file.
    pub(crate) fn delivered(&self, name: &str) -> String {
        fs::read_to_string(self.path("run/system").join(name)).unwrap()
    }

    pub(crate) fn current(&self) -> String {
        fs::read_link(self.path("run/system"))
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// Everything below `run` with type, mode, inode, and content or target.
    pub(crate) fn snapshot(&self) -> BTreeMap<PathBuf, String> {
        let mut found = BTreeMap::new();
        walk(&self.path("run"), &mut |path| {
            let data = fs::symlink_metadata(path).unwrap();
            let content = if data.is_symlink() {
                fs::read_link(path)
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes()
            } else {
                fs::read(path).unwrap_or_default()
            };
            let text = format!("{:o} {} {content:?}", data.mode(), data.ino());
            found.insert(path.to_owned(), text);
        });
        found
    }

    /// Names of the entries of `.gen`.
    pub(crate) fn generations(&self) -> BTreeSet<String> {
        let entries = fs::read_dir(self.path("run/.gen")).unwrap();
        entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).unwrap();
    }
}

pub(crate) fn run(command: &mut Command) -> Run {
    let output = command.output().unwrap();
    assert!(!has_canary(&output.stdout), "a value on stdout");
    assert!(!has_canary(&output.stderr), "a value on stderr");
    Run {
        ok: output.status.success(),
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
    }
}

/// Visit every path below `dir` without following links.
pub(crate) fn walk(dir: &Path, visit: &mut impl FnMut(&Path)) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        visit(&path);
        if fs::symlink_metadata(&path).unwrap().is_dir() {
            walk(&path, visit);
        }
    }
}

/// Look for the canary as it is, in hexadecimal, in base64 at each of the three
/// alignments, and as the list of numbers that `Debug` prints.
pub(crate) fn has_canary(bytes: &[u8]) -> bool {
    let canary = CANARY.as_bytes();
    let digits =
        |byte: &u8| [byte >> 4, byte & 15].map(|digit| b"0123456789abcdef"[usize::from(digit)]);
    let hex: Vec<u8> = canary.iter().flat_map(digits).collect();
    let numbers = format!("{canary:?}");
    let mut needles = vec![
        canary.to_vec(),
        hex.to_ascii_uppercase(),
        hex,
        numbers.trim_matches(['[', ']']).as_bytes().to_vec(),
    ];
    for skip in 0..3 {
        needles.push(base64(&canary[skip..]).into_bytes());
    }
    needles
        .iter()
        .any(|needle| bytes.windows(needle.len()).any(|window| window == needle))
}

/// Without the last group, which depends on what follows.
fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let group = |group: &[u8; 3]| {
        let bits = group
            .iter()
            .fold(0_usize, |bits, byte| (bits << 8) | usize::from(*byte));
        [18, 12, 6, 0].map(|shift| char::from(LETTERS[(bits >> shift) & 63]))
    };
    bytes.as_chunks::<3>().0.iter().flat_map(group).collect()
}

#[test]
fn the_canary_is_recognised() {
    assert_eq!(base64(b"Man is"), "TWFuIGlz");
    let encoded = base64(format!("xy{CANARY}zz").as_bytes());
    for text in [
        format!("a{CANARY}b"),
        encoded,
        format!("{:?}", CANARY.as_bytes()),
    ] {
        assert!(has_canary(text.as_bytes()), "{text}");
    }
    assert!(!has_canary(b"CANARY"));
}
