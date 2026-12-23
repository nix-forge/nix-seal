//! A private directory for a test, removed afterwards.
#![expect(
    clippy::disallowed_methods,
    reason = "test set-up works on plain files"
)]

use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) struct Scratch(PathBuf);

impl Scratch {
    pub(crate) fn new() -> Self {
        let name = seal_core::random_text(16).unwrap();
        let name = String::from_utf8(name.expose().to_vec()).unwrap();
        // The temporary directory of macOS lies behind a symbolic link.
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("seal-fs-{name}"));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub(crate) fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        chmod(&path, mode);
        path
    }

    /// Number of entries, to notice temporary files that stayed behind.
    pub(crate) fn count(&self) -> usize {
        fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub(crate) fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

pub(crate) fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}
