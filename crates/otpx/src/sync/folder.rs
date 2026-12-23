//! A folder remote: `vault.otpx` in a directory another tool syncs (iCloud Drive,
//! Dropbox, Syncthing, a USB key). The version is a hash of the content.

use std::path::{Path, PathBuf};

use super::{Backend, PushError, Version};
use crate::{exit, fail, paths};

/// A folder remote.
pub struct Folder {
    file: PathBuf,
}

impl Folder {
    /// The remote at `dir`.
    pub fn new(dir: &Path) -> Folder {
        Folder { file: file_in(dir) }
    }

    fn dir(&self) -> &Path {
        self.file.parent().unwrap_or(Path::new("."))
    }
}

/// The vault in the folder `dir`.
pub fn file_in(dir: &Path) -> PathBuf {
    dir.join("vault.otpx")
}

fn version(content: &str) -> Version {
    otpx_core::crypto::sha256_hex(content.as_bytes())
}

impl Backend for Folder {
    fn fetch(&self) -> anyhow::Result<Option<(String, Version)>> {
        match std::fs::read_to_string(&self.file) {
            Ok(s) => {
                let v = version(&s);
                Ok(Some((s, v)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let dir = self.dir();
                // What iCloud Drive leaves of a file it moved to the server (before macOS 14).
                if dir.join(".vault.otpx.icloud").exists() {
                    return Err(fail(
                        exit::NETWORK,
                        format!(
                            "{} is in iCloud only: download it (Finder), then sync again",
                            self.file.display()
                        ),
                    ));
                }
                if !dir.is_dir() {
                    return Err(fail(
                        exit::NETWORK,
                        format!("{} is not reachable (unmounted?)", dir.display()),
                    ));
                }
                Ok(None)
            }
            Err(e) => Err(fail(exit::NETWORK, format!("{}: {e}", self.file.display()))),
        }
    }

    fn push(
        &self,
        content: &str,
        base: Option<&Version>,
        _message: &str,
    ) -> Result<Version, PushError> {
        // One otpx at a time, where the file system has locks. The tool that syncs the folder
        // takes none: the file is read again right before it is replaced.
        let _lock = std::fs::File::open(self.dir()).inspect(|d| {
            let _ = d.lock();
        });
        let unchanged = || match self.fetch()? {
            current if current.as_ref().map(|c| &c.1) == base => Ok(()),
            _ => Err(PushError::Conflict),
        };
        unchanged()?;
        paths::write_private_if(&self.file, content.as_bytes(), unchanged)?;
        Ok(version(content))
    }
}
