//! The vault file on disk (`<data dir>/vault.otpx`) and its snapshots.
//!
//! Every write keeps the previous file in `backups/` (the last [`KEEP`]), so no change,
//! import or sync can lose what was there before.

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use otpx_core::vault::VaultFile;

use crate::{exit, fail, paths};

/// Snapshots kept.
pub const KEEP: usize = 50;

/// Paths of a data directory.
#[derive(Debug, Clone)]
pub struct Store {
    /// Data directory.
    pub dir: PathBuf,
}

impl Store {
    /// The vault file.
    pub fn vault(&self) -> PathBuf {
        self.dir.join("vault.otpx")
    }

    /// The snapshot directory.
    pub fn backups(&self) -> PathBuf {
        self.dir.join("backups")
    }

    /// Whether a vault exists.
    pub fn exists(&self) -> bool {
        self.vault().is_file()
    }

    /// The lock file.
    pub fn lock_file(&self) -> PathBuf {
        self.dir.join("vault.lock")
    }

    /// Takes the lock (waits for another otpx writing the vault).
    pub fn lock(&self) -> anyhow::Result<paths::Lock> {
        paths::lock(&self.lock_file())
    }

    /// Reads the vault file.
    pub fn read(&self) -> anyhow::Result<Option<(VaultFile, String)>> {
        let p = self.vault();
        match std::fs::read_to_string(&p) {
            Ok(s) => {
                paths::check_private(&p)?;
                let f = VaultFile::parse(&s)
                    .map_err(|e| fail(exit::ERROR, format!("{}: {e}", p.display())))?;
                Ok(Some((f, s)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    /// Writes the vault file, first keeping the current one as a snapshot, whatever it holds.
    /// Unchanged content is not rewritten; what cannot be kept is not replaced.
    pub fn write(&self, json: &str, now_ms: u64) -> anyhow::Result<()> {
        let p = self.vault();
        match std::fs::read(&p) {
            Ok(old) if old == json.as_bytes() => return Ok(()),
            Ok(old) => {
                let b = self.backups();
                paths::make_private_dir(&b)?;
                // Two writes in one millisecond: the first snapshot stays. Neither does a clock
                // that ran ahead make this one look like the oldest, which goes first.
                let newest = self.snapshots()?.first().map_or(0, |s| s.1);
                let free = (now_ms.max(newest.saturating_add(1))..)
                    .map(|t| b.join(format!("vault-{t}.otpx")))
                    .find(|p| !p.exists())
                    .context("no name left for a snapshot")?;
                paths::write_private(&free, &old)?;
                self.prune()?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("reading {}", p.display())),
        }
        paths::write_private(&p, json.as_bytes())
    }

    /// Snapshots, newest first: `(path, time ms)`.
    pub fn snapshots(&self) -> anyhow::Result<Vec<(PathBuf, u64)>> {
        let mut v: Vec<(PathBuf, u64)> = match std::fs::read_dir(self.backups()) {
            Ok(rd) => rd
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let t = name
                        .strip_prefix("vault-")?
                        .strip_suffix(".otpx")?
                        .parse()
                        .ok()?;
                    Some((e.path(), t))
                })
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e).context("listing snapshots"),
        };
        v.sort_by_key(|s| std::cmp::Reverse(s.1));
        Ok(v)
    }

    fn prune(&self) -> anyhow::Result<()> {
        for (p, _) in self.snapshots()?.into_iter().skip(KEEP) {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }
}

/// Reads a vault file given on the command line.
pub fn read_vault_file(path: &Path) -> anyhow::Result<VaultFile> {
    let s = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    VaultFile::parse(&s).map_err(|e| fail(exit::USAGE, format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshots_are_kept_and_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store {
            dir: dir.path().to_owned(),
        };
        s.write("v0", 0).unwrap();
        for i in 1..=(KEEP as u64 + 5) {
            s.write(&format!("v{i}"), i).unwrap();
        }
        s.write(&format!("v{}", KEEP + 5), 999).unwrap();
        let snaps = s.snapshots().unwrap();
        assert_eq!(snaps.len(), KEEP);
        assert_eq!(
            std::fs::read_to_string(&snaps[0].0).unwrap(),
            format!("v{}", KEEP + 4)
        );
        let _l = s.lock().unwrap();
    }

    #[test]
    fn every_replaced_file_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store {
            dir: dir.path().to_owned(),
        };
        // In the same millisecond.
        for v in ["v0", "v1", "v2"] {
            s.write(v, 7).unwrap();
        }
        let kept: Vec<_> = s
            .snapshots()
            .unwrap()
            .into_iter()
            .map(|(p, _)| std::fs::read(p).unwrap())
            .collect();
        assert_eq!(kept, [b"v1", b"v0"]);
        // Not even text.
        std::fs::write(s.vault(), [0xff, 0xfe]).unwrap();
        s.write("v3", 100).unwrap();
        assert_eq!(
            std::fs::read(&s.snapshots().unwrap()[0].0).unwrap(),
            [0xff, 0xfe]
        );
    }

    #[test]
    fn the_file_just_replaced_is_kept_even_after_a_clock_that_ran_ahead() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store {
            dir: dir.path().to_owned(),
        };
        // The clock was years ahead, then was set right.
        for i in 0..=KEEP as u64 {
            s.write(&format!("ahead{i}"), 9_000_000_000_000 + i)
                .unwrap();
        }
        s.write("right", 1_800_000_000_000).unwrap();
        s.write("last", 1_800_000_000_001).unwrap();
        let snaps = s.snapshots().unwrap();
        assert_eq!(snaps.len(), KEEP);
        let newest = [&snaps[0], &snaps[1]].map(|s| std::fs::read_to_string(&s.0).unwrap());
        assert_eq!(newest, ["right".to_owned(), format!("ahead{KEEP}")]);
    }
}
