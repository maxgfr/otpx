//! Directories and private files.
//!
//! Config (`config.json`, quick-unlock data): `--config-dir`, `$OTPX_CONFIG_DIR`,
//! `$XDG_CONFIG_HOME/otpx`, `~/.config/otpx`. Data (the vault and its snapshots):
//! `--data-dir`, `$OTPX_DATA_DIR`, `$XDG_DATA_HOME/otpx`, `~/.local/share/otpx`. Same on
//! macOS, so the paths are easy to find and to back up. Directories are 0700, files 0600.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context as _;

use crate::{exit, fail};

fn resolve(
    explicit: Option<OsString>,
    xdg: Option<OsString>,
    home: Option<OsString>,
    sub: &[&str],
) -> Option<PathBuf> {
    let set = |v: Option<OsString>| v.filter(|s| !s.is_empty()).map(PathBuf::from);
    set(explicit)
        .or_else(|| set(xdg).map(|x| x.join("otpx")))
        .or_else(|| {
            set(home).map(|h| {
                let mut p = h;
                for s in sub {
                    p = p.join(s);
                }
                p.join("otpx")
            })
        })
}

/// The config directory.
pub fn config_dir(flag: Option<&Path>) -> anyhow::Result<PathBuf> {
    resolve(
        flag.map(|p| p.as_os_str().to_owned()),
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
        &[".config"],
    )
    .ok_or_else(|| {
        fail(
            exit::ERROR,
            "no config directory: set OTPX_CONFIG_DIR or HOME",
        )
    })
}

/// The data directory.
pub fn data_dir(flag: Option<&Path>) -> anyhow::Result<PathBuf> {
    resolve(
        flag.map(|p| p.as_os_str().to_owned()),
        std::env::var_os("XDG_DATA_HOME"),
        std::env::var_os("HOME"),
        &[".local", "share"],
    )
    .ok_or_else(|| fail(exit::ERROR, "no data directory: set OTPX_DATA_DIR or HOME"))
}

/// Creates `dir` (and parents) readable by the owner only.
pub fn make_private_dir(dir: &Path) -> anyhow::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("restricting {}", dir.display()))?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    Ok(())
}

/// Writes `bytes` to `path` atomically (temporary file, fsync, rename), mode 0600.
pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    make_private_dir(dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    replace(dir, &format!(".{name}"), path, bytes, || anyhow::Ok(()))?;
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// [`write_private`], if `ready` agrees once everything is on the disk but the name: what it
/// checks is still true when the file takes its place.
pub fn write_private_if<E: From<anyhow::Error>>(
    path: &Path,
    bytes: &[u8],
    ready: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let dir = dir_of(path);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    replace(dir, &format!(".{name}"), path, bytes, ready)
}

fn dir_of(path: &Path) -> &Path {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Writes a file the user asked for (an export): atomic, mode 0600 too, since every export holds
/// secrets. Never over one of the `mine` files.
pub fn write_export(path: &Path, bytes: &[u8], mine: &Mine) -> anyhow::Result<()> {
    let dir = dir_of(path);
    if !dir.is_dir() {
        return Err(fail(
            exit::USAGE,
            format!("{} is not a directory", dir.display()),
        ));
    }
    replace(dir, ".otpx-export", path, bytes, || mine.check(path))
}

/// The files otpx itself lives on. An export over one of them would destroy the vault or what
/// brings it back.
#[derive(Debug, Default)]
pub struct Mine {
    /// Files, there or not.
    pub files: Vec<PathBuf>,
    /// Directories nothing may be written in.
    pub dirs: Vec<PathBuf>,
}

/// What tells two existing files apart, whatever their names and the links to them.
#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(unix))]
fn identity(path: &Path) -> Option<PathBuf> {
    path.canonicalize().ok()
}

/// Whether two paths are the same existing file or directory.
fn same_file(a: &Path, b: &Path) -> bool {
    identity(a).is_some_and(|i| Some(i) == identity(b))
}

/// Whether two paths are the same file, or would be: same directory, and names a file system
/// that ignores case takes for one.
fn same_place(a: &Path, b: &Path) -> bool {
    let fold = |p: &Path| {
        p.file_name()
            .map(|n| n.to_string_lossy().to_uppercase().to_lowercase())
    };
    same_file(a, b) || (fold(a) == fold(b) && same_file(dir_of(a), dir_of(b)))
}

impl Mine {
    /// Whether `path` is one of these files, or in one of these directories, through any link or
    /// spelling.
    pub fn holds(&self, path: &Path) -> bool {
        let dir = dir_of(path);
        let real = dir.canonicalize().unwrap_or_else(|_| dir.to_owned());
        let inside =
            |d: &PathBuf| same_place(path, d) || real.ancestors().any(|above| same_file(above, d));
        self.files.iter().any(|f| same_place(path, f)) || self.dirs.iter().any(inside)
    }

    /// Refuses `path` as the destination of an export when [`Mine::holds`] it.
    pub fn check(&self, path: &Path) -> anyhow::Result<()> {
        if self.holds(path) {
            return Err(fail(
                exit::USAGE,
                format!(
                    "{} is one of otpx's own files (vault, snapshots, lock or configuration): choose another file",
                    path.display()
                ),
            ));
        }
        Ok(())
    }
}

/// Writes a new file in `dir`, then renames it to `path` if `ready` agrees. Whatever fails, the
/// new file does not stay behind: it may hold secrets in clear.
fn replace<E: From<anyhow::Error>>(
    dir: &Path,
    prefix: &str,
    path: &Path,
    bytes: &[u8],
    ready: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    let tmp = dir.join(format!("{prefix}.{}.tmp", std::process::id()));
    // Left by a killed process; created anew, so a link planted in a shared directory is
    // never followed.
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))
        .map_err(E::from)?;
    let writing = || format!("writing {}", path.display());
    let done = f
        .write_all(bytes)
        .and_then(|()| f.sync_all())
        .with_context(writing)
        .map_err(E::from)
        .and_then(|()| ready())
        .and_then(|()| {
            std::fs::rename(&tmp, path)
                .with_context(writing)
                .map_err(E::from)
        });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

/// An exclusive lock between otpx processes, released on drop.
pub struct Lock {
    _file: std::fs::File,
}

/// Takes the lock file `path` (waits for another otpx holding it).
pub fn lock(path: &Path) -> anyhow::Result<Lock> {
    make_private_dir(path.parent().unwrap_or(Path::new(".")))?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    f.lock()
        .with_context(|| format!("locking {}", path.display()))?;
    Ok(Lock { _file: f })
}

/// Refuses a file or directory others can read.
#[cfg(unix)]
pub fn check_private(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(());
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        let fix = if meta.is_dir() {
            "chmod 700"
        } else {
            "chmod 600"
        };
        return Err(fail(
            exit::ERROR,
            format!(
                "{} is readable by other users (mode {mode:o}); run `{fix} {}`",
                path.display(),
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Refuses a file or directory others can read.
#[cfg(not(unix))]
pub fn check_private(_path: &Path) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_order() {
        let r = |e: Option<&str>, x: Option<&str>, h: Option<&str>| {
            resolve(
                e.map(Into::into),
                x.map(Into::into),
                h.map(Into::into),
                &[".config"],
            )
        };
        assert_eq!(
            r(Some("/a"), Some("/x"), Some("/h")),
            Some(PathBuf::from("/a"))
        );
        assert_eq!(
            r(Some(""), Some("/x"), Some("/h")),
            Some(PathBuf::from("/x/otpx"))
        );
        assert_eq!(
            r(None, None, Some("/h")),
            Some(PathBuf::from("/h/.config/otpx"))
        );
        assert_eq!(r(None, None, None), None);
    }

    #[test]
    fn private_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("f");
        write_private(&p, b"one").unwrap();
        write_private(&p, b"two").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        check_private(&p).unwrap();
        check_private(p.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_failed_export_leaves_no_clear_text_behind() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("out");
        std::fs::create_dir(&target).unwrap();
        assert!(write_export(&target, b"secret", &Mine::default()).is_err());
        let file = dir.path().join("file");
        assert!(write_private_if(&file, b"secret", || Err(anyhow::anyhow!("no"))).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn own_files_are_recognized_under_every_name() {
        use std::os::unix::fs::symlink;
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("data");
        std::fs::create_dir_all(dir.join("backups").join("sub")).unwrap();
        let vault = dir.join("vault.otpx");
        std::fs::write(&vault, "v").unwrap();
        let mine = Mine {
            // The lock file and the dangling link are not there yet.
            files: vec![vault.clone(), dir.join("vault.lock")],
            dirs: vec![dir.join("backups")],
        };
        symlink(&dir, t.path().join("dir-link")).unwrap();
        symlink(&vault, t.path().join("file-link")).unwrap();
        symlink(dir.join("backups"), t.path().join("backups-link")).unwrap();
        std::fs::hard_link(&vault, t.path().join("hard-link")).unwrap();
        for own in [
            "data/vault.otpx",
            "data/VAULT.otpx",
            "data/../data/./vault.otpx",
            "data/backups/sub/../../vault.otpx",
            "dir-link/vault.otpx",
            "dir-link/Vault.Lock",
            "data/vault.lock",
            "file-link",
            "hard-link",
            "data/backups/new",
            "data/backups/sub/new",
            "backups-link/new",
            "dir-link/backups/vault-1.otpx",
        ] {
            assert!(mine.check(&t.path().join(own)).is_err(), "{own}");
        }
        for other in ["data/export.txt", "vault.otpx", "vault.lock", "backups"] {
            mine.check(&t.path().join(other)).unwrap();
        }
        // The vault itself is a link (a dotfiles folder): the file behind it is the vault too.
        let real = t.path().join("dotfiles");
        std::fs::rename(&vault, &real).unwrap();
        symlink(&real, &vault).unwrap();
        assert!(mine.check(&real).is_err());
        assert!(mine.check(&vault).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn an_export_never_follows_a_planted_link() {
        let dir = tempfile::tempdir().unwrap();
        let spy = dir.path().join("spy");
        let tmp = format!(".otpx-export.{}.tmp", std::process::id());
        std::os::unix::fs::symlink(&spy, dir.path().join(tmp)).unwrap();
        write_export(&dir.path().join("out"), b"secret", &Mine::default()).unwrap();
        assert!(!spy.exists());
        assert_eq!(std::fs::read(dir.path().join("out")).unwrap(), b"secret");
    }
}
