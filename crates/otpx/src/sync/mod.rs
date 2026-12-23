//! Syncing the vault file with remotes.
//!
//! Each remote holds the same encrypted file. A sync fetches it, merges it entry by entry
//! with the local vault (both sides keep their changes, see `otpx_core::merge`), and
//! writes the result back only if the remote did not change meanwhile (GitHub: the blob
//! sha; folder: a hash), retrying otherwise. Gists cannot do that: after a write, the versions
//! it replaced are read from their history and merged before the sync says it succeeded.

pub mod folder;
pub mod github;

use std::sync::mpsc;
use std::time::{Duration, Instant};

use otpx_core::vault::VaultFile;
use serde_json::json;

use crate::config::{Remote, RemoteKind};
use crate::session::Session;
use crate::{Ctx, core_failure, exit, fail, now_ms};

/// A version of the remote file (blob sha, gist revision, content hash).
pub type Version = String;

/// What a push can run into.
pub enum PushError {
    /// The remote changed since it was read.
    Conflict,
    /// The write was refused, or not even tried: the remote is as it was.
    Refused(anyhow::Error),
    /// Anything else.
    Other(anyhow::Error),
}

impl From<anyhow::Error> for PushError {
    fn from(e: anyhow::Error) -> PushError {
        PushError::Other(e)
    }
}

/// A place holding the vault file.
pub trait Backend {
    /// The file and its version, or `None` when there is none yet.
    fn fetch(&self) -> anyhow::Result<Option<(String, Version)>>;
    /// Writes the file if the remote is still at `base` (`None`: must not exist yet).
    fn push(
        &self,
        content: &str,
        base: Option<&Version>,
        message: &str,
    ) -> Result<Version, PushError>;
    /// Whether a push fails when the remote changed since `base`. Without that (gists), a push
    /// may replace a version nobody read: [`Backend::written_since`] says so after it.
    fn conditional(&self) -> bool {
        true
    }
    /// The current version, whether it has the vault file or not.
    fn current(&self) -> anyhow::Result<Version> {
        Ok(Version::new())
    }
    /// The versions written after `base`, oldest first.
    fn written_since(&self, _base: &str) -> anyhow::Result<Vec<Version>> {
        Ok(Vec::new())
    }
    /// The vault file at a version, if it had one.
    fn at(&self, _version: &Version) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
}

/// Keeps the version a push started from until what it replaced is merged, even when this
/// process stops in between: called with `Some` before the push, `None` once all is merged.
pub type Unverified<'a> = &'a mut dyn FnMut(Option<&str>) -> anyhow::Result<()>;

/// Keeps in the configuration what a write on the remote `name` still has to be checked against
/// (see [`Unverified`]).
pub fn keep_unverified(ctx: &Ctx, name: &str, base: Option<&str>) -> anyhow::Result<()> {
    ctx.update_config(|c| {
        if let Some(r) = c.remotes.iter_mut().find(|r| r.name == name) {
            r.unverified = base.map(str::to_owned);
        }
    })
}

/// The token of a remote (keychain), or from the environment.
pub fn token(ctx: &Ctx, remote: &Remote) -> anyhow::Result<String> {
    if let Some(t) = ctx.secrets().get(&format!("remote:{}", remote.name))? {
        return Ok(String::from_utf8_lossy(&t).into_owned());
    }
    for var in ["OTPX_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN"] {
        if let Ok(t) = std::env::var(var)
            && !t.trim().is_empty()
        {
            return Ok(t.trim().to_owned());
        }
    }
    Err(fail(
        exit::NETWORK,
        format!(
            "no token for remote {:?}: run `otpx sync setup` again or set OTPX_GITHUB_TOKEN",
            remote.name
        ),
    ))
}

/// The token to use a remote with (empty for a folder, which must not be this device's own).
fn access(ctx: &Ctx, remote: &Remote) -> anyhow::Result<String> {
    if let RemoteKind::Folder { path } = &remote.kind {
        ctx.check_folder(path)?;
    }
    if remote.needs_token() {
        token(ctx, remote)
    } else {
        Ok(String::new())
    }
}

/// The backend of a remote.
pub fn backend(ctx: &Ctx, remote: &Remote) -> anyhow::Result<Box<dyn Backend>> {
    Ok(backend_with(remote, access(ctx, remote)?))
}

/// The backend of a remote with a given token (a device link's, before it is stored).
pub fn backend_with(remote: &Remote, token: String) -> Box<dyn Backend> {
    match &remote.kind {
        RemoteKind::Github { repo, path, branch } => {
            Box::new(github::Repo::new(token, repo, path, branch))
        }
        RemoteKind::Gist { id, file } => Box::new(github::Gist::new(token, id, file)),
        RemoteKind::Folder { path } => Box::new(folder::Folder::new(path)),
    }
}
/// What one sync did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Both sides were the same.
    UpToDate,
    /// Local changes went up.
    Pushed,
    /// Remote changes came down.
    Pulled,
    /// Both.
    Merged,
}

impl Outcome {
    fn of(pulled: bool, pushed: bool) -> Outcome {
        match (pulled, pushed) {
            (false, false) => Outcome::UpToDate,
            (false, true) => Outcome::Pushed,
            (true, false) => Outcome::Pulled,
            (true, true) => Outcome::Merged,
        }
    }

    /// Human name.
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::UpToDate => "up to date",
            Outcome::Pushed => "pushed",
            Outcome::Pulled => "pulled",
            Outcome::Merged => "merged",
        }
    }
}

fn parse_remote(content: &str, s: &Session) -> anyhow::Result<VaultFile> {
    let file = VaultFile::parse(content).map_err(|e| {
        fail(
            exit::CONFLICT,
            format!("the remote file is not an otpx vault: {e}"),
        )
    })?;
    if file.id != s.vault.id {
        return Err(fail(
            exit::CONFLICT,
            "the remote holds another vault (use another path, or `otpx sync setup … --replace-local` on a new device)",
        ));
    }
    Ok(file)
}

/// Merges a remote copy into `s`; returns whether it brought something and whether the remote
/// needs the merged result.
fn merge_remote(
    ctx: &Ctx,
    s: &mut Session,
    file: &VaultFile,
    seen_key: &str,
) -> anyhow::Result<(bool, bool)> {
    use otpx_core::vault::Trust;
    let before = (s.vault.data.clone(), s.vault.keyring.clone());
    match file.trust(&s.vault) {
        Trust::Same => {
            let other = file.unlock_dek(s.vault.dek()).map_err(|_| {
                fail(
                    exit::CONFLICT,
                    "the remote vault does not open with this vault's key: it was modified",
                )
            })?;
            let change = s.vault.absorb(&other, now_ms()).map_err(core_failure)?;
            crate::session::note_keyring(ctx, change);
            let differs =
                other.levelled || s.vault.data != other.data || s.vault.keyring != other.keyring;
            Ok((
                before.0 != s.vault.data || before.1 != s.vault.keyring,
                differs,
            ))
        }
        // An old copy under a key this vault rotated away from (stale, or replayed): replace it.
        Trust::Stale => Ok((false, true)),
        // This remote already held our current key: a re-key endorsed only by an older key
        // was not made concurrently with ours (an old-password forgery looks like that).
        Trust::Concurrent if seen_key == s.vault.key_id() => Err(fail(
            exit::CONFLICT,
            "the remote vault was re-keyed from an old key after it had this device's key (a forgery made with an old password?): nothing was merged or sent",
        )),
        t @ (Trust::Endorsed | Trust::Concurrent) => {
            crate::session::rekey(ctx, s, file, t == Trust::Concurrent)?;
            let other = file.unlock_dek(s.vault.dek()).ok();
            let differs = other.is_none_or(|o| {
                o.levelled || s.vault.data != o.data || s.vault.keyring != o.keyring
            });
            Ok((true, differs))
        }
        Trust::Untrusted => Err(fail(
            exit::CONFLICT,
            "the remote vault was re-keyed by something this device cannot verify (a tampered remote?): nothing was merged or sent",
        )),
    }
}

/// What a sync did on a remote without conditional writes.
#[derive(Default)]
struct History {
    /// What it wrote last.
    ours: Option<(Version, String)>,
    /// The versions that are merged, or its own.
    known: Vec<Version>,
}

/// What [`History::catch_up`] found.
struct Replaced {
    /// Another device wrote.
    others: bool,
    /// What it wrote was not here yet.
    brought: bool,
    /// The last write of this sync is listed: what it replaced is too.
    seen: bool,
}

impl History {
    /// Merges the versions other devices wrote since `base`: a write of this sync may have
    /// replaced them.
    fn catch_up(
        &mut self,
        ctx: &Ctx,
        backend: &dyn Backend,
        s: &mut Session,
        seen_key: &str,
        base: &str,
    ) -> anyhow::Result<Replaced> {
        let mut found = Replaced {
            others: false,
            brought: false,
            seen: false,
        };
        for v in backend.written_since(base)? {
            if !self.known.contains(&v)
                && let Some(content) = backend.at(&v)?
            {
                if self.ours.as_ref().is_some_and(|o| o.1 == content) {
                    found.seen = true;
                } else {
                    let file = parse_remote(&content, s)?;
                    found.brought |= merge_remote(ctx, s, &file, seen_key)?.0;
                    found.others = true;
                }
            }
            found.seen |= self.ours.as_ref().is_some_and(|o| o.0 == v);
            self.known.push(v);
        }
        Ok(found)
    }
}

/// Syncs `s` with the backend of `remote`.
pub fn sync_one(
    ctx: &Ctx,
    backend: &dyn Backend,
    s: &mut Session,
    remote: &Remote,
    unverified: Unverified,
) -> anyhow::Result<Outcome> {
    let device = ctx.config().device_name;
    let seen_key = &remote.seen_key;
    let mut since = remote.unverified.clone();
    let resumed = since.is_some();
    let mut history = History::default();
    let (mut pulled, mut pushed, mut unseen) = (false, false, false);
    // Another device's write was merged since the last push: it has to go up again.
    let mut others = false;
    for attempt in 0..6 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(200 * attempt));
        }
        if let Some(base) = &since {
            let found = history.catch_up(ctx, backend, s, seen_key, base)?;
            pulled |= found.brought;
            others |= found.others;
            // Not listed yet: nothing shows what this write replaced.
            unseen = pushed && !found.seen;
            if unseen {
                continue;
            }
            if pushed && !others {
                unverified(None)?;
                return Ok(Outcome::of(pulled, pushed));
            }
        }
        let remote = backend.fetch()?;
        let base = match &remote {
            Some((content, version)) => {
                let file = parse_remote(content, s)?;
                let (brought, differs) = merge_remote(ctx, s, &file, seen_key)?;
                pulled |= brought;
                if !differs {
                    if since.is_some() {
                        unverified(None)?;
                    }
                    return Ok(Outcome::of(pulled, pushed));
                }
                Some(version.clone())
            }
            None => None,
        };
        let json = s.vault.seal().map_err(core_failure)?.to_json();
        let msg = format!("otpx: sync from {device}");
        if !backend.conditional() && since.is_none() {
            let from = match &base {
                Some(version) => version.clone(),
                // No vault there: what an older revision may have had was taken away on purpose.
                None => backend.current()?,
            };
            unverified(Some(&from))?;
            since = Some(from);
        }
        match backend.push(&json, base.as_ref(), &msg) {
            Ok(version) => {
                (pushed, others) = (true, false);
                if since.is_none() {
                    return Ok(Outcome::of(pulled, pushed));
                }
                history.ours = Some((version, json));
            }
            Err(PushError::Conflict) => continue,
            Err(PushError::Refused(e)) => {
                // Nothing was replaced: only what an earlier write left to check stays.
                if !pushed && !resumed {
                    unverified(None)?;
                }
                return Err(e);
            }
            Err(PushError::Other(e)) => return Err(e),
        }
    }
    Err(fail(
        exit::CONFLICT,
        if unseen {
            "the remote does not show what this sync wrote, so it cannot tell what it replaced; try again"
        } else {
            "the remote kept changing during the sync; try again"
        },
    ))
}

/// How long an HOTP code waits for the remotes.
const CODE_WAIT: Duration = Duration::from_secs(3);

/// Merges what every remote has now into `s`, without writing anything: all are asked at once, and one that did not answer after [`CODE_WAIT`] is left out. Says what became of each.
pub fn pull(ctx: &Ctx, s: &mut Session) -> Vec<(String, anyhow::Result<()>)> {
    let remotes = ctx.config().remotes;
    let end = Instant::now() + CODE_WAIT;
    let (send, answers) = mpsc::channel();
    let mut asked: Vec<anyhow::Result<()>> = Vec::new();
    for (i, r) in remotes.iter().enumerate() {
        asked.push(access(ctx, r).map(|token| {
            let (send, r) = (send.clone(), r.clone());
            // Left behind when it is too late: a folder on a lost network drive has no timeout.
            std::thread::spawn(move || send.send((i, backend_with(&r, token).fetch())));
        }));
    }
    drop(send);
    let mut found: Vec<_> = remotes.iter().map(|_| None).collect();
    while let Ok((i, answer)) = answers.recv_timeout(end.saturating_duration_since(Instant::now()))
    {
        found[i] = Some(answer);
    }
    let mut merge = |r: &Remote, answer: Option<anyhow::Result<Option<(String, Version)>>>| {
        let Some(answer) = answer else {
            let waited = CODE_WAIT.as_secs();
            return Err(fail(exit::NETWORK, format!("no answer in {waited} s")));
        };
        if let Some((content, _)) = answer? {
            let file = parse_remote(&content, s)?;
            merge_remote(ctx, s, &file, &r.seen_key)?;
        }
        Ok(())
    };
    remotes
        .iter()
        .zip(asked)
        .zip(found)
        .map(|((r, asked), answer)| (r.name.clone(), asked.and_then(|()| merge(r, answer))))
        .collect()
}

/// Syncs with every remote (or the one named), saving locally after.
pub fn sync_all(
    ctx: &Ctx,
    s: &mut Session,
    only: Option<&str>,
) -> anyhow::Result<Vec<(String, Outcome)>> {
    let cfg = ctx.config();
    let remotes: Vec<Remote> = cfg
        .remotes
        .iter()
        .filter(|r| only.is_none_or(|n| r.name == n))
        .cloned()
        .collect();
    if remotes.is_empty() {
        return Err(fail(
            exit::NOT_FOUND,
            match only {
                Some(n) => format!("no remote named {n:?} (see `otpx sync ls`)"),
                None => {
                    "no remote: `otpx sync setup github --repo you/otpx-vault` (or gist, folder)"
                        .into()
                }
            },
        ));
    }
    let mut done = Vec::new();
    let mut errors = Vec::new();
    for r in &remotes {
        let mut unverified = |v: Option<&str>| keep_unverified(ctx, &r.name, v);
        let res = backend(ctx, r).and_then(|b| sync_one(ctx, b.as_ref(), s, r, &mut unverified));
        match res {
            Ok(o) => {
                ctx.ui
                    .emit("synced", json!({ "remote": r.name, "result": o.as_str() }));
                ctx.ui.note(&format!("{}: {}", r.name, o.as_str()));
                let name = r.name.clone();
                let key = s.vault.key_id().to_owned();
                ctx.update_config(|c| {
                    if let Some(x) = c.remotes.iter_mut().find(|x| x.name == name) {
                        x.last_sync = now_ms();
                        x.seen_key = key.clone();
                    }
                })?;
                done.push((r.name.clone(), o));
            }
            Err(e) => errors.push((r.name.clone(), e)),
        }
    }
    crate::session::write_local(ctx, s)?;
    if let Some((name, e)) = errors.into_iter().next() {
        let code = e
            .downcast_ref::<crate::Failure>()
            .map_or(exit::NETWORK, |f| f.code);
        return Err(fail(code, format!("{name}: {e:#}")));
    }
    Ok(done)
}

/// A shared HTTP agent: 30 s timeouts, statuses returned rather than turned into errors.
pub fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .user_agent(concat!("otpx/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}
