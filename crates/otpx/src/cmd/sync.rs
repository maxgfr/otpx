//! `otpx sync`: run a sync, list remotes, set them up.

use std::path::PathBuf;
use std::process::ExitCode;

use otpx_core::vault::VaultFile;
use serde_json::json;

use crate::config::{Remote, RemoteKind};
use crate::session::{self, read_secret};
use crate::sync::{self, Backend, github};
use crate::{Ctx, exit, fail, human_duration, now_ms, ui};

/// `otpx sync`.
#[derive(Debug, clap::Args)]
#[command(after_long_help = "\
Examples:
  otpx sync setup github --repo you/otpx-vault      # private repo; versions kept by git
  otpx sync setup gist                              # a new secret gist
  otpx sync setup folder ~/Library/Mobile\\ Documents/com~apple~CloudDocs/otpx
  otpx sync                                         # sync with every remote now

GitHub token: a fine-grained personal access token limited to the vault repository,
with \"Contents: read and write\" (gists: \"Gists: read and write\"). Create it at
https://github.com/settings/personal-access-tokens/new. The token stays in the keychain.

On a new device, the same `otpx sync setup …` fetches the vault (then `otpx unlock`),
or open a link from `otpx link` made on a device that already syncs.")]
pub struct SyncArgs {
    #[command(subcommand)]
    cmd: Option<SyncCmd>,
    /// Only this remote
    #[arg(long)]
    remote: Option<String>,
}

#[derive(Debug, clap::Subcommand)]
enum SyncCmd {
    /// List remotes
    Ls,
    /// Add a remote (and sync with it, or fetch the vault on a new device)
    Setup(SetupArgs),
    /// Remove a remote (its copy stays where it is)
    Remove {
        /// Remote name
        name: String,
    },
}

#[derive(Debug, clap::Args)]
struct SetupArgs {
    #[command(subcommand)]
    kind: SetupKind,
    /// Name of the remote (default: its kind)
    #[arg(long, global = true)]
    name: Option<String>,
    /// Read the token from stdin
    #[arg(long, global = true)]
    token_stdin: bool,
    /// Use the token of the GitHub CLI (`gh auth token`; broad scopes: prefer a fine-grained one)
    #[arg(long, global = true)]
    gh: bool,
    /// On a new device whose vault differs from the remote one: replace the local vault
    #[arg(long, global = true)]
    replace_local: bool,
}

#[derive(Debug, clap::Subcommand)]
enum SetupKind {
    /// A file in a private GitHub repository
    Github {
        /// owner/name
        #[arg(long)]
        repo: String,
        /// Path in the repository
        #[arg(long, default_value = "vault.otpx")]
        path: String,
        /// Branch (default: the repository's default branch)
        #[arg(long, default_value = "")]
        branch: String,
        /// Create the private repository with the GitHub CLI if it does not exist
        #[arg(long)]
        create: bool,
    },
    /// A file in a secret gist (a new one unless --id)
    Gist {
        /// Existing gist id
        #[arg(long)]
        id: Option<String>,
        /// File name in the gist
        #[arg(long, default_value = "vault.otpx")]
        file: String,
    },
    /// A folder synced by another tool (iCloud Drive, Dropbox, Syncthing…)
    Folder {
        /// The folder
        path: PathBuf,
    },
}

/// Runs `otpx sync …`.
pub fn run(a: SyncArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    match a.cmd {
        None => {
            let mut s = session::open(ctx)?;
            let done = sync::sync_all(ctx, &mut s, a.remote.as_deref())?;
            ctx.ui.say(&format!(
                "Synced with {} remote(s); {} account(s).",
                done.len(),
                s.vault.data.entries.len()
            ));
            Ok(ExitCode::SUCCESS)
        }
        Some(SyncCmd::Ls) => {
            let cfg = ctx.config();
            for r in &cfg.remotes {
                ctx.ui.emit(
                    "remote",
                    json!({ "name": r.name, "target": r.describe(), "last_sync": r.last_sync }),
                );
                let when = if r.last_sync == 0 {
                    "never".into()
                } else {
                    format!(
                        "{} ago",
                        human_duration(now_ms().saturating_sub(r.last_sync) / 1000)
                    )
                };
                ctx.ui.say(&format!(
                    "{:<10} {}  (last sync: {when})",
                    r.name,
                    ui::clean(&r.describe())
                ));
            }
            if cfg.remotes.is_empty() {
                ctx.ui.note("No remote. See `otpx sync --help`.");
            }
            Ok(ExitCode::SUCCESS)
        }
        Some(SyncCmd::Remove { name }) => {
            if ctx.config().remote(&name).is_none() {
                return Err(fail(exit::NOT_FOUND, format!("no remote {name:?}")));
            }
            ctx.update_config(|c| c.remotes.retain(|r| r.name != name))?;
            ctx.secrets().delete(&format!("remote:{name}"))?;
            ctx.ui.emit("remote_removed", json!({ "name": name }));
            ctx.ui
                .say(&format!("Removed {name} (its copy is untouched)."));
            Ok(ExitCode::SUCCESS)
        }
        Some(SyncCmd::Setup(s)) => setup(s, ctx),
    }
}

fn get_token(ctx: &Ctx, a: &SetupArgs) -> anyhow::Result<String> {
    if a.token_stdin {
        return Ok(read_secret("", true)?.trim().to_owned());
    }
    if a.gh {
        let out = std::process::Command::new("gh")
            .args(["auth", "token"])
            .output()
            .map_err(|_| fail(exit::USAGE, "the GitHub CLI (gh) is not installed"))?;
        let t = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if t.is_empty() {
            return Err(fail(
                exit::AUTH,
                "`gh auth token` printed nothing: run `gh auth login`",
            ));
        }
        ctx.ui.warn("using the GitHub CLI token: it can reach all your repositories; a fine-grained token limited to the vault repository is safer");
        return Ok(t);
    }
    if let Ok(t) = std::env::var("OTPX_GITHUB_TOKEN")
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_owned());
    }
    if ui::interactive() {
        ctx.ui.note("A fine-grained token limited to the vault repository (Contents: read and write), or with Gists: read and write:");
        ctx.ui
            .note("  https://github.com/settings/personal-access-tokens/new");
        let t = read_secret("GitHub token: ", false)?;
        return Ok(t.trim().to_owned());
    }
    Err(fail(
        exit::USAGE,
        "a GitHub token is needed: --token-stdin, --gh or OTPX_GITHUB_TOKEN",
    ))
}

/// Refused: `name` is the one of another target, which may be the only place some changes are.
fn name_taken(here: &Remote) -> anyhow::Error {
    fail(
        exit::CONFLICT,
        format!(
            "a remote named {:?} already exists here ({}): give the new one another name with --name, or remove it first with `otpx sync remove {}`",
            here.name,
            here.describe(),
            here.name
        ),
    )
}

/// Changes the entry of `remote` in the configuration, added when it is not there. Another otpx
/// may have given its name to another target meanwhile: that one stays.
fn record(ctx: &Ctx, remote: &Remote, change: impl FnOnce(&mut Remote)) -> anyhow::Result<()> {
    let mut taken = None;
    ctx.update_config(
        |c| match c.remotes.iter_mut().find(|r| r.name == remote.name) {
            Some(r) if r.kind == remote.kind => change(r),
            Some(r) => taken = Some(name_taken(r)),
            None => {
                let mut r = remote.clone();
                change(&mut r);
                c.remotes.push(r);
            }
        },
    )?;
    taken.map_or(Ok(()), Err)
}

/// Takes a new remote whose set-up failed out of the configuration, with its token, unless it
/// may have been written: the next sync then has to look at what that replaced.
fn forget_failed(ctx: &Ctx, remote: &Remote) -> anyhow::Result<()> {
    let mut gone = false;
    ctx.update_config(|c| {
        let before = c.remotes.len();
        c.remotes.retain(|r| {
            r.name != remote.name
                || r.kind != remote.kind
                || r.last_sync != 0
                || r.unverified.is_some()
        });
        gone = c.remotes.len() < before;
    })?;
    if gone {
        ctx.secrets().delete(&format!("remote:{}", remote.name))?;
    }
    Ok(())
}

fn setup(a: SetupArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let name = a.name.clone().unwrap_or_else(|| {
        match &a.kind {
            SetupKind::Github { .. } => "github",
            SetupKind::Gist { .. } => "gist",
            SetupKind::Folder { .. } => "folder",
        }
        .to_owned()
    });
    let here = ctx.config().remote(&name).cloned();
    // Before a token is asked or anything is made. `None`: a target that does not exist yet.
    let check_name = |kind: Option<&RemoteKind>| match &here {
        Some(r) if Some(&r.kind) != kind => Err(name_taken(r)),
        _ => Ok(()),
    };
    let (kind, token) = match &a.kind {
        SetupKind::Github {
            repo,
            path,
            branch,
            create,
        } => {
            if !repo.contains('/') {
                return Err(fail(exit::USAGE, "--repo is owner/name"));
            }
            let kind = RemoteKind::Github {
                repo: repo.clone(),
                path: path.clone(),
                branch: branch.clone(),
            };
            check_name(Some(&kind))?;
            let token = get_token(ctx, &a)?;
            if *create {
                let exists = github::Repo::new(token.clone(), repo, path, branch)
                    .check()
                    .is_ok();
                if !exists {
                    let st = std::process::Command::new("gh")
                        .args([
                            "repo",
                            "create",
                            repo,
                            "--private",
                            "--description",
                            "otpx vault (encrypted)",
                        ])
                        .status()
                        .map_err(|_| fail(exit::USAGE, "--create needs the GitHub CLI (gh)"))?;
                    if !st.success() {
                        return Err(fail(
                            exit::NETWORK,
                            format!("`gh repo create {repo}` failed"),
                        ));
                    }
                }
            }
            let private = github::Repo::new(token.clone(), repo, path, branch).check()?;
            if !private {
                ctx.ui.warn(&format!("{repo} is public: the vault is encrypted, but a private repository hides even its existence and history"));
            }
            (kind, Some(token))
        }
        SetupKind::Gist { id, file } => {
            let gist = |id: &str| RemoteKind::Gist {
                id: id.to_owned(),
                file: file.clone(),
            };
            check_name(id.as_deref().map(gist).as_ref())?;
            let token = get_token(ctx, &a)?;
            let id = match id {
                Some(i) => i.clone(),
                None => {
                    // A placeholder file: the first sync replaces it with the vault.
                    let id = github::Gist::create(
                        &token,
                        &format!("{file}.README"),
                        "otpx vault: the encrypted vault is the other file of this gist.\n",
                    )?;
                    ctx.ui.note(&format!("Created the secret gist {id}."));
                    id
                }
            };
            (gist(&id), Some(token))
        }
        SetupKind::Folder { path } => {
            ctx.check_folder(path)?;
            if !path.is_dir() {
                std::fs::create_dir_all(path)
                    .map_err(|e| fail(exit::USAGE, format!("{}: {e}", path.display())))?;
            }
            let path = path.canonicalize()?;
            let kind = RemoteKind::Folder { path };
            check_name(Some(&kind))?;
            (kind, None)
        }
    };
    // Set up again, a remote goes on with what a write there still has to be checked against.
    let remote = here.clone().unwrap_or_else(|| Remote {
        name: name.clone(),
        kind,
        last_sync: 0,
        seen_key: String::new(),
        unverified: None,
    });
    let save_token = || match &token {
        Some(t) => ctx.secrets().set(&format!("remote:{name}"), t.as_bytes()),
        None => Ok(()),
    };
    // A new remote is in the configuration before it is written: an export does not go over it,
    // and what a write there replaced is still looked for if this process stops.
    let mut register = || -> anyhow::Result<()> {
        if here.is_none() {
            record(ctx, &remote, |_| ())?;
            save_token()?;
        }
        Ok(())
    };
    let backend = sync::backend_with(&remote, token.clone().unwrap_or_default());
    let attached = attach(
        ctx,
        &remote,
        backend.as_ref(),
        a.replace_local,
        &mut register,
        &mut |v| sync::keep_unverified(ctx, &name, v),
    );
    if let Err(e) = attached {
        // One that was there stays as it was, with the token it had.
        if here.is_none() {
            forget_failed(ctx, &remote)?;
        }
        return Err(e);
    }
    record(ctx, &remote, |r| r.last_sync = now_ms())?;
    save_token()?;
    ctx.ui.emit(
        "remote_added",
        json!({ "name": name, "target": remote.describe() }),
    );
    Ok(ExitCode::SUCCESS)
}

/// First contact with a remote: push the local vault, merge, or fetch it on a new device.
/// `register` is called before the first write there.
pub fn attach(
    ctx: &Ctx,
    remote: &Remote,
    backend: &dyn Backend,
    replace_local: bool,
    register: &mut dyn FnMut() -> anyhow::Result<()>,
    unverified: sync::Unverified,
) -> anyhow::Result<()> {
    let local = ctx.store.read()?;
    let fetched = backend.fetch()?;
    match (local, fetched) {
        (None, None) => Err(fail(
            exit::NOT_FOUND,
            "no vault here nor on the remote: run `otpx init` first",
        )),
        (None, Some((content, _))) => {
            let file = VaultFile::parse(&content).map_err(|e| {
                fail(
                    exit::CONFLICT,
                    format!("the remote file is not an otpx vault: {e}"),
                )
            })?;
            session::install(ctx, &file.to_json(), None)?;
            ctx.ui.say(&format!(
                "Fetched your vault from {}. Unlock it with `otpx unlock`.",
                remote.describe()
            ));
            Ok(())
        }
        (Some((lf, _)), Some((content, _))) if replace_local => {
            let file = VaultFile::parse(&content).map_err(|e| {
                fail(
                    exit::CONFLICT,
                    format!("the remote file is not an otpx vault: {e}"),
                )
            })?;
            if file.id != lf.id {
                session::install(ctx, &file.to_json(), Some(&lf.id))?;
                session::forget(ctx)?;
                ctx.ui.say("Replaced the local vault with the remote one (the old one is in `otpx backup ls`). Unlock with `otpx unlock`.");
                return Ok(());
            }
            sync_with(ctx, backend, remote, register, unverified)
        }
        (Some(_), _) => sync_with(ctx, backend, remote, register, unverified),
    }
}

fn sync_with(
    ctx: &Ctx,
    backend: &dyn Backend,
    remote: &Remote,
    register: &mut dyn FnMut() -> anyhow::Result<()>,
    unverified: sync::Unverified,
) -> anyhow::Result<()> {
    let mut s = session::open(ctx)?;
    register()?;
    let synced = sync::sync_one(ctx, backend, &mut s, remote, unverified);
    // What was merged before a failure stays.
    session::write_local(ctx, &mut s)?;
    let o = synced?;
    ctx.ui.say(&format!(
        "{} is set up ({}).",
        remote.describe(),
        o.as_str()
    ));
    Ok(())
}
