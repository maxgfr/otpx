//! Sharing: encrypted links, share boxes (pqbox sealed boxes), device setup links, receiving them.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

use otpx_core::model::Added;
use otpx_core::share::{self, Share};
use serde_json::json;

use super::{entry_json, resolve};
use crate::config::{Remote, RemoteKind};
use crate::session::{self, read_secret};
use crate::{Ctx, core_failure, exit, fail, now_ms, parse_duration, ui};

/// `otpx share`.
#[derive(Debug, clap::Args)]
pub struct ShareArgs {
    #[command(subcommand)]
    cmd: ShareCmd,
}

#[derive(Debug, clap::Subcommand)]
enum ShareCmd {
    /// An encrypted link (the key is in the #fragment, never sent to any server)
    Link {
        /// Accounts to share
        #[arg(required = true)]
        queries: Vec<String>,
        /// Refuse to open after this long (e.g. 10m, 1d; 0 for never)
        #[arg(long, default_value = "1d")]
        expires: String,
        /// Also require a passphrase (asked here; send it another way)
        #[arg(long)]
        passphrase: bool,
        /// Read the passphrase from stdin
        #[arg(long)]
        passphrase_stdin: bool,
        /// Show the link as a QR code too
        #[arg(long)]
        qr: bool,
    },
    /// A share box for someone's public key (`otpx id` on their side): a pqbox-max sealed box
    Box {
        /// Accounts to share
        #[arg(required = true)]
        queries: Vec<String>,
        /// Recipient public key (base64, as `otpx id` prints it) or a file holding it, repeatable
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// Output file (default: stdout, base64)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// The account's QR code, to scan with any authenticator app
    Qr {
        /// Account
        query: String,
    },
}

/// Shares accounts.
pub fn share(a: ShareArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    match a.cmd {
        ShareCmd::Link {
            queries,
            expires,
            passphrase,
            passphrase_stdin,
            qr,
        } => {
            let s = session::open(ctx)?;
            let entries = pick(&s.vault.data, &queries)?;
            let secs = parse_duration(&expires)?;
            let exp = if secs == 0 { 0 } else { now_ms() + secs * 1000 };
            let pass = if passphrase_stdin {
                Some(read_secret("", true)?)
            } else if passphrase {
                Some(super::vault::new_password(false, "passphrase")?)
            } else {
                None
            };
            let link = share::create_link(
                &ctx.config().web_base(),
                &Share::accounts(&entries, exp),
                pass.as_deref().map(|p| p.as_str()),
            )
            .map_err(core_failure)?;
            ctx.ui.emit("share_link", json!({ "link": link, "expires": exp, "passphrase": pass.is_some(), "count": entries.len() }));
            if !ctx.ui.is_json() {
                if qr {
                    println!("{}", otpx_core::qr::terminal(&link).map_err(core_failure)?);
                }
                println!("{link}");
                ctx.ui.note(&format!(
                    "Anyone with this link{} can add {} account(s) until it expires{}. Send it over a private channel.",
                    if pass.is_some() { " and the passphrase" } else { "" },
                    entries.len(),
                    if exp == 0 { " (never)".into() } else { format!(" (in {expires})") },
                ));
            }
        }
        ShareCmd::Box { queries, to, out } => {
            if let Some(p) = &out {
                ctx.check_export(p)?;
            }
            let s = session::open(ctx)?;
            let entries = pick(&s.vault.data, &queries)?;
            let keys = to
                .iter()
                .map(|t| recipient(t))
                .collect::<anyhow::Result<Vec<String>>>()?;
            let recips: Vec<&str> = keys.iter().map(String::as_str).collect();
            let text =
                share::box_encrypt(&recips, &Share::accounts(&entries, 0)).map_err(core_failure)?;
            match out {
                Some(p) => {
                    ctx.write_export(&p, text.as_bytes())?;
                    ctx.ui
                        .emit("share_box", json!({ "path": p, "count": entries.len() }));
                    ctx.ui.say(&format!(
                        "Wrote {} for {} recipient(s): they open it with `otpx receive {}`.",
                        p.display(),
                        to.len(),
                        p.display()
                    ));
                }
                None => print!("{text}"),
            }
        }
        ShareCmd::Qr { query } => {
            return super::io::qr(super::io::QrArgs { query, svg: None }, ctx);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// A recipient key given inline, or the path of a file holding it.
fn recipient(arg: &str) -> anyhow::Result<String> {
    let p = std::path::Path::new(arg);
    if arg.len() < 1024 && p.is_file() {
        return Ok(std::fs::read_to_string(p)?.trim().to_owned());
    }
    Ok(arg.trim().to_owned())
}

fn pick(data: &otpx_core::VaultData, queries: &[String]) -> anyhow::Result<Vec<otpx_core::Entry>> {
    let mut v: Vec<otpx_core::Entry> = Vec::new();
    for q in queries {
        let e = resolve(data, q)?;
        if !v.iter().any(|x| x.id == e.id) {
            v.push(e.clone());
        }
    }
    Ok(v)
}

/// `otpx receive`.
#[derive(Debug, clap::Args)]
pub struct ReceiveArgs {
    /// A share link, a share box (file), or `-` for stdin
    input: String,
    /// Read the passphrase from stdin
    #[arg(long)]
    passphrase_stdin: bool,
    /// Add without asking
    #[arg(short, long)]
    yes: bool,
}

/// Opens a share.
pub fn receive(a: ReceiveArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let raw = if a.input == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else if std::path::Path::new(&a.input).is_file() {
        std::fs::read_to_string(&a.input)?
    } else {
        a.input.clone()
    };
    let trimmed = raw.trim();
    let shared = if share::is_box(trimmed) {
        let s = session::open(ctx)?;
        share::box_decrypt(&s.vault.data.identities, trimmed.as_bytes(), now_ms()).map_err(|e| {
            match e {
                otpx_core::Error::Decrypt => fail(
                    exit::AUTH,
                    "this share box is not for this vault's key (`otpx id`)",
                ),
                e => core_failure(e),
            }
        })?
    } else {
        let pass = if share::link_needs_passphrase(trimmed) {
            Some(read_secret("Passphrase: ", a.passphrase_stdin)?)
        } else {
            None
        };
        share::open_link(trimmed, pass.as_deref().map(|p| p.as_str()), now_ms()).map_err(|e| {
            match e {
                otpx_core::Error::Decrypt => fail(
                    exit::AUTH,
                    "this link does not open (wrong passphrase, or a truncated link)",
                ),
                e => core_failure(e),
            }
        })?
    };
    if let Some(device) = &shared.device {
        return receive_device(ctx, device, a.yes);
    }
    for e in &shared.entries {
        ctx.ui.emit("shared", entry_json(e));
        ctx.ui.note(&format!("  {}", ui::clean(&e.label())));
    }
    if !a.yes
        && !ctx
            .ui
            .confirm(&format!("Add these {} account(s)", shared.entries.len()))?
    {
        return Err(fail(exit::USAGE, "cancelled"));
    }
    let mut s = session::open(ctx)?;
    let merged = session::change(ctx, &mut s, |data, device| {
        super::entries::add_all(data, device, shared.entries.clone())
    })?;
    let added = merged.iter().filter(|m| m.how == Added::New).count();
    ctx.ui.emit(
        "received",
        json!({ "added": added, "count": shared.entries.len() }),
    );
    let dup = shared.entries.len() - added;
    ctx.ui.say(&format!(
        "Added {added} account(s){}.",
        if dup > 0 {
            format!(", {dup} already there")
        } else {
            String::new()
        }
    ));
    super::entries::note_counters(ctx, &merged);
    Ok(ExitCode::SUCCESS)
}

/// The device setup carried by `otpx link`.
#[derive(serde::Serialize, serde::Deserialize)]
struct DeviceSetup {
    remotes: Vec<Remote>,
    tokens: Vec<(String, String)>,
}

fn receive_device(ctx: &Ctx, device: &serde_json::Value, yes: bool) -> anyhow::Result<ExitCode> {
    let setup: DeviceSetup = serde_json::from_value(device.clone())
        .map_err(|e| fail(exit::USAGE, format!("device setup: {e}")))?;
    let cfg = ctx.config();
    // Never replace a remote silently: a hostile link could point sync at someone else's repo.
    for r in &setup.remotes {
        if let Some(mine) = cfg.remote(&r.name)
            && mine.kind != r.kind
        {
            return Err(fail(
                exit::CONFLICT,
                format!(
                    "a remote named {:?} already exists here ({}); remove it first with `otpx sync remove {}`",
                    r.name,
                    mine.describe(),
                    r.name
                ),
            ));
        }
    }
    ctx.ui.note("This link sets up sync with:");
    for r in &setup.remotes {
        ctx.ui.note(&format!(
            "  {}: {}",
            ui::clean(&r.name),
            ui::clean(&r.describe())
        ));
    }
    if !yes && !ctx.ui.confirm("Use these remotes on this device")? {
        return Err(fail(exit::USAGE, "cancelled"));
    }
    let token_of = |name: &str| {
        setup
            .tokens
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.clone())
            .unwrap_or_default()
    };
    // Every remote must hold this device's vault (or, on a new device, the same vault).
    let mut seen: Option<String> = ctx.store.read()?.map(|(f, _)| f.id);
    for r in &setup.remotes {
        if let RemoteKind::Folder { path } = &r.kind {
            ctx.check_folder(path)?;
        }
        let backend = crate::sync::backend_with(r, token_of(&r.name));
        match backend.fetch()? {
            Some((content, _)) => {
                let remote = otpx_core::vault::VaultFile::parse(&content).map_err(|e| {
                    fail(
                        exit::CONFLICT,
                        format!("{}: not an otpx vault: {e}", r.name),
                    )
                })?;
                match &seen {
                    Some(id) if *id != remote.id => {
                        return Err(fail(
                            exit::CONFLICT,
                            format!(
                                "{} holds another vault than this device's: nothing was changed",
                                r.name
                            ),
                        ));
                    }
                    _ => seen = Some(remote.id),
                }
            }
            None => {
                return Err(fail(
                    exit::CONFLICT,
                    format!(
                        "{} holds no vault: make the link again on a device that syncs with it",
                        r.name
                    ),
                ));
            }
        }
    }
    for (name, token) in &setup.tokens {
        ctx.secrets()
            .set(&format!("remote:{name}"), token.as_bytes())?;
    }
    let names: Vec<String> = setup.remotes.iter().map(|r| r.name.clone()).collect();
    ctx.update_config(|c| {
        for r in &setup.remotes {
            c.remotes.retain(|x| x.name != r.name);
            c.remotes.push(Remote {
                last_sync: 0,
                unverified: None,
                ..r.clone()
            });
        }
    })?;
    ctx.ui.emit("device_setup", json!({ "remotes": names }));
    ctx.ui.say(&format!(
        "Set up {} remote(s): {}.",
        names.len(),
        names.join(", ")
    ));
    if let Some(r) = setup.remotes.first() {
        let backend = crate::sync::backend(ctx, r)?;
        let mut unverified = None;
        let attached = super::sync::attach(ctx, r, backend.as_ref(), false, &mut unverified);
        if unverified.is_some() {
            ctx.update_config(|c| {
                if let Some(x) = c.remotes.iter_mut().find(|x| x.name == r.name) {
                    x.unverified = unverified;
                }
            })?;
        }
        attached?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Prints the public key for share boxes, creating the identity on first use.
pub fn id(ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let mut s = session::open(ctx)?;
    if s.vault.data.identities.is_empty() {
        session::change(ctx, &mut s, |data, _| {
            // Another otpx may have made it meanwhile.
            if data.identities.is_empty() {
                let id = share::new_identity(now_ms()).map_err(core_failure)?;
                data.identities.push(id);
            }
            Ok(())
        })?;
    }
    let public = s
        .vault
        .data
        .primary_identity()
        .map(|i| i.public.clone())
        .unwrap_or_default();
    ctx.ui.emit("identity", json!({ "public": public }));
    if ctx.ui.is_json() {
        return Ok(ExitCode::SUCCESS);
    }
    println!("{public}");
    ctx.ui.note(
        "Give this key (a pqbox-max public key) to people who share accounts with you (`otpx share box … --to <key or file>`).",
    );
    Ok(ExitCode::SUCCESS)
}

/// `otpx link`.
#[derive(Debug, clap::Args)]
pub struct LinkArgs {
    /// Refuse to open after this long
    #[arg(long, default_value = "15m")]
    expires: String,
    /// Read the passphrase from stdin
    #[arg(long)]
    passphrase_stdin: bool,
    /// Show the link as a QR code too
    #[arg(long)]
    qr: bool,
}

/// Makes a device setup link (remotes and tokens, passphrase required).
pub fn link(a: LinkArgs, ctx: &Ctx) -> anyhow::Result<ExitCode> {
    let cfg = ctx.config();
    if cfg.remotes.is_empty() {
        return Err(fail(
            exit::NOT_FOUND,
            "no remote to hand over: `otpx sync setup …` first",
        ));
    }
    let mut tokens = Vec::new();
    for r in cfg.remotes.iter().filter(|r| r.needs_token()) {
        tokens.push((r.name.clone(), crate::sync::token(ctx, r)?));
    }
    let folders = cfg.remotes.iter().any(|r| !r.needs_token());
    let setup = DeviceSetup {
        remotes: cfg.remotes.clone(),
        tokens,
    };
    let pass = read_secret(
        "Passphrase for the link (tell it to yourself on the other device): ",
        a.passphrase_stdin,
    )?;
    if pass.chars().count() < 6 {
        return Err(fail(
            exit::USAGE,
            "use a passphrase of 6 characters or more: the link carries your sync tokens",
        ));
    }
    let secs = parse_duration(&a.expires)?.max(60);
    let share = Share {
        v: 1,
        entries: Vec::new(),
        device: Some(serde_json::to_value(&setup)?),
        expires: now_ms() + secs * 1000,
        note: String::new(),
    };
    let link = share::create_link(&cfg.web_base(), &share, Some(&pass)).map_err(core_failure)?;
    ctx.ui.emit("device_link", json!({ "link": link }));
    if !ctx.ui.is_json() {
        if a.qr {
            println!("{}", otpx_core::qr::terminal(&link).map_err(core_failure)?);
        }
        println!("{link}");
        ctx.ui.note(&format!("On the new device: `otpx receive '<link>'` (or open it in the web app), then `otpx unlock`. Valid {}.", a.expires));
        if folders {
            ctx.ui.note("Folder remotes are copied as paths: they work only if the folder exists at the same place there.");
        }
    }
    Ok(ExitCode::SUCCESS)
}
