//! The interactive view: live codes, search, copy, QR, add, delete, sync.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use otpx_core::VaultData;
use otpx_core::formats::{Batch, missing_codes};
use otpx_core::model::{Added, Entry, Kind, sort_entries};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph};

use crate::cmd::entries::add_all;
use crate::cmd::group_code;
use crate::session::{self, Session};
use crate::{Ctx, clipboard, core_failure, exit, fail, now_ms, now_secs, ui};

enum Mode {
    Normal,
    Search,
    Add(String),
    Qr(String, String),
    ConfirmDelete(String),
}

struct App {
    session: Session,
    query: String,
    state: ListState,
    mode: Mode,
    status: Option<(String, Instant)>,
    show_next: bool,
    /// Something changed: sync when leaving.
    changed: bool,
    /// The user asked for a sync now.
    sync: bool,
    /// The QR codes of Google transfers pasted so far, one at a time.
    read: Vec<Batch>,
}

impl App {
    fn visible(&self) -> Vec<Entry> {
        let mut v: Vec<&Entry> = self
            .session
            .vault
            .data
            .entries
            .iter()
            .filter(|e| e.matches(&self.query))
            .collect();
        sort_entries(&mut v);
        v.into_iter().cloned().collect()
    }

    fn selected(&self) -> Option<Entry> {
        let v = self.visible();
        self.state.selected().and_then(|i| v.get(i).cloned())
    }

    /// Makes a change and writes it to disk at once: the terminal may be closed any time. When it
    /// cannot be written now (the key changed elsewhere, say), leaving tries again and can ask.
    /// `change` returns what to say.
    fn commit(
        &mut self,
        ctx: &Ctx,
        mut change: impl FnMut(&mut VaultData, &str) -> anyhow::Result<String>,
    ) {
        match session::change_local(ctx, &mut self.session, &mut change) {
            Ok(done) => {
                self.changed = true;
                self.flash(done);
            }
            Err(e) => {
                let device = ctx.config().device_id;
                let mut data = self.session.vault.data.clone();
                if change(&mut data, &device).is_ok() {
                    self.session.vault.data = data;
                    self.changed = true;
                    self.flash(format!("Not saved yet: {e:#}"));
                } else {
                    self.flash(format!("Not changed: {e:#}"));
                }
            }
        }
    }

    fn flash(&mut self, msg: impl Into<String>) {
        self.status = Some((msg.into(), Instant::now()));
    }
}

/// Runs the interactive view.
pub fn run(ctx: &Ctx) -> anyhow::Result<ExitCode> {
    if !ui::interactive() {
        return Err(fail(
            exit::USAGE,
            "the interactive view needs a terminal (try `otpx ls`)",
        ));
    }
    let session = session::open(ctx)?;
    let mut app = App {
        session,
        query: String::new(),
        state: ListState::default(),
        mode: Mode::Normal,
        status: None,
        show_next: false,
        changed: false,
        sync: false,
        read: Vec::new(),
    };
    app.state.select(Some(0));
    let mut terminal = ratatui::init();
    ui::set_fullscreen(true);
    let res = event_loop(ctx, &mut terminal, &mut app);
    ui::set_fullscreen(false);
    ratatui::restore();
    if app.changed {
        session::save(ctx, &mut app.session)?;
    }
    res.map(|()| ExitCode::SUCCESS)
}

fn event_loop(
    ctx: &Ctx,
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
) -> anyhow::Result<()> {
    loop {
        terminal.draw(|f| draw(f, ctx, app))?;
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Ok(());
        }
        if handle(ctx, app, key)? {
            return Ok(());
        }
        if std::mem::take(&mut app.sync) {
            sync_outside(ctx, terminal, app)?;
        }
    }
}

/// Syncs with the terminal back to normal: a sync prints progress, and may ask for the new
/// master password when the key changed on another device.
fn sync_outside(
    ctx: &Ctx,
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut App,
) -> anyhow::Result<()> {
    ui::set_fullscreen(false);
    ratatui::try_restore()?;
    let res = crate::sync::sync_all(ctx, &mut app.session, None);
    crossterm::terminal::enable_raw_mode()?;
    crossterm::execute!(std::io::stdout(), crossterm::terminal::EnterAlternateScreen)?;
    // A new terminal draws everything again (clearing the old one would ask the terminal where
    // its cursor is, which not all answer).
    *terminal = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(std::io::stdout()))?;
    ui::set_fullscreen(true);
    match res {
        Ok(done) => {
            app.changed = false;
            app.flash(format!("Synced with {} remote(s)", done.len()));
        }
        Err(e) => app.flash(format!("Sync failed: {e:#}")),
    }
    Ok(())
}

/// Returns true to quit.
fn handle(ctx: &Ctx, app: &mut App, key: KeyEvent) -> anyhow::Result<bool> {
    // A remote set up in another terminal since: a code asks it, a sync reaches it.
    ctx.reload_config();
    let len = app.visible().len();
    match &mut app.mode {
        Mode::Search => match key.code {
            KeyCode::Esc => {
                app.query.clear();
                app.mode = Mode::Normal;
            }
            KeyCode::Enter => app.mode = Mode::Normal,
            KeyCode::Backspace => {
                app.query.pop();
            }
            KeyCode::Char(c) => {
                app.query.push(c);
                app.state.select(Some(0));
            }
            KeyCode::Down => app.state.select_next(),
            KeyCode::Up => app.state.select_previous(),
            _ => {}
        },
        Mode::Add(buf) => match key.code {
            KeyCode::Esc => app.mode = Mode::Normal,
            KeyCode::Backspace => {
                buf.pop();
            }
            KeyCode::Char(c) => buf.push(c),
            KeyCode::Enter => {
                let text = std::mem::take(buf);
                app.mode = Mode::Normal;
                match otpx_core::formats::import(
                    text.as_bytes(),
                    otpx_core::formats::Format::Uris,
                    None,
                ) {
                    Ok(got) if !got.entries.is_empty() => {
                        let mut lost = String::new();
                        if !got.batches.is_empty() {
                            app.read.extend(&got.batches);
                            for m in missing_codes(&app.read) {
                                let them = if m.codes.len() > 1 { "them" } else { "it" };
                                lost.push_str(&format!("; {m} not read: add {them} too"));
                            }
                        }
                        if !got.skipped.is_empty() {
                            lost.push_str(&format!("; {} could not be read", got.skipped.len()));
                        }
                        app.commit(ctx, |data, device| {
                            let merged = add_all(data, device, got.entries.clone())?;
                            let n = merged.iter().filter(|m| m.how == Added::New).count();
                            Ok(format!("Added {n} account(s){lost}"))
                        });
                    }
                    Ok(_) => app.flash("No otpauth:// URI in that text"),
                    Err(e) => app.flash(format!("Not added: {e}")),
                }
            }
            _ => {}
        },
        Mode::Qr(..) => app.mode = Mode::Normal,
        Mode::ConfirmDelete(id) => {
            let id = id.clone();
            app.mode = Mode::Normal;
            if key.code == KeyCode::Char('y') {
                app.commit(ctx, |data, device| {
                    session::still_there(data, &id)?;
                    let e = data.remove(&id, now_ms(), device).map_err(core_failure)?;
                    Ok(format!(
                        "Deleted {} (undo: otpx backup restore 1 --only {})",
                        e.label(),
                        &id[..8]
                    ))
                });
            } else {
                app.flash("Kept");
            }
        }
        Mode::Normal => match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                if !app.query.is_empty() && key.code == KeyCode::Esc {
                    app.query.clear();
                } else {
                    return Ok(true);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => app.state.select_next(),
            KeyCode::Up | KeyCode::Char('k') => app.state.select_previous(),
            KeyCode::Home | KeyCode::Char('g') => app.state.select_first(),
            KeyCode::End | KeyCode::Char('G') => app.state.select(Some(len.saturating_sub(1))),
            KeyCode::Char('/') => app.mode = Mode::Search,
            KeyCode::Char('a') => app.mode = Mode::Add(String::new()),
            KeyCode::Char('n') => app.show_next = !app.show_next,
            KeyCode::Enter | KeyCode::Char('c') | KeyCode::Char('y') => {
                if let Some(e) = app.selected() {
                    let mut warning = String::new();
                    let code = if e.kind == Kind::Hotp {
                        let taken = session::ask_remotes(ctx, &mut app.session).and_then(|asked| {
                            let code = session::take_hotp(ctx, &mut app.session, &e.id)?;
                            Ok((asked, code))
                        });
                        match taken {
                            Ok((asked, c)) => {
                                // The other devices need the counter now. Leaving tries again
                                // when it does not go.
                                let sent = asked.send(ctx, &mut app.session).is_ok();
                                if let Some(w) = asked.warning() {
                                    warning = format!("; {w}");
                                }
                                app.changed = !sent || !warning.is_empty();
                                c
                            }
                            Err(err) => {
                                app.flash(format!("No code: {err:#}"));
                                return Ok(false);
                            }
                        }
                    } else {
                        e.code_at(now_secs()).code
                    };
                    let secs = u64::from(app.session.vault.data.settings.clipboard_clear_secs);
                    match clipboard::copy(&code, secs) {
                        Ok(()) => app.flash(format!(
                            "Copied {} (cleared in {secs}s){warning}",
                            e.label()
                        )),
                        // The code is spent for an HOTP account: show it.
                        Err(err) => app.flash(format!("{} ({err}){warning}", group_code(&code))),
                    }
                }
            }
            KeyCode::Char('Q') | KeyCode::Char('r') => {
                if let Some(e) = app.selected() {
                    match otpx_core::qr::terminal(&otpx_core::uri::to_uri(&e)) {
                        Ok(q) => app.mode = Mode::Qr(e.label(), q),
                        Err(err) => app.flash(format!("QR: {err}")),
                    }
                }
            }
            KeyCode::Char('f') => {
                if let Some(shown) = app.selected() {
                    app.commit(ctx, |data, device| {
                        let mut e = session::still_there(data, &shown.id)?.clone();
                        e.favorite = !shown.favorite;
                        data.update(e, now_ms(), device).map_err(core_failure)?;
                        Ok(String::new())
                    });
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(e) = app.selected() {
                    app.mode = Mode::ConfirmDelete(e.id.clone());
                }
            }
            KeyCode::Char('s') => {
                if ctx.config().remotes.is_empty() {
                    app.flash("No remote: otpx sync setup …");
                } else {
                    app.sync = true;
                }
            }
            KeyCode::Char('l') => {
                session::forget(ctx)?;
                return Ok(true);
            }
            _ => {}
        },
    }
    let len = app.visible().len();
    if len == 0 {
        app.state.select(None);
    } else if app.state.selected().is_none_or(|i| i >= len) {
        app.state.select(Some(len - 1));
    }
    Ok(false)
}

fn bar(remaining: u32, period: u32, width: usize) -> String {
    if period == 0 {
        return " ".repeat(width);
    }
    let filled = (remaining as usize * width)
        .div_ceil(period as usize)
        .min(width);
    format!("{}{}", "━".repeat(filled), "╌".repeat(width - filled))
}

fn draw(f: &mut Frame<'_>, ctx: &Ctx, app: &mut App) {
    let area = f.area();
    let [head, body, foot] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(2),
    ])
    .areas(area);
    let n = app.session.vault.data.entries.len();
    let cfg = ctx.config();
    let sync = match cfg.remotes.iter().map(|r| r.last_sync).max() {
        None => "not synced: otpx sync setup".to_owned(),
        Some(0) => "never synced".to_owned(),
        Some(t) => format!(
            "synced {} ago",
            crate::human_duration(now_ms().saturating_sub(t) / 1000)
        ),
    };
    let search = match app.mode {
        Mode::Search => Span::styled(format!("  / {}▏", app.query), Style::new().bold()),
        _ if !app.query.is_empty() => Span::raw(format!("  / {}", app.query)),
        _ => Span::raw(""),
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("otpx", Style::new().bold()),
            Span::raw(format!("  {n} account(s) · {sync}")).dim(),
            search,
        ]))
        .block(
            Block::new()
                .borders(Borders::BOTTOM)
                .border_style(Style::new().dim()),
        ),
        head,
    );
    let now = now_secs();
    let entries = app.visible();
    let width = usize::from(body.width);
    let items: Vec<ListItem<'_>> = entries
        .iter()
        .map(|e| {
            let star = if e.favorite { "★ " } else { "  " };
            let (code, remaining, period) = if e.kind == Kind::Hotp {
                ("••• •••".to_owned(), 0, 0)
            } else {
                let c = e.code_at(now);
                (group_code(&c.code), c.remaining, c.period)
            };
            let next = if app.show_next && e.kind != Kind::Hotp {
                format!("  → {}", group_code(&e.next_code_at(now).code))
            } else {
                String::new()
            };
            let label_w = width.saturating_sub(34).max(10);
            let issuer = ui::clean(if e.issuer.is_empty() {
                &e.account
            } else {
                &e.issuer
            })
            .into_owned();
            let account = if e.issuer.is_empty() {
                String::new()
            } else {
                ui::clean(&e.account).into_owned()
            };
            let label: String = format!("{issuer}  {account}")
                .chars()
                .take(label_w)
                .collect();
            let pad = label_w.saturating_sub(label.chars().count());
            let urgent = period > 0 && remaining <= 5;
            let code_style = if urgent {
                Style::new().bold().add_modifier(Modifier::DIM)
            } else {
                Style::new().bold()
            };
            ListItem::new(Line::from(vec![
                Span::raw(star),
                Span::styled(
                    issuer.chars().take(label_w).collect::<String>(),
                    Style::new().bold(),
                ),
                Span::raw(
                    label
                        .chars()
                        .skip(issuer.chars().count().min(label_w))
                        .collect::<String>(),
                )
                .dim(),
                Span::raw(" ".repeat(pad)),
                Span::styled(format!("{code:>9}"), code_style),
                Span::raw("  "),
                Span::raw(if e.kind == Kind::Hotp {
                    "  hotp    ".to_owned()
                } else {
                    format!("{} {remaining:>2}s", bar(remaining, period, 6))
                })
                .dim(),
                Span::raw(next).dim(),
            ]))
        })
        .collect();
    let empty = items.is_empty();
    f.render_stateful_widget(
        List::new(items).highlight_style(Style::new().reversed()),
        body,
        &mut app.state,
    );
    if empty {
        let msg = if n == 0 {
            "No account yet. Press a to paste an otpauth:// URI, or run `otpx import`."
        } else {
            "No account matches."
        };
        f.render_widget(Paragraph::new(msg).dim(), body);
    }
    let keys = match app.mode {
        Mode::Normal => {
            "↑↓ move  ⏎ copy  / search  n next  r QR  a add  f favorite  d delete  s sync  l lock  q quit"
        }
        Mode::Search => "type to filter  ⏎ keep  esc clear",
        Mode::Add(_) => "paste an otpauth:// URI  ⏎ add  esc cancel",
        Mode::Qr(..) => "any key closes",
        Mode::ConfirmDelete(_) => "y delete  any other key keeps it",
    };
    let status = match &app.status {
        Some((m, t)) if t.elapsed() < Duration::from_secs(4) => m.clone(),
        _ => String::new(),
    };
    f.render_widget(
        Paragraph::new(vec![Line::from(status).bold(), Line::from(keys).dim()]),
        foot,
    );
    match &app.mode {
        Mode::Qr(label, q) => {
            let h = u16::try_from(q.lines().count() + 3)
                .unwrap_or(u16::MAX)
                .min(area.height);
            let w = u16::try_from(q.lines().next().map_or(0, |l| l.chars().count()) + 4)
                .unwrap_or(u16::MAX)
                .min(area.width);
            let r = centered(area, w, h);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(q.as_str())
                    .block(Block::bordered().title(format!(" {} ", ui::clean(label)))),
                r,
            );
        }
        Mode::Add(buf) => {
            let r = centered(area, area.width.saturating_sub(4).min(90), 3);
            f.render_widget(Clear, r);
            let shown: String = buf
                .chars()
                .rev()
                .take(usize::from(r.width.saturating_sub(4)))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            f.render_widget(
                Paragraph::new(format!("{shown}▏"))
                    .block(Block::bordered().title(" otpauth:// URI ")),
                r,
            );
        }
        Mode::ConfirmDelete(id) => {
            let label = app
                .session
                .vault
                .data
                .entries
                .iter()
                .find(|e| &e.id == id)
                .map(Entry::label)
                .unwrap_or_default();
            let r = centered(area, area.width.saturating_sub(4).min(70), 3);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(format!("Delete {}? (y/N)", ui::clean(&label)))
                    .block(Block::bordered()),
                r,
            );
        }
        _ => {}
    }
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w.min(area.width),
        height: h.min(area.height),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_is_on_disk_at_once() {
        let t = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(crate::Global {
            json: false,
            config_dir: Some(t.path().join("cfg")),
            data_dir: Some(t.path().join("data")),
            offline: true,
            quiet: true,
        })
        .unwrap();
        let mut vault = otpx_core::vault::Unlocked::create("pw", now_ms(), "d")
            .unwrap()
            .vault;
        for name in ["A", "B"] {
            let entry = Entry::new(name, "me", name.as_bytes().to_vec());
            vault.data.add(entry, now_ms(), "d").unwrap();
        }
        let mut app = App {
            session: Session { vault, how: "test" },
            query: String::new(),
            state: ListState::default().with_selected(Some(1)),
            mode: Mode::Normal,
            status: None,
            show_next: false,
            changed: false,
            sync: false,
            read: Vec::new(),
        };
        session::write_local(&ctx, &mut app.session).unwrap();
        let mut press = |c: char| {
            handle(&ctx, &mut app, KeyEvent::from(KeyCode::Char(c))).unwrap();
            let (file, _) = ctx.store.read().unwrap().unwrap();
            let data = file.unlock_password("pw").unwrap().data;
            let fav = data.entries.iter().any(|e| e.issuer == "B" && e.favorite);
            (data.entries.len(), fav)
        };
        assert_eq!(press('f'), (2, true));
        assert_eq!(press('d'), (2, true));
        // The favorite moved up: the account below it goes.
        assert_eq!(press('y'), (1, true));
    }

    #[test]
    fn a_remote_set_up_in_another_terminal_is_used() {
        let t = tempfile::tempdir().unwrap();
        let ctx = || {
            Ctx::new(crate::Global {
                json: false,
                config_dir: Some(t.path().join("cfg")),
                data_dir: Some(t.path().join("data")),
                offline: false,
                quiet: true,
            })
            .unwrap()
        };
        let (view, other) = (ctx(), ctx());
        let vault = otpx_core::vault::Unlocked::create("pw", now_ms(), "d")
            .unwrap()
            .vault;
        let mut app = App {
            session: Session { vault, how: "test" },
            query: String::new(),
            state: ListState::default(),
            mode: Mode::Normal,
            status: None,
            show_next: false,
            changed: false,
            sync: false,
            read: Vec::new(),
        };
        session::write_local(&view, &mut app.session).unwrap();
        let folder = t.path().join("shared");
        std::fs::create_dir(&folder).unwrap();
        other
            .update_config(|c| {
                c.remotes.push(crate::config::Remote {
                    name: "folder".into(),
                    kind: crate::config::RemoteKind::Folder {
                        path: folder.clone(),
                    },
                    last_sync: 0,
                    seen_key: String::new(),
                    unverified: None,
                });
            })
            .unwrap();
        handle(&view, &mut app, KeyEvent::from(KeyCode::Char('s'))).unwrap();
        assert!(app.sync, "{:?}", app.status);
    }

    #[test]
    fn a_pasted_transfer_code_says_which_ones_are_missing() {
        let t = tempfile::tempdir().unwrap();
        let ctx = Ctx::new(crate::Global {
            json: false,
            config_dir: Some(t.path().join("cfg")),
            data_dir: Some(t.path().join("data")),
            offline: true,
            quiet: true,
        })
        .unwrap();
        let vault = otpx_core::vault::Unlocked::create("pw", now_ms(), "d")
            .unwrap()
            .vault;
        let mut app = App {
            session: Session { vault, how: "test" },
            query: String::new(),
            state: ListState::default(),
            mode: Mode::Normal,
            status: None,
            show_next: false,
            changed: false,
            sync: false,
            read: Vec::new(),
        };
        session::write_local(&ctx, &mut app.session).unwrap();
        let accounts: Vec<Entry> = (0..20u8)
            .map(|i| Entry::new(&format!("Svc{i}"), "me", vec![i; 10]))
            .collect();
        let codes = otpx_core::formats::google::export(&accounts).unwrap();
        let mut paste = |code: &str| {
            app.mode = Mode::Add(code.to_owned());
            handle(&ctx, &mut app, KeyEvent::from(KeyCode::Enter)).unwrap();
            app.status.take().unwrap().0
        };
        for (code, said) in codes.iter().zip([
            "Added 8 account(s); QR codes 2 and 3 of 3 not read: add them too",
            "Added 8 account(s); QR code 3 of 3 not read: add it too",
            "Added 4 account(s)",
        ]) {
            assert_eq!(paste(code), said);
        }
        let with_junk = "otpauth://totp/A:me?secret=JBSWY3DPEHPK3PXP otpauth://totp/B:me?secret=1";
        assert_eq!(paste(with_junk), "Added 1 account(s); 1 could not be read");
    }
}
