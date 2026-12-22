//! Copying codes, cleared after a delay.
//!
//! A detached `otpx __clear-clipboard` process takes the text on stdin, puts it on the
//! clipboard, waits, and clears it if it is still the same text. On Linux the clipboard
//! belongs to the process that set it, so that process must outlive the command anyway.
//!
//! What is copied is marked as a secret, so that clipboard histories leave it out:
//! - macOS: `org.nspasteboard.ConcealedType` and `TransientType` (the convention clipboard
//!   managers follow), and this Mac only, so Universal Clipboard does not send it to other
//!   devices;
//! - Linux: `x-kde-passwordManagerHint` (Klipper and the managers that follow it);
//! - Windows: `ExcludeClipboardContentFromMonitorProcessing` (history and cloud clipboard).

use std::io::{Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use crate::{exit, fail};

/// Arguments of the hidden helper.
#[derive(Debug, clap::Args)]
pub struct ClearArgs {
    /// Seconds before clearing.
    #[arg(long, default_value_t = 20)]
    after: u64,
}

/// Copies `text`, cleared after `secs` seconds (0: never cleared).
pub fn copy(text: &str, secs: u64) -> anyhow::Result<()> {
    let mut helper = Command::new(std::env::current_exe()?);
    helper.args(["__clear-clipboard", "--after", &secs.to_string()]);
    hand_over(helper, text)
}

/// Starts the helper, gives it `text` and waits for the copy itself.
fn hand_over(mut helper: Command, text: &str) -> anyhow::Result<()> {
    let mut child = helper
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            fail(
                exit::ERROR,
                format!("cannot start the clipboard helper: {e}"),
            )
        })?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| fail(exit::ERROR, "clipboard helper has no stdin"))?;
    // A helper that already failed closed the pipe: its status, below, says so.
    let _ = stdin.write_all(text.as_bytes());
    drop(stdin);
    // It outlives this command to clear the clipboard; when it cannot copy (no graphical
    // session), it ends at once with an error.
    for _ in 0..15 {
        std::thread::sleep(Duration::from_millis(10));
        match child.try_wait()? {
            Some(status) if status.success() => return Ok(()),
            Some(_) => {
                return Err(fail(
                    exit::ERROR,
                    "nothing was copied: no clipboard here (no graphical session?)",
                ));
            }
            None => {}
        }
    }
    Ok(())
}

/// The helper: copy stdin, wait, clear if unchanged.
pub fn clear(args: ClearArgs) -> anyhow::Result<ExitCode> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    arboard::Clipboard::new()
        .and_then(|cb| hold(cb, &text, Duration::from_secs(args.after)))
        .map_err(|e| fail(exit::ERROR, format!("clipboard: {e}")))?;
    Ok(ExitCode::SUCCESS)
}

/// Serves the clipboard for `secs`, then lets go of it; without a delay, until something else is
/// copied (no clipboard manager keeps a secret for a process that is gone).
#[cfg(all(unix, not(target_os = "macos")))]
fn hold(mut cb: arboard::Clipboard, text: &str, delay: Duration) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    let set = cb.set().exclude_from_history();
    if delay.is_zero() {
        set.wait().text(text)
    } else {
        set.wait_until(Instant::now() + delay).text(text)
    }
}

/// Puts `text` on the clipboard, then clears it after `delay` (zero: never) if it is still there.
#[cfg(not(all(unix, not(target_os = "macos"))))]
fn hold(mut cb: arboard::Clipboard, text: &str, delay: Duration) -> Result<(), arboard::Error> {
    let since = Instant::now();
    #[cfg(target_os = "macos")]
    if !write_secret(&objc2_app_kit::NSPasteboard::generalPasteboard(), text) {
        return Err(arboard::Error::ClipboardOccupied);
    }
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        cb.set().exclude_from_monitoring().text(text)?;
    }
    if delay.is_zero() {
        return Ok(());
    }
    std::thread::sleep(delay.saturating_sub(since.elapsed()));
    if cb.get_text().is_ok_and(|now| now == text) {
        let _ = cb.clear();
    }
    Ok(())
}

/// Writes `text` for this Mac only, marked as a secret (`arboard` has neither the host-only
/// option nor the transient type).
#[cfg(target_os = "macos")]
fn write_secret(pasteboard: &objc2_app_kit::NSPasteboard, text: &str) -> bool {
    use objc2_app_kit::NSPasteboardContentsOptions;
    use objc2_foundation::{NSString, ns_string};
    pasteboard.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
    let written = pasteboard.setString_forType(
        &NSString::from_str(text),
        ns_string!("public.utf8-plain-text"),
    );
    for mark in [
        ns_string!("org.nspasteboard.ConcealedType"),
        ns_string!("org.nspasteboard.TransientType"),
    ] {
        pasteboard.setString_forType(ns_string!(""), mark);
    }
    written
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_failed_copy_is_reported() {
        assert!(hand_over(Command::new("false"), "123456").is_err());
        assert!(hand_over(Command::new("true"), "123456").is_ok());
        let mut waiting = Command::new("sleep");
        waiting.arg("1");
        assert!(hand_over(waiting, "123456").is_ok());
    }

    // On a pasteboard of its own: the user's clipboard is left alone.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_copy_is_marked_as_a_secret_and_still_pastes() {
        use objc2_foundation::NSString;
        let pasteboard = objc2_app_kit::NSPasteboard::pasteboardWithUniqueName();
        assert!(write_secret(&pasteboard, "123456"));
        let types: Vec<String> = pasteboard
            .types()
            .unwrap()
            .iter()
            .map(|t| t.to_string())
            .collect();
        for mark in [
            "org.nspasteboard.ConcealedType",
            "org.nspasteboard.TransientType",
        ] {
            assert!(types.iter().any(|t| t == mark), "{types:?}");
        }
        let pasted = pasteboard.stringForType(&NSString::from_str("public.utf8-plain-text"));
        assert_eq!(pasted.unwrap().to_string(), "123456");
    }
}
