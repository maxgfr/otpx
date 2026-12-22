//! Copying codes, cleared after a delay.
//!
//! A detached `otpx __clear-clipboard` process takes the text on stdin, puts it on the
//! clipboard, waits, and clears it if it is still the same text. On Linux the clipboard
//! belongs to the process that set it, so that process must outlive the command anyway.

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
    let mut cb =
        arboard::Clipboard::new().map_err(|e| fail(exit::ERROR, format!("clipboard: {e}")))?;
    let deadline = Instant::now() + Duration::from_secs(args.after);
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use arboard::SetExtLinux;
        if args.after > 0 {
            // Serves the clipboard until the deadline, then lets go of it.
            cb.set()
                .wait_until(deadline)
                .text(text)
                .map_err(|e| fail(exit::ERROR, format!("clipboard: {e}")))?;
            return Ok(ExitCode::SUCCESS);
        }
    }
    cb.set_text(text.clone())
        .map_err(|e| fail(exit::ERROR, format!("clipboard: {e}")))?;
    if args.after == 0 {
        return Ok(ExitCode::SUCCESS);
    }
    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
    if cb.get_text().is_ok_and(|now| now == text) {
        let _ = cb.clear();
    }
    Ok(ExitCode::SUCCESS)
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
}
