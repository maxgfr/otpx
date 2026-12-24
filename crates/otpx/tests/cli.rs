//! End-to-end tests of the `otpx` binary: an isolated HOME, keys in a file, a fast KDF.

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use serde_json::Value;

struct Device {
    dir: PathBuf,
}

const PW: &str = "correct horse battery staple";

impl Device {
    fn new(root: &Path, name: &str) -> Device {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Device { dir }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_otpx"));
        c.env_clear()
            .env("HOME", &self.dir)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("OTPX_CONFIG_DIR", self.dir.join("cfg"))
            .env("OTPX_DATA_DIR", self.dir.join("data"))
            .env("OTPX_KEYCHAIN", "0")
            .env("OTPX_NO_INPUT", "1")
            .env("NO_COLOR", "1");
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.cmd().args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "otpx {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn stdin(&self, args: &[&str], input: &str) -> Output {
        self.cmd().args(args).write_stdin(input).output().unwrap()
    }

    fn init(&self) {
        let out = self.stdin(&["init", "--password-stdin"], &format!("{PW}\n"));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn json(&self, args: &[&str]) -> Vec<Value> {
        let mut a = vec!["--json"];
        a.extend_from_slice(args);
        self.ok(&a)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn labels(&self) -> Vec<String> {
        self.json(&["ls", "--no-codes"])
            .iter()
            .map(|v| v["label"].as_str().unwrap().to_owned())
            .collect()
    }
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

const GH: &str = "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
const AWS: &str = "otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS";
const HOTP: &str =
    "otpauth://hotp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank";
const MAIL: &str = "otpauth://totp/Mail:x?secret=MFRGGZDFMZTWQ2LK&issuer=Mail";

#[test]
fn codes_are_correct_and_errors_have_stable_exit_codes() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    assert_eq!(code(&d.run(&["ls"])), 4, "no vault yet");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&[
        "add",
        "otpauth://hotp/Bank:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0&issuer=Bank",
    ]);
    // RFC 6238 time 59 with the GitHub secret, computed independently.
    let now = d
        .cmd()
        .env("OTPX_NOW", "59")
        .args(["code", "github"])
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&now.stdout).trim(),
        otpx_core::otp::totp(
            &otpx_core::b32::decode("JBSWY3DPEHPK3PXP").unwrap(),
            59,
            30,
            6,
            otpx_core::Algorithm::Sha1
        )
    );
    // HOTP: RFC 4226 vectors, the counter advances on each use.
    assert_eq!(d.ok(&["code", "bank"]).trim(), "755224");
    assert_eq!(d.ok(&["code", "bank"]).trim(), "287082");
    assert_eq!(d.ok(&["code", "bank", "--next"]).trim(), "359152");
    assert_eq!(d.ok(&["code", "bank"]).trim(), "359152");
    assert_eq!(code(&d.run(&["code", "nothing"])), 4);
    d.ok(&[
        "add",
        "otpauth://totp/GitLab:me?secret=MFRGGZDFMZTWQ2LK&issuer=GitLab",
    ]);
    assert_eq!(code(&d.run(&["code", "git"])), 5);
    assert_eq!(code(&d.run(&["add", "otpauth://totp/x?secret=0189"])), 2);
    d.ok(&["lock"]);
    let locked = d.run(&["--json", "code", "github"]);
    assert_eq!(code(&locked), 3);
    let err: Value = serde_json::from_slice(&locked.stdout).unwrap();
    assert_eq!(err["error"]["code"], "locked");
    assert_eq!(
        code(&d.stdin(&["unlock", "--password-stdin"], "wrong\n")),
        6
    );
    assert!(
        d.stdin(
            &["unlock", "--password-stdin", "--ttl", "1m"],
            &format!("{PW}\n")
        )
        .status
        .success()
    );
    let status = d.json(&["status"]);
    assert_eq!(status[0]["unlocked"], true);
    assert_eq!(status[0]["entries"], 3);
}

#[test]
fn vault_file_is_private_and_holds_no_clear_text() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH, "--note", "very secret note"]);
    let vault = d.dir.join("data/vault.otpx");
    let text = std::fs::read_to_string(&vault).unwrap();
    assert!(
        !text.contains("GitHub") && !text.contains("JBSWY3DP") && !text.contains("very secret")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&vault).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(d.dir.join("data"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    // The recovery code opens it.
    let init_json = Device::new(t.path(), "b");
    let out = init_json.stdin(&["--json", "init", "--password-stdin"], &format!("{PW}\n"));
    let rc = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find_map(|v| v["recovery_code"].as_str().map(str::to_owned))
        .unwrap();
    init_json.ok(&["lock"]);
    let file = otpx_core::vault::VaultFile::parse(
        &std::fs::read_to_string(init_json.dir.join("data/vault.otpx")).unwrap(),
    )
    .unwrap();
    assert!(file.unlock_recovery(&rc).is_ok());
}

#[test]
fn folder_sync_merges_concurrent_changes_and_new_devices_join() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    std::fs::create_dir_all(&cloud).unwrap();
    let cloud = cloud.to_str().unwrap();
    let a = Device::new(t.path(), "a");
    let b = Device::new(t.path(), "b");
    a.init();
    a.ok(&["add", GH]);
    a.ok(&["add", AWS]);
    a.ok(&["sync", "setup", "folder", cloud]);
    // A new device fetches the vault, then unlocks with the same password.
    b.ok(&["sync", "setup", "folder", cloud]);
    assert_eq!(code(&b.run(&["ls"])), 3);
    assert!(
        b.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"))
            .status
            .success()
    );
    assert_eq!(b.labels(), vec!["AWS (root)", "GitHub (me)"]);
    // Offline changes on both sides.
    a.ok(&["--offline", "edit", "github", "--note", "from a"]);
    b.ok(&["--offline", "rm", "aws", "--yes"]);
    b.ok(&["--offline", "add", MAIL]);
    a.ok(&["sync"]);
    b.ok(&["sync"]);
    a.ok(&["sync"]);
    for d in [&a, &b] {
        assert_eq!(d.labels(), vec!["GitHub (me)", "Mail (x)"]);
        assert_eq!(d.json(&["show", "github"])[0]["note"], "from a");
    }
    // A password change on one device reaches the other.
    assert!(
        a.stdin(&["passwd", "--password-stdin"], "a brand new passphrase\n")
            .status
            .success()
    );
    // B's cached key is now retired: without a terminal it says so (exit 3) instead of guessing.
    b.ok(&[
        "--offline",
        "add",
        "otpauth://totp/Late:b?secret=GEZDGNBVGY3TQOJQ&issuer=Late",
    ]);
    assert_eq!(code(&b.run(&["sync"])), 3);
    let out = b
        .cmd()
        .env("OTPX_PASSWORD", "a brand new passphrase")
        .args(["sync"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // B's offline change survived the re-key, and A gets it.
    a.ok(&["sync"]);
    assert_eq!(a.labels(), vec!["GitHub (me)", "Late (b)", "Mail (x)"]);
    b.ok(&["lock"]);
    assert_eq!(
        code(&b.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"))),
        6
    );
    assert!(
        b.stdin(&["unlock", "--password-stdin"], "a brand new passphrase\n")
            .status
            .success()
    );
}

#[test]
fn snapshots_bring_deleted_accounts_back_everywhere() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    std::fs::create_dir_all(&cloud).unwrap();
    let a = Device::new(t.path(), "a");
    a.init();
    a.ok(&["add", GH]);
    a.ok(&["add", AWS]);
    a.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    a.ok(&["rm", "aws", "--yes"]);
    assert_eq!(a.labels(), vec!["GitHub (me)"]);
    a.ok(&["backup", "restore", "1", "--only", "aws", "--yes"]);
    assert_eq!(a.labels(), vec!["AWS (root)", "GitHub (me)"]);
    // The restore wins over the deletion on another device too.
    let b = Device::new(t.path(), "b");
    b.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    assert!(
        b.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"))
            .status
            .success()
    );
    assert_eq!(b.labels(), vec!["AWS (root)", "GitHub (me)"]);
}

#[test]
fn imports_exports_and_shares() {
    let t = tempfile::tempdir().unwrap();
    let a = Device::new(t.path(), "a");
    let b = Device::new(t.path(), "b");
    a.init();
    b.init();
    a.ok(&["add", GH]);
    a.ok(&["add", AWS]);
    // Every export format reads back.
    for fmt in ["uris", "aegis", "2fas", "andotp", "bitwarden", "csv"] {
        let p = t.path().join(format!("export.{fmt}"));
        a.ok(&["export", "--format", fmt, "--out", p.to_str().unwrap()]);
        let found = b.json(&["import", "--dry-run", p.to_str().unwrap()]);
        assert_eq!(
            found.iter().filter(|v| v["event"] == "found").count(),
            2,
            "{fmt}"
        );
    }
    // Google transfer and a QR image of it.
    let google = a.ok(&["export", "--format", "google", "--stdout"]);
    assert!(google.starts_with("otpauth-migration://offline?data="));
    let png = t.path().join("qr.png");
    {
        let (w, m) = otpx_core::qr::modules(google.trim()).unwrap();
        let s = 4u32;
        let q = 4u32;
        let size = (w as u32 + 2 * q) * s;
        let img = image_from(size, |x, y| {
            let (mx, my) = (x / s, y / s);
            mx >= q
                && my >= q
                && mx < w as u32 + q
                && my < w as u32 + q
                && m[((my - q) as usize) * w + (mx - q) as usize]
        });
        std::fs::write(&png, img).unwrap();
    }
    b.ok(&["import", png.to_str().unwrap()]);
    assert_eq!(b.labels(), vec!["AWS (root)", "GitHub (me)"]);
    // Encrypted Aegis.
    let enc = t.path().join("enc.json");
    assert!(
        a.stdin(
            &[
                "export",
                "--format",
                "aegis",
                "--encrypt",
                "--password-stdin",
                "--out",
                enc.to_str().unwrap()
            ],
            "aegis pw\n"
        )
        .status
        .success()
    );
    assert_eq!(code(&b.run(&["import", enc.to_str().unwrap()])), 6);
    assert!(
        b.stdin(
            &[
                "import",
                "--password-stdin",
                "--dry-run",
                enc.to_str().unwrap()
            ],
            "aegis pw\n"
        )
        .status
        .success()
    );
    // Share link and share box.
    let c = Device::new(t.path(), "c");
    c.init();
    let link = a.ok(&["share", "link", "github", "--expires", "10m"]);
    c.ok(&["receive", link.trim(), "--yes"]);
    assert_eq!(c.labels(), vec!["GitHub (me)"]);
    let key = c.ok(&["id"]);
    let shared = a.ok(&["share", "box", "aws", "--to", key.trim()]);
    // Not for this vault's key: refused.
    assert!(
        !a.stdin(&["receive", "-", "--yes"], &shared)
            .status
            .success()
    );
    let key_file = t.path().join("c.pub");
    std::fs::write(&key_file, &key).unwrap();
    let shared = a.ok(&["share", "box", "aws", "--to", key_file.to_str().unwrap()]);
    c.stdin(&["receive", "-", "--yes"], &shared);
    assert_eq!(c.labels(), vec!["AWS (root)", "GitHub (me)"]);
    // Expired links refuse to open.
    let old = a
        .cmd()
        .env("OTPX_NOW", "1000")
        .args(["share", "link", "github", "--expires", "1m"])
        .output()
        .unwrap();
    let out = c.run(&[
        "receive",
        String::from_utf8_lossy(&old.stdout).trim(),
        "--yes",
    ]);
    assert_eq!(code(&out), 6);
}

fn image_from(size: u32, dark: impl Fn(u32, u32) -> bool) -> Vec<u8> {
    // A minimal grayscale PNG writer would need zlib; use the `image` crate through otpx-core's
    // re-export-free path: encode via the QR SVG is not an image, so build a BMP by hand.
    let row = (size + 3) & !3;
    let mut bmp = Vec::new();
    let pixels = row * size;
    let offset = 14 + 40 + 256 * 4;
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&(offset + pixels).to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&offset.to_le_bytes());
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&(size as i32).to_le_bytes());
    bmp.extend_from_slice(&(size as i32).to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes());
    bmp.extend_from_slice(&8u16.to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    bmp.extend_from_slice(&pixels.to_le_bytes());
    bmp.extend_from_slice(&[0; 8]);
    bmp.extend_from_slice(&256u32.to_le_bytes());
    bmp.extend_from_slice(&[0; 4]);
    for i in 0..=255u8 {
        bmp.extend_from_slice(&[i, i, i, 0]);
    }
    for y in (0..size).rev() {
        for x in 0..row {
            bmp.push(if x < size && dark(x, y) { 0 } else { 255 });
        }
    }
    bmp
}

/// A fake GitHub Contents API: one file, sha-checked writes, and a forced conflict.
/// The database was made by hand with the table and columns of the app's, not on a phone.
#[test]
fn a_microsoft_authenticator_database_is_read() {
    let t = tempfile::tempdir().unwrap();
    let a = Device::new(t.path(), "a");
    a.init();
    let db = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/PhoneFactor");
    let events = a.json(&["import", db]);
    let done = events.iter().find(|v| v["event"] == "imported").unwrap();
    // The third account is a work account, which has no secret to import.
    assert_eq!(
        (&done["added"], &done["skipped"]),
        (&2.into(), &1.into()),
        "{done}"
    );
    let uris = a.ok(&["export", "--format", "uris", "--stdout"]);
    for (secret, digits) in [
        ("JBSWY3DPEHPK3PXP", "digits=6"),
        ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "digits=8"),
    ] {
        assert!(
            uris.lines()
                .any(|l| l.contains(&format!("secret={secret}&")) && l.contains(digits)),
            "{secret} {digits}: {uris}"
        );
    }
}

#[test]
fn github_remote_with_conflicts() {
    #[derive(Default)]
    struct State {
        content: Option<String>,
        sha: u32,
        conflicts_left: u32,
        puts: u32,
    }
    let state = Arc::new(Mutex::new(State {
        conflicts_left: 1,
        ..Default::default()
    }));
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let st = state.clone();
    std::thread::spawn(move || {
        for mut req in server.incoming_requests() {
            let auth = req
                .headers()
                .iter()
                .any(|h| h.field.equiv("Authorization") && h.value.as_str() == "Bearer test-token");
            if !auth {
                let _ = req.respond(
                    tiny_http::Response::from_string("{\"message\":\"Bad credentials\"}")
                        .with_status_code(401),
                );
                continue;
            }
            let url = req.url().to_owned();
            let mut s = st.lock().unwrap();
            let resp = if url == "/repos/me/vault" {
                tiny_http::Response::from_string("{\"private\":true}")
            } else if url.starts_with("/repos/me/vault/contents/vault.otpx")
                && *req.method() == tiny_http::Method::Get
            {
                match &s.content {
                    Some(c) => tiny_http::Response::from_string(
                        serde_json::json!({ "sha": s.sha.to_string(), "content": otpx_core::crypto::b64(c.as_bytes()) }).to_string(),
                    ),
                    None => tiny_http::Response::from_string("{\"message\":\"Not Found\"}").with_status_code(404),
                }
            } else if url.starts_with("/repos/me/vault/contents/vault.otpx")
                && *req.method() == tiny_http::Method::Put
            {
                let mut body = String::new();
                req.as_reader().read_to_string(&mut body).unwrap();
                let v: Value = serde_json::from_str(&body).unwrap();
                let expected = s.content.as_ref().map(|_| s.sha.to_string());
                s.puts += 1;
                if s.conflicts_left > 0 && expected.is_some() {
                    // Someone else wrote meanwhile: same content, new sha.
                    s.conflicts_left -= 1;
                    s.sha += 1;
                    tiny_http::Response::from_string("{\"message\":\"sha does not match\"}")
                        .with_status_code(409)
                } else if v["sha"].as_str().map(str::to_owned) != expected {
                    tiny_http::Response::from_string("{\"message\":\"sha mismatch\"}")
                        .with_status_code(409)
                } else {
                    let bytes = otpx_core::crypto::unb64(v["content"].as_str().unwrap()).unwrap();
                    s.content = Some(String::from_utf8(bytes).unwrap());
                    s.sha += 1;
                    tiny_http::Response::from_string(
                        serde_json::json!({ "content": { "sha": s.sha.to_string() } }).to_string(),
                    )
                    .with_status_code(200)
                }
            } else {
                tiny_http::Response::from_string("{}").with_status_code(404)
            };
            drop(s);
            let _ = req.respond(resp);
        }
    });
    let api = format!("http://127.0.0.1:{port}");
    let t = tempfile::tempdir().unwrap();
    let a = Device::new(t.path(), "a");
    let b = Device::new(t.path(), "b");
    a.init();
    a.ok(&["add", GH]);
    let setup = |d: &Device, token: &str| {
        d.cmd()
            .env("OTPX_GITHUB_API", &api)
            .args([
                "sync",
                "setup",
                "github",
                "--repo",
                "me/vault",
                "--token-stdin",
            ])
            .write_stdin(format!("{token}\n"))
            .output()
            .unwrap()
    };
    assert_eq!(code(&setup(&a, "bad-token")), 8);
    let out = setup(&a, "test-token");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(state.lock().unwrap().content.is_some());
    let out = setup(&b, "test-token");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        b.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"))
            .status
            .success()
    );
    // A write that hits a conflict retries and lands.
    let out = b
        .cmd()
        .env("OTPX_GITHUB_API", &api)
        .args(["add", AWS])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("sync failed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = a
        .cmd()
        .env("OTPX_GITHUB_API", &api)
        .args(["sync"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(a.labels(), vec!["AWS (root)", "GitHub (me)"]);
    assert!(state.lock().unwrap().puts >= 3);
}

#[test]
fn selftest_and_completions() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    assert!(d.ok(&["selftest"]).contains("selftest ok"));
    assert!(d.ok(&["completions", "zsh"]).contains("otpx"));
    assert!(d.ok(&["--help"]).contains("Exit codes") || d.ok(&["--help"]).contains("otpx"));
}

#[test]
fn restoring_a_snapshot_brings_back_edited_fields() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["add", HOTP]);
    d.ok(&[
        "edit",
        "github",
        "--note",
        "original",
        "--tag",
        "work",
        "--favorite",
    ]);
    d.ok(&[
        "edit",
        "github",
        "--note",
        "",
        "--untag",
        "work",
        "--no-favorite",
    ]);
    d.ok(&["backup", "restore", "1", "--yes"]);
    let e = &d.json(&["show", "github"])[0];
    assert_eq!(
        (&e["note"], &e["tags"], &e["favorite"]),
        (
            &Value::from("original"),
            &serde_json::json!(["work"]),
            &true.into()
        )
    );
    // An HOTP account used and renamed since: its name comes back, its counter stays.
    d.ok(&["edit", "bank", "--account", "bob"]);
    d.ok(&["code", "bank"]);
    d.ok(&["code", "bank"]);
    d.ok(&["backup", "restore", "3", "--yes"]);
    let e = &d.json(&["show", "bank"])[0];
    assert_eq!((&e["account"], &e["counter"]), (&"alice".into(), &2.into()));
}

#[test]
fn a_restore_keeps_an_account_added_after_it_started() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    let snap = t.path().join("snap.otpx");
    d.ok(&["export", "-f", "otpx", "-o", snap.to_str().unwrap()]);
    d.ok(&["add", AWS]);
    // Another otpx has the lock and adds an account, once the restore has read the vault.
    let lock = std::fs::File::options()
        .write(true)
        .open(d.dir.join("data/vault.lock"))
        .unwrap();
    lock.lock().unwrap();
    let restore = waiting(&d, &["backup", "restore", snap.to_str().unwrap(), "--yes"]);
    let path = d.dir.join("data/vault.otpx");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut other = otpx_core::vault::VaultFile::parse(&text)
        .unwrap()
        .unlock_password(PW)
        .unwrap();
    let mail = otpx_core::Entry::new("Mail", "x", b"12345678901234567890".to_vec());
    let now = other.data.max_stamp().t + 1;
    other.data.add(mail, now, "b").unwrap();
    std::fs::write(&path, other.seal().unwrap().to_json()).unwrap();
    drop(lock);
    let out = finish(restore, "");
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    // The one that was there when it started goes, as asked.
    assert_eq!(d.labels(), vec!["GitHub (me)", "Mail (x)"]);
}

#[test]
fn a_snapshot_from_before_a_password_change_names_the_password_it_needs() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["rm", "github", "--yes"]);
    assert!(
        d.stdin(&["passwd", "--password-stdin"], "another password\n")
            .status
            .success()
    );
    let snaps = d.json(&["backup", "ls"]);
    let (n, path) = (
        snaps[1]["n"].to_string(),
        snaps[1]["path"].as_str().unwrap(),
    );
    let out = d.run(&["backup", "restore", &n, "--yes"]);
    assert_eq!(code(&out), 6);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(err.contains(&format!("otpx import {path}")), "{err}");
    assert!(err.contains("the master password you had before"), "{err}");
    assert!(
        err.contains("your current master password does not"),
        "{err}"
    );
    // The recovery code did not change with the password.
    assert!(err.contains("your current recovery code"), "{err}");
    assert_eq!(
        code(&d.stdin(&["import", path, "--password-stdin"], "another password\n")),
        6
    );
    let out = d.stdin(&["import", path, "--password-stdin"], &format!("{PW}\n"));
    assert!(out.status.success());
    assert_eq!(d.labels(), vec!["GitHub (me)"]);
}

#[test]
fn a_snapshot_from_before_a_new_recovery_code_opens_with_the_current_password() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a b");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["rm", "github", "--yes"]);
    d.ok(&["recovery", "--reset"]);
    let snaps = d.json(&["backup", "ls"]);
    let (n, path) = (
        snaps[1]["n"].to_string(),
        snaps[1]["path"].as_str().unwrap(),
    );
    let out = d.run(&["backup", "restore", &n, "--yes"]);
    assert_eq!(code(&out), 6);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("your current master password opens it"),
        "{err}"
    );
    // A path with a space can be pasted into a shell.
    assert!(err.contains(&format!("otpx import '{path}'")), "{err}");
    let out = d.stdin(&["import", path, "--password-stdin"], &format!("{PW}\n"));
    assert!(out.status.success());
    assert_eq!(d.labels(), vec!["GitHub (me)"]);
}

#[test]
fn parallel_commands_do_not_lose_or_repeat_anything() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", HOTP]);
    // Every process gets its own HOTP code (RFC 4226, counters 0 to 5).
    let run_all = |args: Vec<Vec<String>>| -> Vec<String> {
        std::thread::scope(|s| {
            let all: Vec<_> = args
                .into_iter()
                .map(|a| {
                    let d = &d;
                    s.spawn(move || d.ok(&a.iter().map(String::as_str).collect::<Vec<_>>()))
                })
                .collect();
            all.into_iter().map(|h| h.join().unwrap()).collect()
        })
    };
    let mut codes = run_all(vec![vec!["code".into(), "bank".into()]; 6]);
    codes.sort();
    assert_eq!(
        codes.iter().map(|c| c.trim()).collect::<Vec<_>>(),
        ["254676", "287082", "338314", "359152", "755224", "969429"]
    );
    // Every remote set up stays in the config.
    let remotes = (0..6)
        .map(|i| {
            let dir = t.path().join(format!("r{i}"));
            ["sync", "setup", "folder", dir.to_str().unwrap(), "--name"]
                .map(str::to_owned)
                .into_iter()
                .chain([format!("r{i}")])
                .collect()
        })
        .collect();
    run_all(remotes);
    assert_eq!(d.json(&["sync", "ls"]).len(), 6);
}

#[test]
fn changing_the_password_keeps_what_another_process_saved() {
    use std::io::Write;
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_otpx"));
    let mut passwd = c
        .env_clear()
        .env("HOME", &d.dir)
        .env("OTPX_CONFIG_DIR", d.dir.join("cfg"))
        .env("OTPX_DATA_DIR", d.dir.join("data"))
        .env("OTPX_KEYCHAIN", "0")
        .env("OTPX_NO_INPUT", "1")
        .args(["passwd", "--password-stdin"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The vault is open there, waiting for the new password: add an account meanwhile.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    d.ok(&["add", AWS]);
    let mut input = passwd.stdin.take().unwrap();
    input.write_all(b"another long password\n").unwrap();
    drop(input);
    assert!(passwd.wait().unwrap().success());
    let mut labels = d.labels();
    labels.sort();
    assert_eq!(labels, ["AWS (root)", "GitHub (me)"]);
}

#[test]
fn bad_arguments_are_refused_and_reported() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    // A typo must not turn syncing off.
    assert_eq!(code(&d.run(&["config", "auto-sync", "ture"])), 2);
    assert_eq!(d.ok(&["config", "auto-sync"]).trim(), "true");
    d.ok(&["config", "auto-sync", "off"]);
    assert_eq!(d.ok(&["config", "auto-sync"]).trim(), "false");
    let out = d.stdin(
        &["unlock", "--password-stdin", "--ttl", "99999999999999999w"],
        &format!("{PW}\n"),
    );
    assert_eq!(code(&out), 2);
    // --json reports usage errors as events too.
    let out = d.run(&["--json", "code"]);
    assert_eq!(code(&out), 2);
    let err: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err["error"]["code"], "usage");
    assert!(d.ok(&["--json", "--help"]).contains("Usage:"));
}

#[test]
fn google_export_counts_what_it_wrote() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["add", &format!("{AWS}&digits=7")]);
    d.ok(&["add", &format!("{MAIL}&period=60")]);
    let out = d.dir.join("g.txt");
    let events = d.json(&["export", "-f", "google", "-o", out.to_str().unwrap()]);
    assert_eq!(events.last().unwrap()["count"], 1);
}

#[test]
fn an_export_names_the_tags_and_notes_it_drops_before_writing() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH, "--tag", "work", "--note", "ask the admin"]);
    d.ok(&["add", AWS, "--tag", "ops"]);
    d.ok(&["add", MAIL]);
    let export = |fmt: &str, dir: &str| {
        let p = t.path().join(dir).join(fmt);
        let out = d.run(&["export", "-f", fmt, "-o", p.to_str().unwrap()]);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    for (fmt, tags, notes) in [
        ("uris", true, true),
        ("google", true, true),
        ("2fas", true, true),
        ("paper", true, true),
        ("andotp", false, true),
        ("bitwarden", true, false),
        ("aegis", false, false),
        ("csv", false, false),
        ("otpx", false, false),
    ] {
        let err = export(fmt, "");
        assert_eq!(
            err.contains("tags of AWS (root) [ops], GitHub (me) [work]"),
            tags,
            "{fmt}: {err}"
        );
        assert_eq!(err.contains("notes of GitHub (me)"), notes, "{fmt}: {err}");
        assert!(
            !err.contains("ask the admin") && !err.contains("Mail"),
            "{err}"
        );
    }
    // Said before writing: also when the write then fails.
    assert!(export("uris", "missing").contains("tags of AWS"));
    // An account without tags or notes loses nothing.
    let p = t.path().join("mail");
    let out = d.run(&["export", "-f", "uris", "-o", p.to_str().unwrap(), "mail"]);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("warning"));
}

#[test]
fn an_export_to_stdout_is_only_the_export() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH, "--tag", "work"]);
    let out = d.run(&["--json", "export", "-f", "aegis", "--stdout"]);
    serde_json::from_slice::<Value>(&out.stdout).unwrap();
    let out = d.run(&["--json", "export", "-f", "uris", "--stdout"]);
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(stdout.starts_with("otpauth://totp/GitHub"), "{stdout}");
    assert!(stderr.contains("tags of GitHub"), "{stderr}");
    // An error still is an event, as nothing was exported.
    let out = d.run(&["--json", "export", "-f", "uris", "--stdout", "nothing"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"event\":\"error\""));
}

#[test]
fn an_account_left_out_of_a_link_does_not_drive_the_terminal() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let out = d.run(&["add", "otpauth://totp/A\u{1b}]0;x\u{7}:me?secret=0189"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("skipped"), "{err}");
    assert!(!err.contains(['\u{1b}', '\u{7}']), "{err:?}");
}

#[test]
fn missing_google_transfer_codes_are_reported_by_number() {
    let t = tempfile::tempdir().unwrap();
    let a = Device::new(t.path(), "a");
    a.init();
    let accounts: String = (0..20u8)
        .map(|i| {
            let secret = otpx_core::b32::encode(&[i; 10]);
            format!("otpauth://totp/Svc{i:02}:me?secret={secret}\n")
        })
        .collect();
    assert!(a.stdin(&["import", "-"], &accounts).status.success());
    let transfer = || -> Vec<String> {
        a.ok(&["export", "-f", "google", "--stdout"])
            .lines()
            .map(str::to_owned)
            .collect()
    };
    let (one, two) = (transfer(), transfer());
    assert_eq!(one.len(), 3);
    let b = Device::new(t.path(), "b");
    b.init();
    let import = |args: &[&str], text: &str| {
        let out = b.stdin(args, text);
        assert!(out.status.success());
        let events: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (events, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let missing = |events: &[Value], name: &str| {
        events
            .iter()
            .find(|e| e["event"] == name)
            .map(|e| e["missing"].clone())
            .unwrap()
    };
    let (events, err) = import(&["--json", "import", "-"], &one[1]);
    assert!(err.contains("QR codes 1 and 3 of 3"), "{err}");
    assert_eq!(
        missing(&events, "imported"),
        serde_json::json!([{ "codes": [1, 3], "of": 3 }])
    );
    // Codes of two transfers do not complete each other.
    let mixed = format!("{}\n{}\n{}\n", one[0], two[1], two[2]);
    let (events, err) = import(&["--json", "import", "-", "--dry-run"], &mixed);
    assert!(err.contains("QR codes 2 and 3 of 3"), "{err}");
    assert!(err.contains("QR code 1 of 3"), "{err}");
    assert_eq!(events.iter().filter(|e| e["event"] == "warning").count(), 2);
    let (events, err) = import(&["--json", "import", "-"], &one.join("\n"));
    assert!(!err.contains("QR code"), "{err}");
    assert_eq!(missing(&events, "imported"), serde_json::json!([]));
    // `otpx add` takes transfer links too.
    let c = Device::new(t.path(), "c");
    c.init();
    let out = c.stdin(&["add", "-"], &one[2]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("QR codes 1 and 2 of 3"), "{err}");
}

/// An age file asking for scrypt work factor `factor` (its content is noise).
fn age_file(factor: u8) -> Vec<u8> {
    let mut f = format!(
        "age-encryption.org/v1\n-> scrypt {} {factor}\n{}\n--- {}\n",
        "A".repeat(22),
        "A".repeat(43),
        "A".repeat(43),
    )
    .into_bytes();
    f.extend_from_slice(&[7; 64]);
    f
}

#[test]
fn a_costly_age_file_is_not_called_a_wrong_password() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let file = |factor: u8| {
        let p = t.path().join(format!("f{factor}.age"));
        std::fs::write(&p, age_file(factor)).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let import = |args: &[&str]| {
        let out = d.stdin(args, "any password\n");
        (
            code(&out),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (c, err) = import(&["import", "--password-stdin", &file(19)]);
    assert_eq!(c, 2, "{err}");
    assert!(
        err.contains("work factor 19") && err.contains("512 MiB"),
        "{err}"
    );
    assert!(err.contains("--allow-costly"), "{err}");
    assert!(!err.contains("wrong password"), "{err}");
    // Known before the password is asked for.
    let (c, err) = import(&["import", &file(19)]);
    assert_eq!(c, 2, "{err}");
    // On request the password is tried; past the bound it never is.
    let (c, err) = import(&["import", "--password-stdin", "--allow-costly", &file(19)]);
    assert_eq!(c, 6, "{err}");
    for factor in [21, 40, 63] {
        let (c, err) = import(&[
            "import",
            "--password-stdin",
            "--allow-costly",
            &file(factor),
        ]);
        assert_eq!(c, 2, "{err}");
        assert!(err.contains(&format!("work factor {factor}")), "{err}");
        assert!(!err.contains("--allow-costly"), "{err}");
    }
}

/// Needs an X server: `scripts/check.sh` runs the tests under xvfb on Linux.
#[cfg(target_os = "linux")]
#[test]
fn a_copied_code_can_be_pasted_then_goes() {
    use std::io::Write;
    use std::time::Duration;
    let Ok(display) = std::env::var("DISPLAY") else {
        assert!(std::env::var_os("CI").is_none(), "no X server in CI");
        return;
    };
    let copy = |after: &str, text: &str| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_otpx"));
        c.env_clear()
            .env("DISPLAY", &display)
            .env("OTPX_KEYCHAIN", "0");
        if let Some(auth) = std::env::var_os("XAUTHORITY") {
            c.env("XAUTHORITY", auth);
        }
        let t = tempfile::tempdir().unwrap();
        let mut child = c
            .env("HOME", t.path())
            .args(["__clear-clipboard", "--after", after])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(text.as_bytes()).unwrap();
        child
    };
    let becomes = |want: Option<&str>| {
        (0..60).any(|_| {
            std::thread::sleep(Duration::from_millis(100));
            let now = arboard::Clipboard::new().unwrap().get_text().ok();
            now.as_deref() == want
        })
    };
    let mut first = copy("2", "123456");
    assert!(becomes(Some("123456")));
    assert!(becomes(None), "cleared after the delay");
    assert!(first.wait().unwrap().success());
    // Never cleared (delay 0): it stays until something else is copied.
    let mut kept = copy("0", "654321");
    assert!(becomes(Some("654321")));
    std::thread::sleep(Duration::from_millis(500));
    assert!(becomes(Some("654321")));
    let mut next = copy("2", "111111");
    assert!(becomes(Some("111111")));
    assert!(kept.wait().unwrap().success());
    assert!(next.wait().unwrap().success());
}

/// Every name of this device's own files an export could be sent to.
fn own_places(d: &Device, cloud: &Path) -> Vec<PathBuf> {
    let (data, cfg) = (d.dir.join("data"), d.dir.join("cfg"));
    let snapshot = std::fs::read_dir(data.join("backups"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut v = vec![
        data.join("vault.otpx"),
        data.join("../data/vault.otpx"),
        data.join("vault.lock"),
        data.join("VAULT.LOCK"),
        data.join("backups/new.txt"),
        snapshot,
        cfg.join("config.json"),
        cfg.join("config.lock"),
        cfg.join("secrets.json"),
        cloud.join("vault.otpx"),
    ];
    if cfg!(any(target_os = "macos", windows)) {
        v.push(data.join("Vault.OTPX"));
        v.push(data.join("Backups/x"));
        v.push(cfg.join("Config.json"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&data, d.dir.join("link-dir")).unwrap();
        symlink(data.join("vault.otpx"), d.dir.join("link-file")).unwrap();
        v.push(d.dir.join("link-dir/vault.otpx"));
        v.push(d.dir.join("link-file"));
    }
    v
}

#[test]
fn an_export_never_replaces_otpx_own_files() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    let key = d.ok(&["id"]);
    // A file that was not there is not made either.
    let state = || {
        let mut all = Vec::new();
        for dir in [
            d.dir.join("data"),
            d.dir.join("data/backups"),
            d.dir.join("cfg"),
            cloud.clone(),
        ] {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                all.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
        all.sort();
        all
    };
    let places = own_places(&d, &cloud);
    let before = state();
    let refused = |out: Output, p: &str| {
        assert_eq!(
            code(&out),
            2,
            "{p}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("own files"),
            "{p}"
        );
        assert!(state() == before, "{p} changed something");
    };
    for p in &places {
        let p = p.to_str().unwrap();
        for fmt in ["uris", "otpx"] {
            refused(d.run(&["export", "-f", fmt, "-o", p]), p);
        }
        refused(d.run(&["qr", "github", "--svg", p]), p);
        refused(
            d.run(&["share", "box", "github", "--to", key.trim(), "-o", p]),
            p,
        );
    }
    // From inside the directory, and before the vault is even unlocked.
    d.ok(&["lock"]);
    let out = d
        .cmd()
        .current_dir(d.dir.join("data"))
        .args(["export", "-f", "uris", "-o", "vault.otpx"])
        .output()
        .unwrap();
    assert_eq!(code(&out), 2);
    assert!(
        d.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"))
            .status
            .success()
    );
    assert_eq!(d.labels(), vec!["GitHub (me)"]);
    // Next to them is fine.
    let near = d.dir.join("data/export.txt");
    d.ok(&["export", "-f", "uris", "-o", near.to_str().unwrap()]);
    assert!(near.is_file());
}

#[test]
fn an_export_does_not_replace_a_folder_set_up_while_it_waits() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    std::fs::create_dir(&cloud).unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    let remote = cloud.join("vault.otpx");
    let export = waiting(
        &d,
        &[
            "export",
            "-f",
            "aegis",
            "--encrypt",
            "--password-stdin",
            "-o",
            remote.to_str().unwrap(),
        ],
    );
    d.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    let vault = std::fs::read(&remote).unwrap();
    let out = finish(export, "another long password\n");
    assert_eq!(code(&out), 2, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("own files"));
    assert!(std::fs::read(&remote).unwrap() == vault);
    // Nothing of the export stays next to it.
    assert_eq!(std::fs::read_dir(&cloud).unwrap().count(), 1);
}

#[test]
fn a_folder_remote_is_never_the_vault_itself() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    let data = d.dir.join("data");
    let vault = std::fs::read(data.join("vault.otpx")).unwrap();
    for own in [data.clone(), data.join("../data"), data.join("backups/x")] {
        let out = d.run(&["sync", "setup", "folder", own.to_str().unwrap()]);
        assert_eq!(code(&out), 2, "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert!(!data.join("backups/x").exists());
    assert!(d.json(&["sync", "ls"]).is_empty());
    assert_eq!(std::fs::read(data.join("vault.otpx")).unwrap(), vault);
}

#[test]
fn export_options_that_cannot_hold_are_refused_before_anything_is_written() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", GH]);
    d.ok(&["add", AWS]);
    let p = t.path().join("one");
    let o = p.to_str().unwrap();
    d.ok(&["lock"]);
    for args in [
        // The vault is encrypted whole: some accounts of it would be a false promise.
        &["-f", "otpx", "-o", o, "aws"][..],
        &["-f", "nope", "-o", o],
        &["-f", "csv", "--encrypt", "-o", o],
        // It would write the secrets in clear.
        &["-f", "aegis", "--password-stdin", "-o", o],
        &["-f", "csv", "--qr"],
        &["-f", "uris", "--stdout", "-o", o],
        &["-f", "uris"],
    ] {
        let out = d.run(&[&["export"], args].concat());
        assert_eq!(
            code(&out),
            2,
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(!p.exists(), "{args:?}");
    }
    d.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"));
    // The two ways to do it: the whole vault, or some accounts encrypted another way.
    d.ok(&["export", "-f", "otpx", "-o", o]);
    let some = t.path().join("some");
    let out = d.stdin(
        &[
            "export",
            "-f",
            "aegis",
            "--encrypt",
            "--password-stdin",
            "-o",
            some.to_str().unwrap(),
            "aws",
        ],
        "aegis pw\n",
    );
    assert_eq!(code(&out), 0);
    assert!(!std::fs::read_to_string(&some).unwrap().contains("AWS"));
}

#[test]
fn an_export_that_would_be_empty_is_not_written() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let p = t.path().join("out");
    let o = p.to_str().unwrap();
    assert_eq!(code(&d.run(&["export", "-f", "uris", "-o", o])), 4);
    d.ok(&["add", "otpauth://steam/Steam:gamer?secret=JBSWY3DPEHPK3PXP"]);
    let out = d.run(&["export", "-f", "google", "-o", o]);
    assert_eq!(code(&out), 2);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        err.contains("Steam (gamer)") && err.contains("nothing was written"),
        "{err}"
    );
    let out = d.run(&["export", "-f", "google", "--stdout"]);
    assert_eq!((code(&out), out.stdout.len()), (2, 0));
    assert!(!p.exists());
}

/// Starts `otpx init --password-stdin` and leaves it waiting for the password.
fn waiting_init(d: &Device, force: bool) -> std::process::Child {
    let mut args = vec!["init", "--password-stdin"];
    if force {
        args.push("--force");
    }
    waiting(d, &args)
}

/// Starts otpx and gives it the time to get where it waits (for its input, or a lock).
fn waiting(d: &Device, args: &[&str]) -> std::process::Child {
    let child = std::process::Command::new(env!("CARGO_BIN_EXE_otpx"))
        .env_clear()
        .env("HOME", &d.dir)
        .env("OTPX_CONFIG_DIR", d.dir.join("cfg"))
        .env("OTPX_DATA_DIR", d.dir.join("data"))
        .env("OTPX_KEYCHAIN", "0")
        .env("OTPX_NO_INPUT", "1")
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    child
}

fn finish(mut child: std::process::Child, input: &str) -> Output {
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn a_vault_made_while_init_waits_is_not_replaced() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    let first = waiting_init(&d, false);
    d.init();
    d.ok(&["add", GH]);
    let out = finish(first, "another long password\n");
    assert_eq!(code(&out), 2, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    assert_eq!(d.labels(), vec!["GitHub (me)"]);
    // --force still replaces what is there, and keeps it.
    let forced = waiting_init(&d, true);
    d.ok(&["add", AWS]);
    assert_eq!(code(&finish(forced, "another long password\n")), 0);
    assert!(d.labels().is_empty());
    let old = d.json(&["backup", "ls"])[0]["path"]
        .as_str()
        .unwrap()
        .to_owned();
    let out = d.stdin(
        &["--json", "import", &old, "--password-stdin"],
        &format!("{PW}\n"),
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"added\":2"));
}

#[test]
fn a_change_never_lands_on_another_vault() {
    use std::io::Write;
    let t = tempfile::tempdir().unwrap();
    let (d, other) = (Device::new(t.path(), "a"), Device::new(t.path(), "b"));
    d.init();
    d.ok(&["add", GH]);
    other.init();
    other.ok(&["add", AWS]);
    let mut passwd = std::process::Command::new(env!("CARGO_BIN_EXE_otpx"))
        .env_clear()
        .env("HOME", &d.dir)
        .env("OTPX_CONFIG_DIR", d.dir.join("cfg"))
        .env("OTPX_DATA_DIR", d.dir.join("data"))
        .env("OTPX_KEYCHAIN", "0")
        .env("OTPX_NO_INPUT", "1")
        .args(["passwd", "--password-stdin"])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1500));
    // Another vault takes its place meanwhile (`sync setup --replace-local`, `init --force`).
    let theirs = std::fs::read(other.dir.join("data/vault.otpx")).unwrap();
    std::fs::write(d.dir.join("data/vault.otpx"), &theirs).unwrap();
    let mut input = passwd.stdin.take().unwrap();
    input.write_all(b"another long password\n").unwrap();
    drop(input);
    assert_eq!(passwd.wait().unwrap().code(), Some(7));
    assert_eq!(
        std::fs::read(d.dir.join("data/vault.otpx")).unwrap(),
        theirs
    );
}

#[test]
fn used_hotp_codes_stay_used_after_a_deletion_an_import_and_a_restore() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let at7 = HOTP.replace("counter=0", "counter=7");
    d.ok(&["add", &at7]);
    let snap = t.path().join("snap.otpx");
    let snap = snap.to_str().unwrap();
    d.ok(&["export", "-f", "otpx", "-o", snap]);
    let list = t.path().join("list.txt");
    std::fs::write(&list, &at7).unwrap();
    let list = list.to_str().unwrap();
    let mut used = Vec::new();
    let mut take = || {
        let c = d.ok(&["code", "bank"]).trim().to_owned();
        assert!(!used.contains(&c), "{c} given twice, after {used:?}");
        used.push(c);
    };
    // The account gets a new id: the snapshot has another one.
    d.ok(&["rm", "bank", "--yes"]);
    d.ok(&["import", list]);
    take();
    d.ok(&["backup", "restore", snap, "--yes"]);
    take();
    // Deleted and back through each way in, with the counter it had long ago.
    for back in [
        vec!["import", list],
        vec!["add", &at7],
        vec!["backup", "restore", snap, "--only", "bank", "--yes"],
        vec!["backup", "restore", snap, "--yes"],
    ] {
        d.ok(&["rm", "bank", "--yes"]);
        d.ok(&back);
        take();
    }
    // Two entries of the account at once.
    d.ok(&["rm", "bank", "--yes"]);
    d.ok(&["import", list]);
    d.ok(&["edit", "bank", "--issuer", "Twin"]);
    d.ok(&["backup", "restore", snap, "--only", "bank", "--yes"]);
    assert_eq!(d.labels().len(), 2);
    take();
    let twin = || d.ok(&["code", "twin"]).trim().to_owned();
    let (a, b) = (twin(), twin());
    assert!(a != b && !used.contains(&a) && !used.contains(&b));
    // An export has the counter to go on with.
    assert!(
        d.ok(&["export", "-f", "uris", "--stdout"])
            .matches("counter=16")
            .count()
            == 2
    );
}

#[test]
fn a_counter_an_older_version_put_back_is_corrected_on_the_remote() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", HOTP]);
    let used = d.ok(&["code", "bank"]);
    d.ok(&["rm", "bank", "--yes"]);
    d.ok(&["add", HOTP]);
    d.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    // A version without the markers imports the account from its first QR code, and syncs.
    let remote = cloud.join("vault.otpx");
    let text = std::fs::read_to_string(&remote).unwrap();
    let mut old = otpx_core::vault::VaultFile::parse(&text)
        .unwrap()
        .unlock_password(PW)
        .unwrap();
    assert_eq!(old.data.entries[0].counter, 1);
    old.data.entries[0].counter = 0;
    std::fs::write(&remote, old.seal().unwrap().to_json()).unwrap();
    // That device takes the counter back with its next sync.
    let result = || d.json(&["sync"])[0]["result"].as_str().unwrap().to_owned();
    assert_eq!(result(), "pushed");
    assert_eq!(result(), "up to date");
    assert_ne!(d.ok(&["code", "bank"]), used);
}

#[test]
fn adding_an_hotp_account_does_not_show_a_code_that_comes_again() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let out = d.run(&["add", HOTP]);
    assert_eq!(code(&out), 0);
    // As people read it: "755 224".
    let shown = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(shown.contains("Added Bank (alice)"), "{shown}");
    let first = d.ok(&["code", "bank"]);
    assert_eq!(first.trim(), "755224");
    assert!(!shown.replace(' ', "").contains(first.trim()), "{shown}");
}

#[test]
fn two_devices_with_a_remote_do_not_give_the_same_hotp_code() {
    let t = tempfile::tempdir().unwrap();
    let cloud = t.path().join("cloud");
    let (a, b) = (Device::new(t.path(), "a"), Device::new(t.path(), "b"));
    a.init();
    a.ok(&["add", HOTP]);
    for d in [&a, &b] {
        d.ok(&["sync", "setup", "folder", cloud.to_str().unwrap()]);
    }
    b.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"));
    assert_eq!(a.ok(&["code", "bank"]).trim(), "755224");
    assert_eq!(b.ok(&["code", "bank", "--next"]).trim(), "287082");
    assert_eq!(b.ok(&["code", "bank"]).trim(), "287082");
    assert_eq!(a.ok(&["code", "bank"]).trim(), "359152");
}

#[test]
fn an_hotp_code_does_not_wait_long_for_a_remote() {
    let s = GistScene::new();
    // It takes the connection and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api = format!("http://{}", silent.local_addr().unwrap());
    let take = |args: &[&str]| {
        s.a.cmd()
            .env("OTPX_GITHUB_API", &api)
            .args(args)
            .output()
            .unwrap()
    };
    let start = std::time::Instant::now();
    let out = take(&["code", "bank"]);
    let waited = start.elapsed();
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(waited < std::time::Duration::from_secs(20), "{waited:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "755224");
    assert!(String::from_utf8_lossy(&out.stderr).contains("another device may have used"));
    // Asked not to use the network, it says nothing.
    let out = take(&["--offline", "code", "bank"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "287082");
    assert!(!String::from_utf8_lossy(&out.stderr).contains("another device"));
}

#[test]
fn an_import_ahead_of_the_vault_moves_the_counter_on() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    d.ok(&["add", HOTP]);
    let ahead = t.path().join("phone.txt");
    std::fs::write(&ahead, HOTP.replace("counter=0", "counter=4")).unwrap();
    let out = d.run(&["import", ahead.to_str().unwrap()]);
    assert_eq!(code(&out), 0);
    assert!(String::from_utf8_lossy(&out.stderr).contains("counter 4"));
    assert_eq!(d.json(&["show", "bank"])[0]["counter"], 4);
    assert_eq!(d.labels().len(), 1);
}

#[test]
fn input_no_format_reads_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let d = Device::new(t.path(), "a");
    d.init();
    let good = t.path().join("good.txt");
    std::fs::write(&good, GH).unwrap();
    let good = good.to_str().unwrap();
    for (name, junk) in [
        ("text", "junk"),
        ("empty", ""),
        ("json", "{\"a\":1}"),
        ("csv", "name,secret\nA,!!!\n"),
        ("uri", "otpauth://totp/x?secret=!!!"),
        ("services", "{\"services\":7}"),
    ] {
        for extra in [&[][..], &["--dry-run"][..]] {
            let args = [&["--json", "import", "-", good][..], extra].concat();
            let out = d.stdin(&args, junk);
            assert_eq!(code(&out), 2, "{name} {extra:?}");
            let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
            assert!(stdout.contains("\"code\":\"usage\""), "{name}: {stdout}");
        }
        // Nor anything of the other file.
        assert!(d.labels().is_empty(), "{name}");
    }
    // An empty backup of a known app is not junk, and one bad line does not stop the others.
    assert_eq!(code(&d.stdin(&["import", "-"], "{\"services\":[]}")), 0);
    let csv = "issuer,account,secret,type,counter\nA,a,JBSWY3DPEHPK3PXP,htop,11\nB,b,GEZDGNBVGY3TQOJQ,totp,\n";
    let out = d.stdin(&["--json", "import", "-"], csv);
    assert_eq!(code(&out), 0);
    let last = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap()
        .to_owned();
    let v: Value = serde_json::from_str(&last).unwrap();
    assert_eq!((&v["added"], &v["skipped"]), (&1.into(), &1.into()));
    assert!(String::from_utf8_lossy(&out.stderr).contains("htop"));
    assert_eq!(d.labels(), vec!["B (b)"]);
}

/// A fake Gists API: unconditional writes, revisions, and writes of others at chosen moments.
#[derive(Default)]
struct GistState {
    /// Content of the vault file at each revision, oldest first (version = index).
    revisions: Vec<Option<String>>,
    /// Contents other devices write between the check of a push and its PATCH, one per PATCH.
    before_patch: Vec<String>,
    /// Written right after a PATCH, before its answer.
    after_patch: Vec<String>,
    /// Answer 500 to this many reads of an old revision.
    broken: u32,
    /// Say `truncated`, with a raw link that does not work.
    truncated: bool,
    /// Do not list the last revision in this many reads.
    lag: u32,
    /// Answer 403 to writes: the token can only read.
    read_only: bool,
    patches: u32,
    /// Done while a read of the gist waits for its answer.
    during_read: Option<Box<dyn FnOnce() + Send>>,
}

impl GistState {
    fn answer(&self, at: usize, raw: bool) -> String {
        let history: Vec<Value> = (0..=at)
            .rev()
            .take(30)
            .map(|i| serde_json::json!({ "version": format!("v{i}") }))
            .collect();
        let mut files = serde_json::json!({ "vault.otpx.README": { "content": "x" } });
        if let Some(c) = &self.revisions[at] {
            files["vault.otpx"] = if raw {
                serde_json::json!({ "truncated": true, "content": &c[..10], "raw_url": "http://127.0.0.1:1/raw" })
            } else {
                serde_json::json!({ "content": c })
            };
        }
        serde_json::json!({ "history": history, "files": files }).to_string()
    }
}

fn gist_server(state: &Arc<Mutex<GistState>>) -> String {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let port = server.server_addr().to_ip().unwrap().port();
    let st = state.clone();
    std::thread::spawn(move || {
        use tiny_http::{Method, Response};
        for mut req in server.incoming_requests() {
            let url = req.url().to_owned();
            let mut s = st.lock().unwrap();
            let last = s.revisions.len() - 1;
            let patch = *req.method() == Method::Patch;
            let resp = if patch && (s.read_only || url != "/gists/g") {
                Response::from_string("{}").with_status_code(403)
            } else if url == "/gists/h" {
                // Another gist, without a vault, that nobody here can write.
                Response::from_string(s.answer(0, false))
            } else if patch {
                let mut body = String::new();
                req.as_reader().read_to_string(&mut body).unwrap();
                let v: Value = serde_json::from_str(&body).unwrap();
                let content = v["files"]["vault.otpx"]["content"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                s.patches += 1;
                if let Some(other) = s.before_patch.pop() {
                    s.revisions.push(Some(other));
                }
                s.revisions.push(Some(content));
                if let Some(other) = s.after_patch.pop() {
                    s.revisions.push(Some(other));
                }
                Response::from_string(s.answer(s.revisions.len() - 1, false))
            } else if url == "/gists/g" {
                if let Some(meanwhile) = s.during_read.take() {
                    meanwhile();
                }
                let hidden = usize::from(s.lag > 0 && s.patches > 0);
                s.lag = s.lag.saturating_sub(u32::try_from(hidden).unwrap());
                Response::from_string(s.answer(last - hidden, false))
            } else if let Some(v) = url.strip_prefix("/gists/g/v") {
                if s.broken > 0 {
                    s.broken -= 1;
                    Response::from_string("{}").with_status_code(500)
                } else {
                    let raw = s.truncated;
                    Response::from_string(s.answer(v.parse().unwrap(), raw))
                }
            } else {
                Response::from_string("{}").with_status_code(404)
            };
            drop(s);
            let _ = req.respond(resp);
        }
    });
    format!("http://127.0.0.1:{port}")
}

/// Device `a` synced with a gist, and copies of the vault as two other devices would write it:
/// `AWS` added in one, `Mail` in the other.
struct GistScene {
    _t: tempfile::TempDir,
    a: Device,
    state: Arc<Mutex<GistState>>,
    api: String,
    aws: String,
    mail: String,
}

impl GistScene {
    fn new() -> GistScene {
        let t = tempfile::tempdir().unwrap();
        let a = Device::new(t.path(), "a");
        a.init();
        a.ok(&["add", HOTP]);
        let vault = |d: &Device| std::fs::read_to_string(d.dir.join("data/vault.otpx")).unwrap();
        let copy = |name: &str, uri: &str| {
            let d = Device::new(t.path(), name);
            std::fs::create_dir_all(d.dir.join("data")).unwrap();
            let p = d.dir.join("data/vault.otpx");
            std::fs::copy(a.dir.join("data/vault.otpx"), &p).unwrap();
            d.stdin(&["unlock", "--password-stdin"], &format!("{PW}\n"));
            d.ok(&["add", uri]);
            vault(&d)
        };
        let (aws, mail) = (copy("b", AWS), copy("c", MAIL));
        let state = Arc::new(Mutex::new(GistState {
            revisions: vec![None],
            ..Default::default()
        }));
        let api = gist_server(&state);
        let scene = GistScene {
            _t: t,
            a,
            state,
            api,
            aws,
            mail,
        };
        let out = scene
            .cmd(&["sync", "setup", "gist", "--id", "g", "--token-stdin"])
            .write_stdin("tok\n")
            .output()
            .unwrap();
        assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
        scene
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = self.a.cmd();
        c.env("OTPX_GITHUB_API", &self.api).args(args);
        c
    }

    fn sync(&self) -> Output {
        self.cmd(&["--json", "sync"]).output().unwrap()
    }

    /// The accounts in the gist now.
    fn remote(&self) -> Vec<String> {
        let text = self
            .state
            .lock()
            .unwrap()
            .revisions
            .last()
            .unwrap()
            .clone()
            .unwrap();
        let file = otpx_core::vault::VaultFile::parse(&text).unwrap();
        let mut v: Vec<String> = file
            .unlock_password(PW)
            .unwrap()
            .data
            .entries
            .iter()
            .map(|e| e.issuer.clone())
            .collect();
        v.sort();
        v
    }

    fn set(&self, f: impl FnOnce(&mut GistState)) {
        f(&mut self.state.lock().unwrap());
    }

    /// `otpx sync setup gist --id <id>`, with more arguments.
    fn setup(&self, id: &str, token: &str, more: &[&str]) -> Output {
        let mut args = vec!["sync", "setup", "gist", "--id", id, "--token-stdin"];
        args.extend_from_slice(more);
        self.cmd(&args)
            .write_stdin(format!("{token}\n"))
            .output()
            .unwrap()
    }

    /// The remotes and their tokens, without what each sync records.
    fn configured(&self) -> (Value, Value) {
        let read = |f: &str| -> Value {
            let p = self.a.dir.join("cfg").join(f);
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
        };
        let mut remotes = read("config.json")["remotes"].clone();
        for r in remotes.as_array_mut().unwrap() {
            r.as_object_mut()
                .unwrap()
                .retain(|k, _| k != "last_sync" && k != "seen_key");
        }
        let mut secrets = read("secrets.json");
        secrets
            .as_object_mut()
            .unwrap()
            .retain(|k, _| k.starts_with("remote:"));
        (remotes, secrets)
    }
}

const ALL: [&str; 4] = ["AWS", "Bank", "GitHub", "Mail"];

#[test]
fn a_gist_write_that_replaced_another_one_loses_nothing() {
    // Another device wrote before (AWS), a third one (Mail) right before the PATCH.
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.revisions.push(Some(s.aws.clone()));
        g.before_patch.push(s.mail.clone());
    });
    let out = s.sync();
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("merged"));
    assert_eq!(s.remote(), ALL);
    assert_eq!(s.a.labels().len(), 4);

    // Both at once, one before and one after the write.
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.before_patch.push(s.mail.clone());
        g.after_patch.push(s.aws.clone());
    });
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ALL);

    // Again and again.
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| g.before_patch = vec![s.aws.clone(), s.mail.clone()]);
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ALL);

    // The first write of a new gist.
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.revisions = vec![None];
        g.before_patch.push(s.mail.clone());
    });
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank", "GitHub", "Mail"]);

    // A gist whose old vault, another one, was taken away.
    let s = GistScene::new();
    let other = Device::new(s._t.path(), "other");
    other.init();
    let theirs = std::fs::read_to_string(other.dir.join("data/vault.otpx")).unwrap();
    s.set(|g| g.revisions = vec![Some(theirs), None]);
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank"]);
}

#[test]
fn a_gist_that_cannot_show_what_was_replaced_is_a_failure_until_it_does() {
    for truncated in [false, true] {
        let s = GistScene::new();
        s.a.ok(&["--offline", "add", GH]);
        s.set(|g| {
            g.revisions.push(Some(s.aws.clone()));
            g.before_patch.push(s.mail.clone());
            g.truncated = truncated;
            g.broken = if truncated { 0 } else { 2 };
        });
        let out = s.sync();
        assert_eq!(code(&out), 8, "{}", String::from_utf8_lossy(&out.stdout));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("synced"));
        // What came before the failure is kept, and the next syncs still look.
        assert!(s.a.labels().contains(&"AWS (root)".to_owned()));
        assert_eq!(code(&s.sync()), 8);
        s.set(|g| g.truncated = false);
        assert_eq!(code(&s.sync()), 0);
        assert_eq!(s.remote(), ALL);
        let patches = s.state.lock().unwrap().patches;
        let out = s.sync();
        assert!(String::from_utf8_lossy(&out.stdout).contains("up to date"));
        assert_eq!(s.state.lock().unwrap().patches, patches);
    }
}

#[test]
fn a_gist_slow_to_list_a_write_is_read_again() {
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.patches = 0;
        g.lag = 2;
        g.before_patch.push(s.mail.clone());
    });
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank", "GitHub", "Mail"]);
    // It never shows it: not a success.
    let s = GistScene::new();
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.patches = 0;
        g.lag = 100;
    });
    let out = s.sync();
    assert_eq!(code(&out), 7, "{}", String::from_utf8_lossy(&out.stdout));
    s.set(|g| g.lag = 0);
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank", "GitHub"]);
}

#[test]
fn a_gist_set_up_again_still_looks_at_what_its_last_write_replaced() {
    // The same command again, then a device link that names the same gist.
    for link in [false, true] {
        let s = GistScene::new();
        s.a.ok(&["--offline", "add", GH]);
        s.set(|g| {
            g.before_patch.push(s.mail.clone());
            g.broken = 1;
        });
        assert_eq!(code(&s.setup("g", "tok", &[])), 8);
        let again = if link {
            let made = s.a.stdin(&["link", "--passphrase-stdin"], "a passphrase\n");
            let link = String::from_utf8(made.stdout).unwrap();
            s.cmd(&["receive", link.trim(), "--yes", "--passphrase-stdin"])
                .write_stdin("a passphrase\n")
                .output()
                .unwrap()
        } else {
            s.setup("g", "tok", &[])
        };
        assert_eq!(
            code(&again),
            0,
            "{}",
            String::from_utf8_lossy(&again.stderr)
        );
        assert_eq!(s.remote(), ["Bank", "GitHub", "Mail"]);
        assert_eq!(s.a.labels().len(), 3);
    }
}

#[test]
fn a_setup_the_remote_refuses_leaves_the_working_one() {
    let s = GistScene::new();
    let before = s.configured();
    s.a.ok(&["--offline", "add", GH]);
    // Another gist under the name of this one.
    let out = s.setup("h", "read-only", &[]);
    assert_eq!(code(&out), 7, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(s.configured(), before);
    // Under its own name: it cannot be written, so it is not a remote.
    let out = s.setup("h", "read-only", &["--name", "other"]);
    assert_eq!(code(&out), 8, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(s.configured(), before);
    // The same gist with a token that only reads.
    s.set(|g| g.read_only = true);
    let out = s.setup("g", "read-only", &[]);
    assert_eq!(code(&out), 8, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(s.configured(), before);
    s.set(|g| g.read_only = false);
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank", "GitHub"]);
    // A new token that writes takes the place of the old one.
    assert_eq!(code(&s.setup("g", "new", &[])), 0);
    assert_eq!(s.configured().0, before.0);
    assert_ne!(s.configured().1, before.1);
}

#[test]
fn a_gist_setup_that_could_not_check_its_write_is_kept() {
    let s = GistScene::new();
    s.a.ok(&["sync", "remove", "gist"]);
    s.a.ok(&["--offline", "add", GH]);
    s.set(|g| {
        g.before_patch.push(s.mail.clone());
        g.broken = 1;
    });
    let setup = || {
        s.cmd(&["sync", "setup", "gist", "--id", "g", "--token-stdin"])
            .write_stdin("tok\n")
            .output()
            .unwrap()
    };
    assert_eq!(code(&setup()), 8);
    assert_eq!(code(&s.sync()), 0);
    assert_eq!(s.remote(), ["Bank", "GitHub", "Mail"]);
}

#[test]
fn an_account_added_while_a_sync_takes_a_new_key_is_kept() {
    let s = GistScene::new();
    // Another device changed the password and sent the vault.
    let b = Device::new(s._t.path(), "b");
    let out = b.stdin(&["passwd", "--password-stdin"], "another long password\n");
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let theirs = std::fs::read_to_string(b.dir.join("data/vault.otpx")).unwrap();
    let here = Device {
        dir: s.a.dir.clone(),
    };
    s.set(|g| {
        g.revisions.push(Some(theirs));
        // Another terminal, while this sync talks to the gist.
        g.during_read = Some(Box::new(move || {
            here.ok(&["--offline", "add", GH]);
        }));
    });
    let out = s
        .cmd(&["--json", "sync"])
        .env("OTPX_PASSWORD", "another long password")
        .output()
        .unwrap();
    assert_eq!(code(&out), 0, "{}", String::from_utf8_lossy(&out.stderr));
    let mut labels = s.a.labels();
    labels.sort();
    assert_eq!(labels, ["AWS (root)", "Bank (alice)", "GitHub (me)"]);
}
