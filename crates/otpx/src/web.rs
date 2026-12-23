//! `otpx web`: the web app served from this machine.
//!
//! Its origin (`http://127.0.0.1:<port>`) is its own, unlike the GitHub Pages copy which
//! shares `maxgfr.github.io` with other sites. With a token made for this run in the URL
//! fragment, the page also reads and writes the local vault file through `/api/vault`
//! (encrypted blobs only: the page decrypts with your password, like everywhere else).
//!
//! Every local user can read the arguments of a process, so the browser is not started with
//! that URL but with a private file that redirects to it ([`Redirect`]).

use std::borrow::Cow;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tiny_http::{Header, Method, Response, Server};

use crate::sync::Version;
use crate::{Ctx, exit, fail, now_ms};

#[cfg(feature = "embed-web")]
#[derive(rust_embed::RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

/// Where the files come from.
pub enum Source {
    /// Embedded at build time.
    Embedded,
    /// A directory (development).
    Dir(PathBuf),
}

impl Source {
    /// The embedded build if any, else `web/dist` next to the sources.
    pub fn pick(dir: Option<PathBuf>) -> anyhow::Result<Source> {
        if let Some(d) = dir {
            return Ok(Source::Dir(d));
        }
        if cfg!(feature = "embed-web") {
            return Ok(Source::Embedded);
        }
        let dev = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
        if dev.join("index.html").is_file() {
            return Ok(Source::Dir(dev));
        }
        Err(fail(
            exit::NOT_FOUND,
            "this otpx build has no web app inside: use https://maxgfr.github.io/otpx/, or build it (scripts/build-web.sh) and pass --dir web/dist",
        ))
    }

    fn get(&self, path: &str) -> Option<Cow<'static, [u8]>> {
        match self {
            #[cfg(feature = "embed-web")]
            Source::Embedded => Assets::get(path).map(|f| f.data),
            #[cfg(not(feature = "embed-web"))]
            Source::Embedded => None,
            Source::Dir(d) => {
                let p = d.join(path);
                // No escaping the directory.
                let canon = p.canonicalize().ok()?;
                if !canon.starts_with(d.canonicalize().ok()?) {
                    return None;
                }
                std::fs::read(canon).ok().map(Cow::Owned)
            }
        }
    }
}

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" | "webmanifest" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn header(k: &str, v: &str) -> Header {
    Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("valid header")
}

fn secured<R: std::io::Read>(mut r: Response<R>) -> Response<R> {
    for (k, v) in [
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cross-Origin-Opener-Policy", "same-origin"),
        ("Cross-Origin-Resource-Policy", "same-origin"),
        ("X-Frame-Options", "DENY"),
        ("Cache-Control", "no-store"),
        (
            "Permissions-Policy",
            "camera=(self), microphone=(), geolocation=()",
        ),
        (
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' https://api.github.com https://gist.githubusercontent.com; img-src 'self' data: blob:; media-src 'self' blob: mediastream:; style-src 'self'; font-src 'self'; manifest-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types otpx-sw",
        ),
    ] {
        r.add_header(header(k, v));
    }
    r
}

fn version_of(text: &str) -> Version {
    data_encoding::HEXLOWER.encode(&otpx_core::crypto::sha256(text.as_bytes())[..16])
}

/// Serves until Ctrl-C.
pub fn serve(ctx: &Ctx, source: Source, port: u16, open_browser: bool) -> anyhow::Result<()> {
    let server = Server::http(("127.0.0.1", port)).map_err(|e| {
        fail(
            exit::ERROR,
            format!("cannot listen on 127.0.0.1:{port}: {e} (try --port)"),
        )
    })?;
    // Detached: some launchers only return when the browser quits.
    let open: Opener = &|target| open::that_detached(target);
    run(ctx, &source, &server, open_browser.then_some(open))
}

/// Opens what it is given in the browser.
type Opener<'a> = &'a dyn Fn(&OsStr) -> std::io::Result<()>;

/// A page only this user can read, which sends the browser to the URL holding the token.
/// Removed when the web app used the token, or after [`Redirect::LIFETIME`].
struct Redirect {
    page: PathBuf,
    url: String,
    since: Instant,
    hinted: bool,
}

impl Redirect {
    /// A browser that shows the app does it well before this.
    const HINT_AFTER: Duration = Duration::from_secs(10);
    const LIFETIME: Duration = Duration::from_secs(60);

    fn write(ctx: &Ctx, port: u16, url: &str) -> anyhow::Result<Redirect> {
        // The port is this process's alone: a page left there by a killed one is replaced.
        let page = std::path::absolute(ctx.store.dir.join(format!("web-{port}.html")))?;
        let html = format!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"referrer\" content=\"no-referrer\">\n\
             <meta http-equiv=\"refresh\" content=\"0;url={url}\">\n<title>otpx</title>\n</head>\n\
             <body><p><a href=\"{url}\">Open otpx</a></p></body>\n</html>\n"
        );
        crate::paths::write_private(&page, html.as_bytes())?;
        Ok(Redirect {
            page,
            url: url.to_owned(),
            since: Instant::now(),
            hinted: false,
        })
    }

    /// Called while nothing uses the token: says how to open the app by hand (a sandboxed
    /// browser may not read the page), then whether the page is still worth keeping.
    fn waiting(&mut self, ctx: &Ctx, waited: Duration) -> bool {
        if !self.hinted && waited >= Redirect::HINT_AFTER {
            self.hinted = true;
            ctx.ui.note(&format!(
                "The browser has not opened the vault yet. If it shows an error, open {}",
                self.url
            ));
        }
        waited < Redirect::LIFETIME
    }
}

impl Drop for Redirect {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.page);
    }
}

fn run(ctx: &Ctx, source: &Source, server: &Server, browser: Option<Opener>) -> anyhow::Result<()> {
    let port = server.server_addr().to_ip().map_or(0, |a| a.port());
    let token = otpx_core::model::random_id(24).map_err(crate::core_failure)?;
    // `localhost`, not 127.0.0.1: passkeys (Touch ID) only work on a domain.
    let base = format!("http://localhost:{port}/");
    let url = format!("{base}#local={token}");
    ctx.ui
        .emit("web", serde_json::json!({ "url": base, "port": port }));
    ctx.ui.say(&format!(
        "otpx web app on {base} (local vault linked). Ctrl-C to stop."
    ));
    let mut redirect = browser.and_then(|open| {
        let r = Redirect::write(ctx, port, &url).ok()?;
        open(r.page.as_os_str()).is_ok().then_some(r)
    });
    if redirect.is_none() {
        ctx.ui.note(&format!("Open {url}"));
    }
    let allowed_hosts = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    loop {
        let next = match &mut redirect {
            Some(r) => {
                if !r.waiting(ctx, r.since.elapsed()) {
                    redirect = None;
                }
                server.recv_timeout(Duration::from_secs(1))
            }
            None => server.recv().map(Some),
        };
        let mut req = match next {
            Ok(Some(req)) => req,
            Ok(None) => continue,
            Err(_) => break,
        };
        // DNS rebinding: only our own host names.
        let host = req
            .headers()
            .iter()
            .find(|h| h.field.equiv("Host"))
            .map(|h| h.value.as_str().to_owned())
            .unwrap_or_default();
        if !allowed_hosts.contains(&host) {
            let _ = req.respond(Response::from_string("forbidden host").with_status_code(403));
            continue;
        }
        let url_path = req.url().split('?').next().unwrap_or("/").to_owned();
        if url_path == "/api/vault" {
            let auth = req
                .headers()
                .iter()
                .find(|h| h.field.equiv("X-Otpx-Token"))
                .map(|h| h.value.as_str().to_owned());
            if !auth.is_some_and(|a| otpx_core::crypto::ct_eq(a.as_bytes(), token.as_bytes())) {
                let _ = req.respond(secured(
                    Response::from_string("missing or wrong token").with_status_code(401),
                ));
                continue;
            }
            // The browser has the token: the page that carried it goes.
            redirect = None;
            let resp = api_vault(ctx, &mut req);
            let _ = req.respond(secured(resp));
            continue;
        }
        let rel = url_path.trim_start_matches('/');
        let rel = if rel.is_empty() || rel.ends_with('/') {
            format!("{rel}index.html")
        } else {
            rel.to_owned()
        };
        match source.get(&rel) {
            Some(body) => {
                let r = Response::from_data(body.into_owned())
                    .with_header(header("Content-Type", mime(&rel)));
                let _ = req.respond(secured(r));
            }
            None => {
                let _ = req.respond(secured(
                    Response::from_string("not found").with_status_code(404),
                ));
            }
        }
    }
    Ok(())
}

fn api_vault(ctx: &Ctx, req: &mut tiny_http::Request) -> Response<std::io::Cursor<Vec<u8>>> {
    let json = |status: u16, v: serde_json::Value| {
        Response::from_string(v.to_string())
            .with_status_code(status)
            .with_header(header("Content-Type", "application/json"))
    };
    match req.method() {
        Method::Get => match ctx.store.read() {
            Ok(Some((_, text))) => json(
                200,
                serde_json::json!({ "content": text, "version": version_of(&text) }),
            ),
            Ok(None) => json(404, serde_json::json!({ "error": "no vault" })),
            Err(e) => json(500, serde_json::json!({ "error": e.to_string() })),
        },
        Method::Put => {
            let mut body = String::new();
            if std::io::Read::read_to_string(&mut req.as_reader().take(16 << 20), &mut body)
                .is_err()
            {
                return json(400, serde_json::json!({ "error": "unreadable body" }));
            }
            let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) else {
                return json(400, serde_json::json!({ "error": "not JSON" }));
            };
            let content = v["content"].as_str().unwrap_or_default();
            let base = v["version"].as_str();
            let Ok(incoming) = otpx_core::vault::VaultFile::parse(content) else {
                return json(400, serde_json::json!({ "error": "not an otpx vault" }));
            };
            let Ok(_lock) = ctx.store.lock() else {
                return json(500, serde_json::json!({ "error": "cannot lock the vault" }));
            };
            // A vault that cannot be read is not "no vault": it may be replaced by nothing.
            let disk = match ctx.store.read() {
                Ok(d) => d,
                Err(e) => return json(500, serde_json::json!({ "error": e.to_string() })),
            };
            if let Some((f, _)) = &disk
                && f.id != incoming.id
            {
                return json(409, serde_json::json!({ "error": "this is another vault" }));
            }
            let current = disk.map(|(_, t)| version_of(&t));
            if current.as_deref() != base {
                return json(409, serde_json::json!({ "error": "changed meanwhile" }));
            }
            match ctx.store.write(content, now_ms()) {
                Ok(()) => json(200, serde_json::json!({ "version": version_of(content) })),
                Err(e) => json(500, serde_json::json!({ "error": e.to_string() })),
            }
        }
        _ => json(405, serde_json::json!({ "error": "method" })),
    }
}

use std::io::Read as _;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn ctx(dir: &std::path::Path) -> Ctx {
        Ctx::new(crate::Global {
            json: false,
            config_dir: Some(dir.join("cfg")),
            data_dir: Some(dir.join("data")),
            offline: true,
            quiet: true,
        })
        .unwrap()
    }

    fn status(port: u16, path: &str, token: Option<&str>) -> u16 {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let token = token.map_or(String::new(), |t| format!("X-Otpx-Token: {t}\r\n"));
        write!(
            c,
            "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n{token}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        answer.split(' ').nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn the_browser_gets_the_token_without_showing_it_to_other_users() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_owned();
        let server = std::sync::Arc::new(Server::http(("127.0.0.1", 0)).unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let open: Opener = &|target| {
                tx.send(target.to_owned()).unwrap();
                Ok(())
            };
            run(&ctx(&root), &Source::Dir(root.clone()), &server, Some(open))
        });
        // What the browser is started with, which every local user can read in `ps`.
        let target = rx.recv().unwrap();
        let shown = target.to_string_lossy().into_owned();
        assert!(!shown.contains("local="), "{shown}");
        let page = PathBuf::from(target);
        assert!(page.is_absolute());
        crate::paths::check_private(&page).unwrap();
        let html = std::fs::read_to_string(&page).unwrap();
        let token = html.split("#local=").nth(1).unwrap();
        let token = token.split('"').next().unwrap();
        assert!(html.contains(&format!("url=http://localhost:{port}/#local={token}\"")));
        assert!(!shown.contains(token));
        // It goes once the browser used it, not before.
        assert_eq!(status(port, "/api/vault", None), 401);
        assert_eq!(status(port, "/api/vault", Some("guess")), 401);
        assert!(page.exists());
        assert_eq!(status(port, "/api/vault", Some(token)), 404);
        assert!(!page.exists());
        assert_eq!(status(port, "/api/vault", Some(token)), 404);
    }

    #[test]
    fn an_unused_redirect_page_does_not_stay() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = ctx(dir.path());
        let mut r = Redirect::write(&ctx, 1, "http://localhost:1/#local=x").unwrap();
        let page = r.page.clone();
        assert!(r.waiting(&ctx, Duration::from_secs(1)) && !r.hinted);
        assert!(r.waiting(&ctx, Redirect::HINT_AFTER) && r.hinted);
        assert!(!r.waiting(&ctx, Redirect::LIFETIME));
        assert!(page.exists());
        drop(r);
        assert!(!page.exists());
    }
}
