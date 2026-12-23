//! GitHub remotes: a file in a repository (Contents API, conditional on the blob sha) or
//! a file of a secret gist (checked against the latest revision before writing, and against its
//! history after).
//!
//! `OTPX_GITHUB_API` replaces `https://api.github.com` (tests, GitHub Enterprise).

use serde_json::{Value, json};

use super::{Backend, PushError, Version, agent};
use crate::{exit, fail};

fn api() -> String {
    std::env::var("OTPX_GITHUB_API")
        .unwrap_or_else(|_| "https://api.github.com".to_owned())
        .trim_end_matches('/')
        .to_owned()
}

fn status_error(what: &str, status: u16, body: &str) -> anyhow::Error {
    let msg = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v["message"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let hint = match status {
        401 => " (token refused: expired or revoked?)",
        403 => " (token lacks access: needs Contents read/write on that repo, or Gists)",
        404 => " (not found, or the token cannot see it)",
        _ => "",
    };
    fail(exit::NETWORK, format!("{what}: HTTP {status} {msg}{hint}"))
}

fn send(
    req: ureq::RequestBuilder<ureq::typestate::WithoutBody>,
    token: &str,
) -> anyhow::Result<(u16, String)> {
    let mut resp = req
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .call()
        .map_err(|e| fail(exit::NETWORK, format!("GitHub unreachable: {e}")))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    Ok((status, body))
}

/// The body of a file too large for the JSON answers. An error page is not the vault.
fn raw_body(req: ureq::RequestBuilder<ureq::typestate::WithoutBody>) -> anyhow::Result<String> {
    let mut r = req
        .call()
        .map_err(|e| fail(exit::NETWORK, format!("GitHub unreachable: {e}")))?;
    let status = r.status().as_u16();
    if status != 200 {
        return Err(status_error("reading the vault file", status, ""));
    }
    r.body_mut()
        .with_config()
        .limit(64 << 20)
        .read_to_string()
        .map_err(|e| fail(exit::NETWORK, format!("reading the vault file: {e}")))
}

fn send_json(
    req: ureq::RequestBuilder<ureq::typestate::WithBody>,
    token: &str,
    body: &Value,
) -> anyhow::Result<(u16, String)> {
    let mut resp = req
        .header("Authorization", &format!("Bearer {token}"))
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send_json(body)
        .map_err(|e| fail(exit::NETWORK, format!("GitHub unreachable: {e}")))?;
    let status = resp.status().as_u16();
    let text = resp.body_mut().read_to_string().unwrap_or_default();
    Ok((status, text))
}

/// A file in a repository.
pub struct Repo {
    token: String,
    repo: String,
    path: String,
    branch: String,
}

impl Repo {
    /// `repo` is `owner/name`.
    pub fn new(token: String, repo: &str, path: &str, branch: &str) -> Repo {
        Repo {
            token,
            repo: repo.to_owned(),
            path: path.trim_start_matches('/').to_owned(),
            branch: branch.to_owned(),
        }
    }

    fn url(&self) -> String {
        let path: String = self
            .path
            .split('/')
            .map(percent)
            .collect::<Vec<_>>()
            .join("/");
        format!("{}/repos/{}/contents/{path}", api(), self.repo)
    }

    /// Checks the repository exists and is private.
    pub fn check(&self) -> anyhow::Result<bool> {
        let (status, body) = send(
            agent().get(&format!("{}/repos/{}", api(), self.repo)),
            &self.token,
        )?;
        if status != 200 {
            return Err(status_error(&self.repo, status, &body));
        }
        let v: Value = serde_json::from_str(&body)?;
        Ok(v["private"].as_bool().unwrap_or(false))
    }
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

impl Backend for Repo {
    fn fetch(&self) -> anyhow::Result<Option<(String, Version)>> {
        let mut url = self.url();
        if !self.branch.is_empty() {
            url.push_str(&format!("?ref={}", percent(&self.branch)));
        }
        let (status, body) = send(agent().get(&url), &self.token)?;
        match status {
            200 => {
                let v: Value = serde_json::from_str(&body)?;
                let sha = v["sha"].as_str().unwrap_or_default().to_owned();
                let content = match v["content"].as_str() {
                    Some(c) if !c.is_empty() => {
                        let bytes = otpx_core::crypto::unb64(c).map_err(crate::core_failure)?;
                        String::from_utf8(bytes)?
                    }
                    // Over 1 MB the API leaves `content` empty: fetch the raw blob.
                    _ => {
                        let raw = agent()
                            .get(&url)
                            .header("Accept", "application/vnd.github.raw+json")
                            .header("Authorization", &format!("Bearer {}", self.token));
                        raw_body(raw)?
                    }
                };
                Ok(Some((content, sha)))
            }
            404 => {
                // Distinguish "no file yet" from "no repository / no access".
                let (st, b) = send(
                    agent().get(&format!("{}/repos/{}", api(), self.repo)),
                    &self.token,
                )?;
                if st == 200 {
                    Ok(None)
                } else {
                    Err(status_error(&self.repo, st, &b))
                }
            }
            _ => Err(status_error(&self.repo, status, &body)),
        }
    }

    fn push(
        &self,
        content: &str,
        base: Option<&Version>,
        message: &str,
    ) -> Result<Version, PushError> {
        let mut body =
            json!({ "message": message, "content": otpx_core::crypto::b64(content.as_bytes()) });
        if let Some(sha) = base {
            body["sha"] = json!(sha);
        }
        if !self.branch.is_empty() {
            body["branch"] = json!(self.branch);
        }
        let (status, text) = send_json(agent().put(&self.url()), &self.token, &body)?;
        match status {
            200 | 201 => {
                let v: Value = serde_json::from_str(&text).map_err(anyhow::Error::from)?;
                Ok(v["content"]["sha"].as_str().unwrap_or_default().to_owned())
            }
            // A stale or missing sha.
            409 | 422 => Err(PushError::Conflict),
            _ => Err(PushError::Other(status_error(&self.repo, status, &text))),
        }
    }
}

/// A file of a gist.
pub struct Gist {
    token: String,
    id: String,
    file: String,
}

impl Gist {
    /// The gist `id`, file `file`.
    pub fn new(token: String, id: &str, file: &str) -> Gist {
        Gist {
            token,
            id: id.to_owned(),
            file: file.to_owned(),
        }
    }

    /// Creates a secret gist holding `content`; returns its id.
    pub fn create(token: &str, file: &str, content: &str) -> anyhow::Result<String> {
        let body = json!({
            "description": "otpx vault (encrypted)",
            "public": false,
            "files": { file: { "content": content } },
        });
        let (status, text) = send_json(agent().post(&format!("{}/gists", api())), token, &body)?;
        if status != 201 {
            return Err(status_error("creating the gist", status, &text));
        }
        let v: Value = serde_json::from_str(&text)?;
        Ok(v["id"].as_str().unwrap_or_default().to_owned())
    }
}

impl Gist {
    /// The gist, now or at a revision.
    fn read(&self, revision: Option<&str>) -> anyhow::Result<Value> {
        let mut url = format!("{}/gists/{}", api(), self.id);
        if let Some(r) = revision {
            url.push('/');
            url.push_str(&percent(r));
        }
        let (status, body) = send(agent().get(&url), &self.token)?;
        if status != 200 {
            return Err(status_error(&format!("gist {}", self.id), status, &body));
        }
        Ok(serde_json::from_str(&body)?)
    }

    /// The vault file in what [`Gist::read`] returned.
    fn file_in(&self, gist: &Value) -> anyhow::Result<Option<String>> {
        let f = &gist["files"][&self.file];
        if f.is_null() {
            return Ok(None);
        }
        if f["truncated"].as_bool() == Some(true) {
            let raw = f["raw_url"].as_str().unwrap_or_default();
            return raw_body(agent().get(raw)).map(Some);
        }
        match f["content"].as_str() {
            Some(c) => Ok(Some(c.to_owned())),
            None => Err(fail(
                exit::NETWORK,
                format!("gist {}: {} came without its content", self.id, self.file),
            )),
        }
    }
}

/// A list of revisions, newest first.
fn versions(list: &Value) -> Vec<Version> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|h| h["version"].as_str().map(str::to_owned))
        .collect()
}

/// The current revision of a gist.
fn head(gist: &Value) -> Version {
    versions(&gist["history"])
        .into_iter()
        .next()
        .unwrap_or_default()
}

/// Pages of 100 revisions looked at for the one a sync started from.
const PAGES: usize = 10;

impl Backend for Gist {
    fn fetch(&self) -> anyhow::Result<Option<(String, Version)>> {
        let gist = self.read(None)?;
        Ok(self.file_in(&gist)?.map(|content| (content, head(&gist))))
    }

    fn push(
        &self,
        content: &str,
        base: Option<&Version>,
        _message: &str,
    ) -> Result<Version, PushError> {
        // Gists have no conditional write: check the revision right before writing. What still
        // gets in between is found by `written_since`.
        let gist = self.read(None).map_err(PushError::Refused)?;
        let has_file = !gist["files"][&self.file].is_null();
        if (base.is_none() && has_file) || base.is_some_and(|b| *b != head(&gist)) {
            return Err(PushError::Conflict);
        }
        let body = json!({ "files": { self.file.clone(): { "content": content } } });
        let (status, text) = send_json(
            agent().patch(&format!("{}/gists/{}", api(), self.id)),
            &self.token,
            &body,
        )?;
        if status != 200 {
            let e = status_error(&format!("gist {}", self.id), status, &text);
            // Another answer (a server error, a timeout) may come after the write was made.
            return Err(match status {
                408 => PushError::Other(e),
                400..500 => PushError::Refused(e),
                _ => PushError::Other(e),
            });
        }
        let v: Value = serde_json::from_str(&text).map_err(anyhow::Error::from)?;
        // Another write right after this one may be the current revision already.
        let ours = v["files"][&self.file]["content"].as_str() == Some(content);
        Ok(if ours { head(&v) } else { Version::new() })
    }

    fn conditional(&self) -> bool {
        false
    }

    fn current(&self) -> anyhow::Result<Version> {
        Ok(head(&self.read(None)?))
    }

    fn written_since(&self, base: &str) -> anyhow::Result<Vec<Version>> {
        let mut newer = versions(&self.read(None)?["history"]);
        let mut page = 1;
        // The gist itself lists its last revisions only.
        while !newer.iter().any(|v| v == base) && !newer.is_empty() && page <= PAGES {
            let url = format!(
                "{}/gists/{}/commits?per_page=100&page={page}",
                api(),
                self.id
            );
            let (status, body) = send(agent().get(&url), &self.token)?;
            if status != 200 {
                return Err(status_error(&format!("gist {}", self.id), status, &body));
            }
            let more = versions(&serde_json::from_str(&body)?);
            let last = more.len() < 100;
            newer.extend(
                more.into_iter()
                    .filter(|v| !newer.contains(v))
                    .collect::<Vec<_>>(),
            );
            page += 1;
            if last {
                break;
            }
        }
        if let Some(i) = newer.iter().position(|v| v == base) {
            newer.truncate(i);
        }
        newer.reverse();
        Ok(newer)
    }

    fn at(&self, version: &Version) -> anyhow::Result<Option<String>> {
        self.file_in(&self.read(Some(version))?)
    }
}
