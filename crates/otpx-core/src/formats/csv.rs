//! CSV with a header line. Columns are matched by name, so exports of most password
//! managers work: an `otpauth`/`uri`/`totp`/`url` column holding URIs, or `secret` with
//! optional `issuer`/`name`/`title`, `account`/`username`/`login`, `algorithm`, `digits`,
//! `period`, `type`, `counter`, `tags`, `note`.

use super::{Imported, shown};
use crate::model::{Entry, Kind};
use crate::otp::Algorithm;
use crate::{Error, Result, b32, uri};

const NAME: &str = "CSV";

/// The first header among `names`, in the order of `names` (most specific first).
fn col(headers: &[String], names: &[&str]) -> Option<usize> {
    names
        .iter()
        .find_map(|n| headers.iter().position(|h| h == n))
}

/// A number column; empty means the default.
fn number<T: std::str::FromStr>(what: &str, text: &str, default: T) -> Result<T> {
    if text.is_empty() {
        return Ok(default);
    }
    text.parse()
        .map_err(|_| Error::Entry(format!("{what}: {} is not a number", shown(text))))
}

/// The type column. Password managers put the kind of item there: it says nothing of the code.
fn kind(text: &str) -> Result<Option<Kind>> {
    match text.to_ascii_lowercase().as_str() {
        "" | "login" | "password" => Ok(None),
        "totp" => Ok(Some(Kind::Totp)),
        "hotp" => Ok(Some(Kind::Hotp)),
        "steam" => Ok(Some(Kind::Steam)),
        _ => Err(Error::Entry(format!(
            "unknown type {} (totp, hotp or steam)",
            shown(text)
        ))),
    }
}

/// The tags column: `a|b`, or `a,b` from other apps. A `|` anywhere means commas are part of the
/// names.
fn tags(text: &str) -> Vec<String> {
    let sep = if text.contains('|') { '|' } else { ',' };
    text.split(sep)
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Reads a CSV file.
pub fn import(text: &str, mut out: Imported) -> Result<Imported> {
    let delim = if text
        .lines()
        .next()
        .is_some_and(|l| l.matches(';').count() > l.matches(',').count())
    {
        b';'
    } else {
        b','
    };
    let mut rd = ::csv::ReaderBuilder::new()
        .delimiter(delim)
        .flexible(true)
        .trim(::csv::Trim::All)
        .from_reader(text.as_bytes());
    let headers: Vec<String> = rd
        .headers()
        .map_err(|e| Error::format(NAME, e))?
        .iter()
        .map(|h| h.to_ascii_lowercase().replace([' ', '_', '-'], ""))
        .collect();
    let c_uri = col(
        &headers,
        &[
            "otpauth",
            "otpauthurl",
            "otpurl",
            "logintotp",
            "totp",
            "otp",
            "uri",
            "url",
        ],
    );
    let c_secret = col(&headers, &["secret", "totpsecret", "seed", "key"]);
    if c_uri.is_none() && c_secret.is_none() {
        return Err(Error::format(NAME, "no secret, totp or otpauth column"));
    }
    let c_issuer = col(&headers, &["issuer", "name", "title", "service"]);
    let c_account = col(
        &headers,
        &[
            "account",
            "username",
            "loginusername",
            "user",
            "login",
            "email",
            "label",
        ],
    );
    let c_algo = col(&headers, &["algorithm", "algo"]);
    let c_digits = col(&headers, &["digits", "length"]);
    let c_period = col(&headers, &["period", "interval", "step"]);
    let c_type = col(&headers, &["type", "kind", "tokentype"]);
    let c_counter = col(&headers, &["counter"]);
    let c_tags = col(&headers, &["tags", "group", "folder"]);
    let c_note = col(&headers, &["note", "notes"]);
    let mut without = 0;
    for (n, rec) in rd.records().enumerate() {
        let rec = match rec {
            Ok(r) => r,
            Err(e) => {
                out.skipped.push(format!("line {}: {e}", n + 2));
                continue;
            }
        };
        let get = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").trim();
        let what = format!("line {}", n + 2);
        // A website address in a `url` column is not an OTP.
        let u = Some(get(c_uri))
            .filter(|v| !v.to_ascii_lowercase().starts_with("http"))
            .unwrap_or("");
        // Most logins of a password manager have no code.
        if u.is_empty() && get(c_secret).is_empty() {
            without += 1;
            continue;
        }
        let entry = (|| -> Result<Entry> {
            let mut e = if u.to_ascii_lowercase().starts_with("otpauth://") {
                uri::parse(u)?
            } else {
                let s = if get(c_secret).is_empty() {
                    u
                } else {
                    get(c_secret)
                };
                let mut e = Entry::new("", "", b32::decode(s)?);
                let algo = get(c_algo);
                if !algo.is_empty() {
                    e.algorithm = Algorithm::parse(algo)
                        .ok_or_else(|| Error::Unsupported(format!("algorithm: {}", shown(algo))))?;
                }
                e.digits = number("digits", get(c_digits), e.digits)?;
                let period = get(c_period).trim_end_matches(['s', 'S']);
                e.period = number("period", period, e.period)?;
                let kind = kind(get(c_type))?;
                e.counter = number("counter", get(c_counter), 0)?;
                if kind.is_none() && e.counter > 0 {
                    return Err(Error::Entry(
                        "it has a counter but no type (totp, hotp or steam)".into(),
                    ));
                }
                e.kind = kind.unwrap_or_default();
                e
            };
            // An issuer-less account with a colon, in the files of older versions: the URI reads
            // as `issuer:account`, the columns know better.
            if c_issuer.is_some()
                && get(c_issuer).is_empty()
                && get(c_account) == format!("{}:{}", e.issuer, e.account)
            {
                e.issuer = String::new();
                e.account = get(c_account).to_owned();
            }
            if !get(c_issuer).is_empty() && e.issuer.is_empty() {
                e.issuer = get(c_issuer).to_owned();
            }
            if !get(c_account).is_empty() && (e.account.is_empty() || e.account == "unnamed") {
                e.account = get(c_account).to_owned();
            }
            e.tags = tags(get(c_tags));
            e.note = get(c_note).to_owned();
            Ok(e)
        })();
        out.push(&what, entry);
    }
    if without > 0 {
        out.skipped
            .push(format!("{without} row(s) without a one-time password"));
    }
    Ok(out)
}

/// Writes CSV: `issuer,account,secret,algorithm,digits,period,type,counter,tags,note,otpauth`.
pub fn export(entries: &[Entry]) -> Result<String> {
    let mut w = ::csv::Writer::from_writer(Vec::new());
    let err = |e: ::csv::Error| Error::format(NAME, e);
    w.write_record([
        "issuer",
        "account",
        "secret",
        "algorithm",
        "digits",
        "period",
        "type",
        "counter",
        "tags",
        "note",
        "otpauth",
    ])
    .map_err(err)?;
    for e in entries {
        let mut tags = e.tags.join("|");
        if e.tags.len() == 1 && tags.contains(',') {
            tags.push('|');
        }
        w.write_record([
            e.issuer.as_str(),
            e.account.as_str(),
            &b32::encode(&e.secret),
            e.algorithm.as_str(),
            &e.digits.to_string(),
            &e.period.to_string(),
            e.kind.as_str(),
            &e.counter.to_string(),
            &tags,
            e.note.as_str(),
            &uri::to_uri(e),
        ])
        .map_err(err)?;
    }
    let bytes = w.into_inner().map_err(|e| Error::format(NAME, e))?;
    String::from_utf8(bytes).map_err(|e| Error::format(NAME, e))
}
