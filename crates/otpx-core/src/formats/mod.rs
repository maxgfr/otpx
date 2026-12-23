//! Import from and export to other authenticators.
//!
//! Import reads, with automatic detection: `otpauth://` URIs, Google Authenticator transfer
//! QR codes (`otpauth-migration://`), Aegis (plain or encrypted), 2FAS (plain or encrypted),
//! andOTP (plain or encrypted), Bitwarden JSON, totp-cli, CSV, otpx vaults and QR code
//! images of any of the URI kinds. Microsoft Authenticator's database needs the `sqlite`
//! feature (see [`msauth`]).

pub mod aegis;
pub mod andotp;
pub mod bitwarden;
pub mod csv;
pub mod google;
#[cfg(feature = "sqlite")]
pub mod msauth;
pub mod paper;
pub mod text;
pub mod totpcli;
pub mod twofas;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::Entry;
use crate::otp::Algorithm;
use crate::{Error, Result};

/// A format otpx reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Guess from the content.
    Auto,
    /// `otpauth://` and `otpauth-migration://` URIs, one per line.
    Uris,
    /// Aegis vault (`aegis-export-*.json`).
    Aegis,
    /// 2FAS backup (`.2fas`).
    TwoFas,
    /// andOTP backup (`.json` or `.json.aes`).
    AndOtp,
    /// Bitwarden unencrypted JSON export.
    Bitwarden,
    /// totp-cli credentials file (age, scrypt).
    TotpCli,
    /// CSV with a header line.
    Csv,
    /// Another otpx vault.
    Otpx,
    /// A QR code image (PNG, JPEG, GIF, WebP, BMP).
    Image,
    /// Microsoft Authenticator `PhoneFactor` database (rooted Android).
    MsAuth,
}

impl Format {
    /// Parses a format name as given on the command line.
    pub fn parse(name: &str) -> Option<Format> {
        Some(match name.to_ascii_lowercase().as_str() {
            "auto" => Format::Auto,
            "uri" | "uris" | "otpauth" | "google" | "google-authenticator" | "migration" => {
                Format::Uris
            }
            "aegis" => Format::Aegis,
            "2fas" | "twofas" => Format::TwoFas,
            "andotp" => Format::AndOtp,
            "bitwarden" => Format::Bitwarden,
            "totp-cli" | "totpcli" => Format::TotpCli,
            "csv" => Format::Csv,
            "otpx" => Format::Otpx,
            "image" | "qr" | "png" | "jpg" | "jpeg" => Format::Image,
            "microsoft" | "msauth" | "microsoft-authenticator" | "phonefactor" => Format::MsAuth,
            _ => return None,
        })
    }

    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Format::Auto => "auto",
            Format::Uris => "otpauth URIs",
            Format::Aegis => "Aegis",
            Format::TwoFas => "2FAS",
            Format::AndOtp => "andOTP",
            Format::Bitwarden => "Bitwarden",
            Format::TotpCli => "totp-cli",
            Format::Csv => "CSV",
            Format::Otpx => "otpx",
            Format::Image => "QR image",
            Format::MsAuth => "Microsoft Authenticator",
        }
    }
}

/// What an import found.
#[derive(Debug, Default, Serialize)]
pub struct Imported {
    /// Format that was read.
    pub format: &'static str,
    /// Accounts read (not yet in any vault).
    #[serde(skip)]
    pub entries: Vec<Entry>,
    /// Items that could not be read, with the reason.
    pub skipped: Vec<String>,
    /// The QR codes of Google transfers that were read, to tell the user which ones of a
    /// multi-code transfer are missing ([`missing_codes`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub batches: Vec<Batch>,
}

/// One QR code of a Google transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Batch {
    /// Id shared by the codes of a transfer.
    pub id: i32,
    /// Which code, from 0.
    pub index: i32,
    /// Codes in the transfer.
    pub size: i32,
}

/// The QR codes of one Google transfer that were not read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingCodes {
    /// Their numbers, from 1.
    pub codes: Vec<i32>,
    /// Codes in the transfer.
    pub of: i32,
}

impl std::fmt::Display for MissingCodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n: Vec<String> = self.codes.iter().map(i32::to_string).collect();
        match n.split_last() {
            Some((last, rest)) if !rest.is_empty() => {
                write!(f, "QR codes {} and {last} of {}", rest.join(", "), self.of)
            }
            _ => write!(f, "QR code {} of {}", n.join(""), self.of),
        }
    }
}

/// Codes in a transfer, at most: Google makes a few, a huge number is hostile.
pub(crate) const MAX_CODES: i32 = 100;

/// What is missing from each transfer seen in `read`. Codes of two transfers do not complete
/// each other.
pub fn missing_codes(read: &[Batch]) -> Vec<MissingCodes> {
    let mut transfers: Vec<(i32, i32)> = Vec::new();
    for b in read {
        if (1..=MAX_CODES).contains(&b.size) && !transfers.contains(&(b.id, b.size)) {
            transfers.push((b.id, b.size));
        }
    }
    transfers
        .into_iter()
        .map(|(id, size)| MissingCodes {
            codes: (0..size)
                .filter(|i| {
                    !read
                        .iter()
                        .any(|b| (b.id, b.size, b.index) == (id, size, *i))
                })
                .map(|i| i + 1)
                .collect(),
            of: size,
        })
        .filter(|m| !m.codes.is_empty())
        .collect()
}

impl Imported {
    fn new(format: Format) -> Imported {
        Imported {
            format: format.name(),
            ..Default::default()
        }
    }

    /// Why nothing at all came out of a file that holds something: it is in no known format, or
    /// none of its accounts could be read. An empty backup of a known format is fine.
    pub fn nothing_read(&self) -> Option<String> {
        if !self.entries.is_empty() {
            return None;
        }
        let links = [Format::Uris, Format::Image].map(Format::name);
        match self.skipped.len() {
            0 if links.contains(&self.format) => {
                Some("no account in it: not a format otpx reads, and no otpauth:// link".into())
            }
            0 => None,
            _ => Some("none of the accounts in it can be read".into()),
        }
    }

    /// Adds an entry after validation, or records why it was skipped.
    pub(crate) fn push(&mut self, what: &str, entry: Result<Entry>) {
        match entry.and_then(|mut e| e.validate().map(|()| e)) {
            Ok(e) => self.entries.push(e),
            Err(err) => self.skipped.push(format!("{what}: {err}")),
        }
    }
}

fn is_image(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG")
        || b.starts_with(&[0xff, 0xd8, 0xff])
        || b.starts_with(b"GIF8")
        || (b.len() > 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP")
        || b.starts_with(b"BM")
}

/// Guesses the format of `bytes`.
pub fn detect(bytes: &[u8]) -> Format {
    if is_image(bytes) {
        return Format::Image;
    }
    if bytes.starts_with(b"SQLite format 3\0") {
        return Format::MsAuth;
    }
    // Before the text formats: an age file without its armor is binary after the header.
    if bytes.starts_with(b"age-encryption.org/") {
        return Format::TotpCli;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        // Binary and not an image: andOTP's encrypted backup has no header at all.
        return Format::AndOtp;
    };
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with("-----BEGIN AGE ENCRYPTED FILE-----") {
        return Format::TotpCli;
    }
    if crate::vault::VaultFile::sniff(t) {
        return Format::Otpx;
    }
    if (t.starts_with('{') || t.starts_with('['))
        && let Ok(v) = serde_json::from_str::<Value>(t)
    {
        if v.get("header").is_some() && v.get("db").is_some() {
            return Format::Aegis;
        }
        if v.get("services").is_some() || v.get("servicesEncrypted").is_some() {
            return Format::TwoFas;
        }
        if v.get("items").is_some() {
            return Format::Bitwarden;
        }
        if let Some(arr) = v.as_array() {
            if arr.iter().any(|x| x.get("accounts").is_some()) {
                return Format::TotpCli;
            }
            return Format::AndOtp;
        }
    }
    let first = t.lines().next().unwrap_or("").to_ascii_lowercase();
    if !first.contains("otpauth:") && (first.contains(',') || first.contains(';')) {
        return Format::Csv;
    }
    if text::find_uris(t).next().is_some() {
        return Format::Uris;
    }
    Format::Uris
}

/// How to open a backup.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options<'a> {
    /// Opens encrypted backups.
    pub password: Option<&'a str>,
    /// Accept an age file that takes up to 1 GiB and a few seconds to try the password
    /// ([`Error::Costly`] otherwise). Only when the user asks: the file sets that cost.
    pub allow_costly: bool,
}

/// Reads accounts from `bytes`. `password` opens encrypted backups.
pub fn import(bytes: &[u8], format: Format, password: Option<&str>) -> Result<Imported> {
    let how = Options {
        password,
        ..Options::default()
    };
    import_with(bytes, format, how)
}

/// [`import`], with every option.
pub fn import_with(bytes: &[u8], format: Format, how: Options) -> Result<Imported> {
    let password = how.password;
    let format = if format == Format::Auto {
        detect(bytes)
    } else {
        format
    };
    let as_text = || {
        std::str::from_utf8(bytes)
            .map(|t| t.trim_start_matches('\u{feff}'))
            .map_err(|_| Error::format(format.name(), "not UTF-8 text"))
    };
    match format {
        Format::Auto | Format::Uris => Ok(text::import(as_text()?, Imported::new(Format::Uris))),
        Format::Image => {
            let texts = crate::qr::decode_image(bytes)?;
            if texts.is_empty() {
                return Err(Error::Qr("no QR code found in the image".into()));
            }
            Ok(text::import(&texts.join("\n"), Imported::new(Format::Image)))
        }
        Format::Aegis => aegis::import(as_text()?, password, Imported::new(format)),
        Format::TwoFas => twofas::import(as_text()?, password, Imported::new(format)),
        Format::AndOtp => andotp::import(bytes, password, Imported::new(format)),
        Format::Bitwarden => bitwarden::import(as_text()?, Imported::new(format)),
        Format::TotpCli => totpcli::import(bytes, how, Imported::new(format)),
        Format::Csv => csv::import(as_text()?, Imported::new(format)),
        Format::Otpx => {
            let file = crate::vault::VaultFile::parse(as_text()?)?;
            let pw = password.ok_or(Error::NeedsPassword("otpx"))?;
            let open = file
                .unlock_password(pw)
                .or_else(|_| file.unlock_recovery(pw))?;
            let mut out = Imported::new(format);
            for e in &open.data.entries {
                out.push(&e.label(), Ok(e.portable()));
            }
            Ok(out)
        }
        Format::MsAuth => Err(Error::Unsupported(
            "Microsoft Authenticator databases are read by the otpx CLI (`otpx import PhoneFactor`)"
                .into(),
        )),
    }
}

/// A format otpx writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// `otpauth://` URIs, one per line.
    Uris,
    /// Google Authenticator transfer URIs (`otpauth-migration://`), one per QR code.
    Google,
    /// Aegis vault; encrypted when a password is given.
    Aegis,
    /// 2FAS backup (plain).
    TwoFas,
    /// andOTP backup (plain).
    AndOtp,
    /// Bitwarden JSON.
    Bitwarden,
    /// CSV.
    Csv,
    /// Printable HTML sheet with a QR code per account.
    Paper,
}

impl ExportFormat {
    /// Parses a format name.
    pub fn parse(name: &str) -> Option<ExportFormat> {
        Some(match name.to_ascii_lowercase().as_str() {
            "uri" | "uris" | "otpauth" | "txt" => ExportFormat::Uris,
            "google" | "google-authenticator" | "migration" => ExportFormat::Google,
            "aegis" => ExportFormat::Aegis,
            "2fas" | "twofas" => ExportFormat::TwoFas,
            "andotp" => ExportFormat::AndOtp,
            "bitwarden" => ExportFormat::Bitwarden,
            "csv" => ExportFormat::Csv,
            "paper" | "html" | "print" => ExportFormat::Paper,
            _ => return None,
        })
    }

    /// Every format, with its name, for help texts and the web app.
    pub const ALL: &'static [(&'static str, ExportFormat, &'static str)] = &[
        (
            "uris",
            ExportFormat::Uris,
            "otpauth:// URIs, one per line (any app)",
        ),
        (
            "google",
            ExportFormat::Google,
            "Google Authenticator transfer QR codes",
        ),
        (
            "aegis",
            ExportFormat::Aegis,
            "Aegis vault (encrypted when a password is given)",
        ),
        ("2fas", ExportFormat::TwoFas, "2FAS backup"),
        ("andotp", ExportFormat::AndOtp, "andOTP backup"),
        ("bitwarden", ExportFormat::Bitwarden, "Bitwarden JSON"),
        ("csv", ExportFormat::Csv, "CSV"),
        (
            "paper",
            ExportFormat::Paper,
            "printable HTML backup with QR codes",
        ),
    ];

    /// Whether the format has a place for tags, and for notes.
    fn keeps(self) -> (bool, bool) {
        match self {
            ExportFormat::Aegis | ExportFormat::Csv => (true, true),
            ExportFormat::AndOtp => (true, false),
            ExportFormat::Bitwarden => (false, true),
            ExportFormat::Uris
            | ExportFormat::Google
            | ExportFormat::TwoFas
            | ExportFormat::Paper => (false, false),
        }
    }

    /// Usual file extension.
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Uris | ExportFormat::Google => "txt",
            ExportFormat::Aegis | ExportFormat::AndOtp | ExportFormat::Bitwarden => "json",
            ExportFormat::TwoFas => "2fas",
            ExportFormat::Csv => "csv",
            ExportFormat::Paper => "html",
        }
    }
}

/// What an export leaves out because the format has no place for it.
#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Dropped {
    /// Accounts that lose their tags: `label [tag, tag]`.
    pub tags: Vec<String>,
    /// Accounts that lose their note, by label.
    pub notes: Vec<String>,
}

impl Dropped {
    /// Whether the export keeps everything.
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty() && self.notes.is_empty()
    }
}

impl std::fmt::Display for Dropped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        if !self.tags.is_empty() {
            parts.push(format!("tags of {}", self.tags.join(", ")));
        }
        if !self.notes.is_empty() {
            parts.push(format!("notes of {}", self.notes.join(", ")));
        }
        f.write_str(&parts.join("; "))
    }
}

/// The tags and notes of `entries` that an export in `format` drops. Accounts the export leaves
/// out altogether are not listed ([`google::not_exportable`]).
pub fn dropped(entries: &[Entry], format: ExportFormat) -> Dropped {
    let (tags, notes) = format.keeps();
    let written = || {
        entries
            .iter()
            .filter(|e| format != ExportFormat::Google || google::exportable(e))
    };
    let mut d = Dropped::default();
    if !tags {
        d.tags = written()
            .filter(|e| !e.tags.is_empty())
            .map(|e| format!("{} [{}]", e.label(), e.tags.join(", ")))
            .collect();
    }
    if !notes {
        d.notes = written()
            .filter(|e| !e.note.is_empty())
            .map(Entry::label)
            .collect();
    }
    d
}

/// Writes `entries` in `format`. `password` encrypts formats that support it (Aegis).
pub fn export(
    entries: &[Entry],
    format: ExportFormat,
    password: Option<&str>,
    now_ms: u64,
) -> Result<String> {
    Ok(match format {
        ExportFormat::Uris => {
            let mut s: String = entries
                .iter()
                .map(|e| crate::uri::to_uri(e) + "\n")
                .collect();
            if s.is_empty() {
                s.push('\n');
            }
            s
        }
        ExportFormat::Google => {
            let codes = google::export(entries)?;
            if codes.is_empty() {
                return Err(Error::Entry(google::NOTHING.into()));
            }
            codes.join("\n") + "\n"
        }
        ExportFormat::Aegis => aegis::export(entries, password)?,
        ExportFormat::TwoFas => twofas::export(entries, now_ms),
        ExportFormat::AndOtp => andotp::export(entries),
        ExportFormat::Bitwarden => bitwarden::export(entries)?,
        ExportFormat::Csv => csv::export(entries)?,
        ExportFormat::Paper => paper::export(entries, None, now_ms)?,
    })
}

/// A random RFC 4122 v4 UUID (Aegis and Bitwarden want one per item).
pub(crate) fn uuid4() -> Result<String> {
    let mut b = crate::crypto::random_bytes(16)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = data_encoding::HEXLOWER.encode(&b);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// Splits `Issuer:account` labels other apps put in the name field.
pub(crate) fn split_label(issuer: &str, name: &str) -> (String, String) {
    let name = name.trim();
    let issuer = issuer.trim();
    if !issuer.is_empty()
        && let Some(account) = name
            .strip_prefix(issuer)
            .and_then(|rest| rest.strip_prefix(':'))
    {
        return (issuer.to_owned(), account.trim().to_owned());
    }
    if let Some((i, a)) = name.split_once(':')
        && (issuer.is_empty() || i.trim().eq_ignore_ascii_case(issuer))
    {
        return (i.trim().to_owned(), a.trim().to_owned());
    }
    (issuer.to_owned(), name.to_owned())
}

/// The name field for apps that may hold `Issuer:account` in it: the account alone, or with its
/// issuer when it would be split on the way back.
pub(crate) fn name_field(e: &Entry) -> String {
    if split_label(&e.issuer, &e.account) == (e.issuer.clone(), e.account.clone()) {
        e.account.clone()
    } else {
        format!("{}:{}", e.issuer, e.account)
    }
}

/// A value of a file as it may be shown in a message: not when it is long enough to be a secret
/// in the wrong place.
pub(crate) fn shown(value: &str) -> String {
    match value.chars().count() {
        0..=15 => format!("{value:?}"),
        n => format!("a value of {n} characters"),
    }
}

/// A number of a JSON backup. Absent means `default`; what is not a number is an error, because
/// a guessed setting gives wrong codes.
pub(crate) fn json_number<T: TryFrom<u64>>(what: &str, v: &Value, default: T) -> Result<T> {
    let text = match v {
        Value::Null => return Ok(default),
        Value::String(s) => s.trim().to_owned(),
        v => v.to_string(),
    };
    if text.is_empty() {
        return Ok(default);
    }
    text.parse::<u64>()
        .ok()
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| Error::Entry(format!("{what}: {} is not valid", shown(&text))))
}

/// A word of a JSON backup, like [`json_number`].
pub(crate) fn json_word<'a>(what: &str, v: &'a Value, default: &'a str) -> Result<&'a str> {
    match v {
        Value::Null => Ok(default),
        Value::String(s) if s.trim().is_empty() => Ok(default),
        Value::String(s) => Ok(s.trim()),
        _ => Err(Error::Entry(format!("{what} is not a word"))),
    }
}

/// The hash algorithm of a JSON backup.
pub(crate) fn json_algorithm(v: &Value) -> Result<Algorithm> {
    let name = json_word("algorithm", v, "SHA1")?;
    Algorithm::parse(name).ok_or_else(|| Error::Unsupported(format!("algorithm: {}", shown(name))))
}

/// The accounts of a JSON backup: a file without its list is not that format (or is damaged), not
/// an empty backup.
pub(crate) fn json_list<'a>(
    format: &'static str,
    what: &str,
    v: &'a Value,
) -> Result<&'a Vec<Value>> {
    v.as_array()
        .ok_or_else(|| Error::format(format, format!("no list of {what}")))
}

#[cfg(test)]
mod tests;
