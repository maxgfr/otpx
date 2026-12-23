//! totp-cli (yitsushi/totp-cli) credentials: an age file encrypted with a passphrase
//! (scrypt) holding `[{"name": namespace, "accounts": [{"name", "token", "prefix",
//! "algorithm", "length", "timePeriod"}]}]`. The namespace becomes the issuer.

use std::io::Read;

use serde_json::Value;
use zeroize::Zeroizing;

use super::{Imported, Options, json_algorithm, json_list, json_number};
use crate::model::Entry;
use crate::{Error, Result, b32};

const NAME: &str = "totp-cli";

/// Highest scrypt work factor opened without asking: about a second, 256 MiB. totp-cli writes
/// 15, `age -p` 18.
pub const MAX_FACTOR: u8 = 18;
/// Highest one opened on request: a few seconds, 1 GiB.
pub const MAX_FACTOR_COSTLY: u8 = 20;

/// Opens an age file encrypted with a passphrase, when its work factor is at most `limit`.
fn age_decrypt_passphrase(
    bytes: &[u8],
    password: Option<&str>,
    limit: u8,
) -> Result<Zeroizing<Vec<u8>>> {
    let open = |password: &str, max: u8| {
        let dec = age::Decryptor::new(age::armor::ArmoredReader::new(bytes))
            .map_err(|e| Error::format(NAME, e))?;
        if !dec.is_scrypt() {
            return Err(Error::Unsupported(
                "age files for a public key (only passphrase-protected totp-cli files)".into(),
            ));
        }
        let mut id =
            age::scrypt::Identity::new(age::secrecy::SecretString::from(password.to_owned()));
        id.set_max_work_factor(max);
        Ok(dec.decrypt(std::iter::once(&id as &dyn age::Identity)))
    };
    // With no work allowed, age only reads the factor of the file.
    let factor = match open("", 0)? {
        Err(age::DecryptError::ExcessiveWork { required, .. }) => required,
        Err(e) => return Err(Error::format(NAME, e)),
        Ok(_) => return Err(Error::format(NAME, "no scrypt work factor")),
    };
    if factor > limit {
        return Err(Error::Costly {
            format: NAME,
            factor,
            limit,
        });
    }
    let password = password.ok_or(Error::NeedsPassword(NAME))?;
    let mut r = open(password, limit)?.map_err(|_| Error::Decrypt)?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out).map_err(|_| Error::Decrypt)?;
    Ok(out)
}

/// Reads a totp-cli credentials file (encrypted) or its JSON content.
pub fn import(bytes: &[u8], how: Options, mut out: Imported) -> Result<Imported> {
    let plain;
    let json: &[u8] = if bytes.trim_ascii_start().starts_with(b"[") {
        bytes
    } else {
        let limit = if how.allow_costly {
            MAX_FACTOR_COSTLY
        } else {
            MAX_FACTOR
        };
        plain = age_decrypt_passphrase(bytes, how.password, limit)?;
        &plain
    };
    let v: Value = serde_json::from_slice(json).map_err(|e| Error::format(NAME, e))?;
    for ns in v
        .as_array()
        .ok_or_else(|| Error::format(NAME, "not a list of namespaces"))?
    {
        let issuer = ns["name"].as_str().unwrap_or("");
        // An empty list is `null` in the files of totp-cli.
        let accounts: &[Value] = match &ns["accounts"] {
            Value::Null => &[],
            list => json_list(NAME, "accounts", list)?,
        };
        for acct in accounts {
            let name = acct["name"].as_str().unwrap_or("");
            let entry = (|| -> Result<Entry> {
                let mut e = Entry::new(
                    issuer,
                    name,
                    b32::decode(acct["token"].as_str().unwrap_or(""))?,
                );
                e.algorithm = json_algorithm(&acct["algorithm"])?;
                // 0 is how totp-cli writes "the default".
                e.digits = match json_number("length", &acct["length"], 0)? {
                    0 => e.digits,
                    n => n,
                };
                e.period = match json_number("time period", &acct["timePeriod"], 0)? {
                    0 => e.period,
                    n => n,
                };
                if let Some(p) = acct["prefix"].as_str().filter(|p| !p.is_empty()) {
                    e.note = format!("totp-cli prefix: {p}");
                }
                Ok(e)
            })();
            out.push(&format!("{issuer}.{name}"), entry);
        }
    }
    Ok(out)
}
