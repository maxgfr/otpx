//! `otpauth://` Key URIs (Google's Key Uri Format, plus the `steam` type of Aegis and
//! `encoder=steam` of KeePassXC).

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use crate::model::{Entry, Kind};
use crate::otp::Algorithm;
use crate::{Error, Result, b32};

/// Characters kept as is in URI components.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b'@');

fn decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

fn encode(text: &str) -> String {
    utf8_percent_encode(text, COMPONENT).to_string()
}

/// The issuer and the account of a label, still encoded. `issuer` is the parameter (empty when
/// there is none): it says where the account starts, whatever either of them holds. Without it, a
/// `:` written as is ends the issuer, then the first encoded one does.
fn split_label(label: &str, issuer: &str) -> (String, String) {
    let whole = decode(label);
    let after_issuer = whole
        .strip_prefix(issuer)
        .filter(|_| !issuer.is_empty())
        .and_then(|rest| rest.strip_prefix(':'));
    if let Some(account) = after_issuer {
        return (issuer.to_owned(), account.trim().to_owned());
    }
    let (first, account) = match label.split_once(':') {
        Some((i, a)) => (decode(i), decode(a)),
        None => match whole.split_once(':') {
            Some((i, a)) => (i.to_owned(), a.to_owned()),
            None => (String::new(), whole),
        },
    };
    let issuer = if issuer.is_empty() {
        first.trim()
    } else {
        issuer
    };
    (issuer.to_owned(), account.trim().to_owned())
}

/// Parses one `otpauth://` URI.
pub fn parse(uri: &str) -> Result<Entry> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("otpauth://")
        .or_else(|| {
            uri.get(..10)
                .filter(|p| p.eq_ignore_ascii_case("otpauth://"))
                .map(|_| &uri[10..])
        })
        .ok_or_else(|| Error::Uri("does not start with otpauth://".into()))?;
    let (kind_s, rest) = rest
        .split_once('/')
        .ok_or_else(|| Error::Uri("missing type (totp or hotp)".into()))?;
    let mut kind = match kind_s.to_ascii_lowercase().as_str() {
        "totp" => Kind::Totp,
        "hotp" => Kind::Hotp,
        "steam" => Kind::Steam,
        other => return Err(Error::Uri(format!("unknown type {other:?}"))),
    };
    let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut issuer = String::new();
    let mut secret = None;
    let mut entry = Entry::new("", "", Vec::new());
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        // A `+` is a space in a query, but not in the label, which is a path.
        let v = decode(&v.replace('+', "%20"));
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(b32::decode(&v)?),
            "issuer" => {
                if !v.trim().is_empty() {
                    issuer = v.trim().to_owned();
                }
            }
            "algorithm" => {
                entry.algorithm = Algorithm::parse(&v)
                    .ok_or_else(|| Error::Uri(format!("unknown algorithm {v:?}")))?;
            }
            "digits" => {
                entry.digits = v
                    .parse()
                    .map_err(|_| Error::Uri(format!("digits {v:?} is not a number")))?;
            }
            "period" => {
                entry.period = v
                    .parse()
                    .map_err(|_| Error::Uri(format!("period {v:?} is not a number")))?;
            }
            "counter" => {
                entry.counter = v
                    .parse()
                    .map_err(|_| Error::Uri(format!("counter {v:?} is not a number")))?;
            }
            "encoder" if v.eq_ignore_ascii_case("steam") => kind = Kind::Steam,
            _ => {}
        }
    }
    let (issuer, account) = split_label(label, &issuer);
    entry.kind = kind;
    entry.issuer = issuer;
    entry.account = account;
    entry.secret = secret.ok_or_else(|| Error::Uri("missing secret".into()))?;
    if entry.issuer.is_empty() && entry.account.is_empty() {
        entry.account = "unnamed".into();
    }
    entry.validate()?;
    Ok(entry)
}

/// The `otpauth://` URI of an entry (what authenticator apps scan).
pub fn to_uri(e: &Entry) -> String {
    let label = if e.issuer.is_empty() && e.account.contains(':') {
        // No issuer: said with an empty one, or the account would be read as one.
        format!(":{}", encode(&e.account))
    } else if e.issuer.is_empty() {
        encode(&e.account)
    } else {
        format!("{}:{}", encode(&e.issuer), encode(&e.account))
    };
    let mut q = format!("secret={}", b32::encode(&e.secret));
    if !e.issuer.is_empty() {
        q.push_str(&format!("&issuer={}", encode(&e.issuer)));
    }
    match e.kind {
        Kind::Steam => {
            // Aegis and Authenticator Pro read `steam`; KeePassXC reads `encoder=steam`.
            return format!("otpauth://steam/{label}?{q}&encoder=steam");
        }
        Kind::Hotp => q.push_str(&format!("&counter={}", e.counter)),
        Kind::Totp => {}
    }
    q.push_str(&format!(
        "&algorithm={}&digits={}",
        e.algorithm.as_str(),
        e.digits
    ));
    if e.kind == Kind::Totp {
        q.push_str(&format!("&period={}", e.period));
    }
    format!("otpauth://{}/{label}?{q}", e.kind.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_example() {
        let e =
            parse("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
                .unwrap();
        assert_eq!(e.issuer, "Example");
        assert_eq!(e.account, "alice@google.com");
        assert_eq!((e.digits, e.period, e.algorithm), (6, 30, Algorithm::Sha1));
    }

    #[test]
    fn full_parameters_and_round_trip() {
        let e = parse("otpauth://hotp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=8&counter=7").unwrap();
        assert_eq!(e.kind, Kind::Hotp);
        assert_eq!(e.issuer, "ACME Co");
        assert_eq!(e.account, "john.doe@email.com");
        assert_eq!(
            (e.digits, e.counter, e.algorithm),
            (8, 7, Algorithm::Sha256)
        );
        let again = parse(&to_uri(&e)).unwrap();
        assert_eq!(again, e);
    }

    #[test]
    fn a_colon_in_a_name_stays_where_it_was() {
        for (issuer, account) in [
            ("ACME:West", "Zoé"),
            ("ACME", "West:Zoé"),
            ("ACME", "ACME:x"),
            ("", "West:Zoé"),
            ("", "a - b"),
            ("a:b:c", ""),
            ("100% & co?", "x#y/z=1+1"),
        ] {
            let e = Entry::new(issuer, account, vec![1, 2, 3]);
            let uri = to_uri(&e);
            let back = parse(&uri).unwrap();
            assert_eq!(
                (back.issuer.as_str(), back.account.as_str()),
                (issuer, account),
                "{uri}"
            );
        }
        // Other apps: the separator encoded, a label without the issuer, another issuer in it.
        for (label, param, issuer, account) in [
            ("ACME%3Ame", "", "ACME", "me"),
            ("ACME%3Ame", "&issuer=ACME", "ACME", "me"),
            ("ACME%3AWest:me", "", "ACME:West", "me"),
            ("me", "&issuer=ACME", "ACME", "me"),
            ("acme:me", "&issuer=ACME", "ACME", "me"),
            ("ACME:%20me", "&issuer=ACME", "ACME", "me"),
        ] {
            let e = parse(&format!("otpauth://totp/{label}?secret=JBSWY3DP{param}")).unwrap();
            assert_eq!(
                (e.issuer.as_str(), e.account.as_str()),
                (issuer, account),
                "{label} {param}"
            );
        }
    }

    #[test]
    fn steam_and_quirks() {
        let e = parse("otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&encoder=steam").unwrap();
        assert_eq!((e.kind, e.digits), (Kind::Steam, 5));
        assert_eq!(parse(&to_uri(&e)).unwrap(), e);
        // Lowercase secret, `+` for spaces, issuer only in the parameter.
        let q = parse("OTPAUTH://TOTP/me?secret=jbswy3dpehpk3pxp&issuer=My+Bank").unwrap();
        assert_eq!((q.issuer.as_str(), q.account.as_str()), ("My Bank", "me"));
        // In the label (a path) a `+` is a plus: plus-addressed emails keep it.
        let p = parse("otpauth://totp/GitHub:me+work@x.org?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(p.account, "me+work@x.org");
        assert!(parse("otpauth://totp/x").is_err());
        assert!(parse("https://example.com").is_err());
        assert!(parse("otpauth://xotp/x?secret=JBSWY3DP").is_err());
    }
}
