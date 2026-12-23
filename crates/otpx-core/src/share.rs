//! Sharing accounts (or a device setup) outside the vault. All the cryptography is
//! [pqbox](https://github.com/maxgfr/pqbox)'s.
//!
//! * **Links**: `https://…/otpx/#s=3.<ciphertext>.<key>`. Everything is in the URL
//!   fragment, which browsers never send to the server; the key is random per link and the
//!   ciphertext is a pqbox XChaCha20-Poly1305 one. An optional passphrase (sent another way) is
//!   mixed into the key with Argon2id. Without a server, a link cannot be destroyed after use:
//!   the expiry is checked when it opens.
//! * **Boxes**: pqbox sealed boxes (`pqbox-max`: ML-KEM-1024 + ECDH P-384, HKDF-SHA-256,
//!   XChaCha20-Poly1305) to a vault's public key (`otpx id`), one base64 line per recipient,
//!   readable by `otpx receive`. Inside each box, a format version byte ([`BOX_VERSION`])
//!   precedes the JSON.
//! * QR codes of single accounts live in [`crate::qr`] and [`crate::uri`].

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{self, b64url, unb64};
use crate::model::{Entry, Identity};
use crate::{Error, Result};

/// Where links point by default.
pub const DEFAULT_BASE: &str = "https://otpx.maxgfr.fr/";

/// What a share carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    /// Payload version (1).
    pub v: u32,
    /// Accounts (without vault bookkeeping).
    #[serde(default)]
    pub entries: Vec<Entry>,
    /// A device setup (sync remotes, tokens) for `otpx link`, opaque to the core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<serde_json::Value>,
    /// Expiry (ms since the epoch), 0 for none.
    #[serde(default)]
    pub expires: u64,
    /// A note from the sender.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

impl Share {
    /// A share of `entries` expiring at `expires` (0: never).
    pub fn accounts(entries: &[Entry], expires: u64) -> Share {
        Share {
            v: 1,
            entries: entries.iter().map(Entry::portable).collect(),
            device: None,
            expires,
            note: String::new(),
        }
    }

    fn check(self, now_ms: u64) -> Result<Share> {
        if self.v != 1 {
            return Err(Error::format(
                "share",
                format!("version {} (update otpx)", self.v),
            ));
        }
        if self.expires != 0 && now_ms > self.expires {
            return Err(Error::Expired);
        }
        Ok(self)
    }
}

const AAD: &[u8] = b"otpx/v3/share-link";

/// Version byte in front of the JSON inside a share box.
pub const BOX_VERSION: u8 = 3;

fn link_key(raw: &[u8], passphrase: Option<(&str, &[u8])>) -> Result<crypto::Key> {
    match passphrase {
        None => Ok(crypto::hkdf(raw, b"", b"otpx/v3/share-link-key")),
        Some((pass, salt)) => {
            let stretched = crypto::argon2id(pass.as_bytes(), salt)?;
            let ikm = Zeroizing::new([raw, stretched.as_ref()].concat());
            Ok(crypto::hkdf(
                &ikm,
                salt,
                b"otpx/v3/share-link-passphrase-key",
            ))
        }
    }
}

/// A share link under `base` (e.g. [`DEFAULT_BASE`]).
pub fn create_link(base: &str, share: &Share, passphrase: Option<&str>) -> Result<String> {
    let raw = Zeroizing::new(crypto::random_bytes(32)?);
    let salt = crypto::new_salt();
    let pass = passphrase.filter(|p| !p.is_empty());
    let key = link_key(&raw, pass.map(|p| (p, salt.as_slice())))?;
    let plain = Zeroizing::new(serde_json::to_vec(share).expect("share serializes"));
    let blob = b64url(&crypto::seal(&key, AAD, &plain)?);
    let base = base.split('#').next().unwrap_or(base);
    Ok(match pass {
        None => format!("{base}#s=3.{blob}.{}", b64url(&raw)),
        Some(_) => format!("{base}#s=3p.{}.{blob}.{}", b64url(&salt), b64url(&raw)),
    })
}

/// True when the link needs a passphrase.
pub fn link_needs_passphrase(link: &str) -> bool {
    fragment(link).is_some_and(|f| f.starts_with("3p."))
}

fn fragment(link: &str) -> Option<&str> {
    let frag = link.split_once('#').map_or(link, |(_, f)| f);
    frag.split('&').find_map(|p| p.strip_prefix("s="))
}

/// Opens a share link (or just its fragment).
pub fn open_link(link: &str, passphrase: Option<&str>, now_ms: u64) -> Result<Share> {
    let f = fragment(link.trim()).ok_or_else(|| Error::format("share link", "no #s= part"))?;
    let parts: Vec<&str> = f.split('.').collect();
    let (salt, blob, raw) = match parts.as_slice() {
        ["3", blob, raw] => (None, *blob, *raw),
        ["3p", salt, blob, raw] => (Some(unb64(salt)?), *blob, *raw),
        [v, ..] if v.starts_with('1') || v.starts_with('2') => {
            return Err(Error::format(
                "share link",
                "made by an older otpx: ask for a new link",
            ));
        }
        _ => return Err(Error::format("share link", "truncated or unknown version")),
    };
    let raw = Zeroizing::new(unb64(raw)?);
    let key = match &salt {
        None => link_key(&raw, None)?,
        Some(s) => {
            let p = passphrase
                .filter(|p| !p.is_empty())
                .ok_or(Error::NeedsPassword("share link"))?;
            link_key(&raw, Some((p, s)))?
        }
    };
    let plain = crypto::open(&key, AAD, &unb64(blob)?)?;
    let share: Share = serde_json::from_slice(&plain).map_err(|e| Error::format("share", e))?;
    // A device setup redirects sync: never accept one that anyone holding the link could open.
    if share.device.is_some() && salt.is_none() {
        return Err(Error::format(
            "share link",
            "a device link must be protected by a passphrase",
        ));
    }
    share.check(now_ms)
}

/// A new `pqbox-max` KEM identity (base64 pqbox encodings).
pub fn new_identity(now_ms: u64) -> Result<Identity> {
    let sk = crypto::new_kem_key()?;
    Ok(Identity {
        secret: crypto::b64(&sk.to_bytes()),
        public: crypto::b64(&sk.public_key().to_bytes()),
        created: now_ms,
    })
}

/// Checks a recipient: a `pqbox-max` KEM public key in base64 (as `otpx id` or
/// `pqbox keygen kem` print it).
pub fn parse_recipient(text: &str) -> Result<pqbox::kem::PublicKey> {
    let bytes = unb64(text.trim()).map_err(|_| Error::format("public key", "not base64"))?;
    crypto::kem_public(&bytes)
}

/// The pqbox sealed boxes of `bytes`' lines (base64), if that is what they are.
fn boxes(text: &str) -> Option<Vec<Vec<u8>>> {
    let out: Vec<Vec<u8>> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| {
            unb64(l)
                .ok()
                .filter(|b| b.starts_with(b"PQB") && b.get(4) == Some(&0x21))
        })
        .collect::<Option<_>>()?;
    (!out.is_empty()).then_some(out)
}

/// True when `text` looks like a share made by [`box_encrypt`] (pqbox sealed boxes).
pub fn is_box(text: &str) -> bool {
    boxes(text).is_some()
}

/// Encrypts a share to each recipient: one pqbox sealed box per line, in base64.
pub fn box_encrypt(recipients: &[&str], share: &Share) -> Result<String> {
    let rs: Vec<pqbox::kem::PublicKey> = recipients
        .iter()
        .map(|r| parse_recipient(r))
        .collect::<Result<_>>()?;
    if rs.is_empty() {
        return Err(Error::Entry("no recipient".into()));
    }
    let mut plain = Zeroizing::new(vec![BOX_VERSION]);
    plain.extend(serde_json::to_vec(share).expect("share serializes"));
    let mut out = String::new();
    for r in &rs {
        out.push_str(&crypto::b64(&crypto::seal_to(r, &plain)?));
        out.push('\n');
    }
    Ok(out)
}

/// Opens a share made by [`box_encrypt`] with any of `identities`.
pub fn box_decrypt(identities: &[Identity], data: &[u8], now_ms: u64) -> Result<Share> {
    let keys: Vec<pqbox::kem::SecretKey> = identities
        .iter()
        .filter_map(|i| unb64(&i.secret).ok())
        .filter_map(|b| crypto::kem_secret(&b).ok())
        .collect();
    if keys.is_empty() {
        return Err(Error::Entry(
            "this vault has no identity yet (`otpx id`)".into(),
        ));
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::format("share box", "not text"))?;
    let boxes = boxes(text).ok_or_else(|| Error::format("share box", "not a pqbox sealed box"))?;
    for b in &boxes {
        for k in &keys {
            if let Ok(plain) = crypto::open_box(k, b) {
                let Some((&BOX_VERSION, json)) = plain.split_first() else {
                    return Err(Error::format(
                        "share box",
                        "unknown version (made by another otpx version)",
                    ));
                };
                let share: Share =
                    serde_json::from_slice(json).map_err(|e| Error::format("share", e))?;
                return share.check(now_ms);
            }
        }
    }
    Err(Error::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Share {
        Share::accounts(&[Entry::new("GitHub", "me", vec![1, 2, 3, 4, 5])], 0)
    }

    #[test]
    fn link_round_trip() {
        let link = create_link(DEFAULT_BASE, &sample(), None).unwrap();
        assert!(link.starts_with("https://otpx.maxgfr.fr/#s=3."));
        assert!(!link_needs_passphrase(&link));
        assert_eq!(open_link(&link, None, 1).unwrap(), sample());
        let frag = link.split_once('#').unwrap().1;
        assert_eq!(open_link(frag, None, 1).unwrap(), sample());
        // The address of the web app before it had its own domain.
        let old = format!("https://maxgfr.github.io/otpx/#{frag}");
        assert_eq!(open_link(&old, None, 1).unwrap(), sample());
        let mut bad = link.clone();
        bad.pop();
        bad.push(if link.ends_with('A') { 'B' } else { 'A' });
        assert!(open_link(&bad, None, 1).is_err());
    }

    #[test]
    fn passphrase_and_expiry() {
        let mut s = sample();
        s.expires = 100;
        let link = create_link(DEFAULT_BASE, &s, Some("tulip")).unwrap();
        assert!(link_needs_passphrase(&link));
        assert!(matches!(
            open_link(&link, None, 1),
            Err(Error::NeedsPassword(_))
        ));
        assert!(open_link(&link, Some("rose"), 1).is_err());
        assert_eq!(open_link(&link, Some("tulip"), 99).unwrap(), s);
        assert!(matches!(
            open_link(&link, Some("tulip"), 101),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn device_links_need_a_passphrase() {
        let s = Share {
            v: 1,
            entries: Vec::new(),
            device: Some(serde_json::json!({"remotes": []})),
            expires: 0,
            note: String::new(),
        };
        let open = create_link(DEFAULT_BASE, &s, None).unwrap();
        assert!(open_link(&open, None, 1).is_err());
        let locked = create_link(DEFAULT_BASE, &s, Some("pass phrase")).unwrap();
        assert!(open_link(&locked, Some("pass phrase"), 1).is_ok());
    }

    #[test]
    fn box_round_trip() {
        let me = new_identity(1).unwrap();
        let other = new_identity(2).unwrap();
        let text = box_encrypt(&[&me.public], &sample()).unwrap();
        assert!(is_box(&text));
        assert_eq!(text.lines().count(), 1);
        assert_eq!(
            box_decrypt(&[other.clone(), me.clone()], text.as_bytes(), 1).unwrap(),
            sample()
        );
        assert!(matches!(
            box_decrypt(std::slice::from_ref(&other), text.as_bytes(), 1),
            Err(Error::Decrypt)
        ));
        // Two recipients: one box each, both open.
        let both = box_encrypt(&[&me.public, &other.public], &sample()).unwrap();
        assert_eq!(both.lines().count(), 2);
        assert!(box_decrypt(std::slice::from_ref(&other), both.as_bytes(), 1).is_ok());
        assert!(box_decrypt(std::slice::from_ref(&me), both.as_bytes(), 1).is_ok());
        // Tampering is refused.
        let mut raw = unb64(text.trim()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        let bad = crypto::b64(&raw);
        assert!(box_decrypt(std::slice::from_ref(&me), bad.as_bytes(), 1).is_err());
        assert!(parse_recipient("age1nope").is_err());
        assert!(parse_recipient(&crypto::b64(b"PQB not a key")).is_err());
        assert!(!is_box("hello"));
    }

    #[test]
    fn old_links_are_refused() {
        for f in ["s=1.abc.def", "s=2.abc.def", "s=2p.salt.abc.def"] {
            assert!(
                open_link(&format!("https://otpx.maxgfr.fr/#{f}"), None, 1)
                    .unwrap_err()
                    .to_string()
                    .contains("older otpx"),
                "{f}"
            );
        }
        assert!(open_link("#s=9.abc.def", None, 1).is_err());
    }

    /// A box whose content does not start with this format's version byte (an otpx 0.3 box
    /// held bare JSON) is refused, not misread.
    #[test]
    fn boxes_of_another_version_are_refused() {
        let me = new_identity(1).unwrap();
        let pk = parse_recipient(&me.public).unwrap();
        let bare = serde_json::to_vec(&sample()).unwrap();
        let old = crypto::b64(&crypto::seal_to(&pk, &bare).unwrap());
        let e = box_decrypt(std::slice::from_ref(&me), old.as_bytes(), 1).unwrap_err();
        assert!(e.to_string().contains("version"), "{e}");
    }
}
