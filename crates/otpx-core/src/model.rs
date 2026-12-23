//! Accounts and the decrypted vault content.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::otp::{self, Algorithm};
use crate::{Error, Result, b32};

/// A hybrid logical timestamp: milliseconds, a counter for equal milliseconds and the device
/// that wrote it. Ordered by `(t, c, d)`, so every device picks the same winner.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Stamp {
    /// Unix time in milliseconds.
    pub t: u64,
    /// Tie-break counter within the same millisecond.
    #[serde(default)]
    pub c: u32,
    /// Device id.
    #[serde(default)]
    pub d: String,
}

impl Stamp {
    /// The next stamp after `last` at wall time `now_ms`, written by `device`.
    pub fn next(last: &Stamp, now_ms: u64, device: &str) -> Stamp {
        if now_ms > last.t {
            Stamp {
                t: now_ms,
                c: 0,
                d: device.to_owned(),
            }
        } else {
            Stamp {
                t: last.t,
                c: last.c.saturating_add(1),
                d: device.to_owned(),
            }
        }
    }
}

/// OTP type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Time-based (RFC 6238).
    #[default]
    Totp,
    /// Counter-based (RFC 4226).
    Hotp,
    /// Steam Guard (time-based, 5 characters).
    Steam,
}

impl Kind {
    /// Lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Totp => "totp",
            Kind::Hotp => "hotp",
            Kind::Steam => "steam",
        }
    }
}

/// Serializes the secret as canonical base32.
mod secret_b32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::b32::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        crate::b32::decode(&text).map_err(serde::de::Error::custom)
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One OTP account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Entry {
    /// Stable id (random, 128 bits, hex).
    #[zeroize(skip)]
    pub id: String,
    /// OTP type.
    #[zeroize(skip)]
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Service name ("GitHub").
    #[serde(default)]
    pub issuer: String,
    /// Account name ("me@example.com").
    #[serde(default)]
    pub account: String,
    /// Raw shared secret.
    #[serde(with = "secret_b32")]
    pub secret: Vec<u8>,
    /// HMAC algorithm.
    #[zeroize(skip)]
    #[serde(default)]
    pub algorithm: Algorithm,
    /// Code length (5 for Steam).
    pub digits: u8,
    /// TOTP period in seconds.
    #[serde(default = "default_period")]
    pub period: u32,
    /// HOTP counter: the next code to show.
    #[serde(default)]
    pub counter: u64,
    /// Free tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Free note.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    /// Shown first.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// Creation time (ms).
    #[serde(default)]
    pub created: u64,
    /// Last change.
    #[zeroize(skip)]
    #[serde(default)]
    pub updated: Stamp,
}

fn default_period() -> u32 {
    30
}

/// A code ready to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Code {
    /// The code.
    pub code: String,
    /// Seconds before it changes (0 for HOTP).
    pub remaining: u32,
    /// Period in seconds (0 for HOTP).
    pub period: u32,
}

impl Entry {
    /// A new TOTP entry with the defaults most services use (SHA-1, 6 digits, 30 s).
    pub fn new(issuer: &str, account: &str, secret: Vec<u8>) -> Entry {
        Entry {
            id: String::new(),
            kind: Kind::Totp,
            issuer: issuer.trim().to_owned(),
            account: account.trim().to_owned(),
            secret,
            algorithm: Algorithm::Sha1,
            digits: 6,
            period: 30,
            counter: 0,
            tags: Vec::new(),
            note: String::new(),
            favorite: false,
            created: 0,
            updated: Stamp::default(),
        }
    }

    /// Checks the fields; Steam entries are normalized to 5 characters, SHA-1, 30 s.
    pub fn validate(&mut self) -> Result<()> {
        if self.secret.is_empty() {
            return Err(Error::Entry("empty secret".into()));
        }
        if self.issuer.is_empty() && self.account.is_empty() {
            return Err(Error::Entry(
                "an issuer or an account name is needed".into(),
            ));
        }
        match self.kind {
            Kind::Steam => {
                self.digits = 5;
                self.algorithm = Algorithm::Sha1;
                self.period = 30;
            }
            Kind::Totp | Kind::Hotp => {
                if !(4..=10).contains(&self.digits) {
                    return Err(Error::Entry(format!(
                        "{} digits (expected 4 to 10)",
                        self.digits
                    )));
                }
                if self.kind == Kind::Totp && !(1..=86_400).contains(&self.period) {
                    return Err(Error::Entry(format!(
                        "period of {} s (expected 1 to 86400)",
                        self.period
                    )));
                }
            }
        }
        Ok(())
    }

    /// `Issuer (account)`, `Issuer` or `account`.
    pub fn label(&self) -> String {
        match (self.issuer.is_empty(), self.account.is_empty()) {
            (false, false) => format!("{} ({})", self.issuer, self.account),
            (false, true) => self.issuer.clone(),
            _ => self.account.clone(),
        }
    }

    /// The secret in base32.
    pub fn secret_b32(&self) -> String {
        b32::encode(&self.secret)
    }

    /// The code at `unix` seconds (HOTP: the code of the current counter).
    pub fn code_at(&self, unix: u64) -> Code {
        match self.kind {
            Kind::Totp => Code {
                code: otp::totp(&self.secret, unix, self.period, self.digits, self.algorithm),
                remaining: otp::remaining(unix, self.period),
                period: self.period,
            },
            Kind::Steam => Code {
                code: otp::steam(&self.secret, unix),
                remaining: otp::remaining(unix, 30),
                period: 30,
            },
            Kind::Hotp => Code {
                code: otp::hotp(&self.secret, self.counter, self.digits, self.algorithm),
                remaining: 0,
                period: 0,
            },
        }
    }

    /// The code of the next period (TOTP/Steam) or of the next counter (HOTP).
    pub fn next_code_at(&self, unix: u64) -> Code {
        match self.kind {
            Kind::Hotp => Code {
                code: otp::hotp(
                    &self.secret,
                    self.counter.saturating_add(1),
                    self.digits,
                    self.algorithm,
                ),
                remaining: 0,
                period: 0,
            },
            _ => {
                let p = if self.kind == Kind::Steam {
                    30
                } else {
                    self.period
                };
                let next = unix + u64::from(otp::remaining(unix, p));
                self.code_at(next)
            }
        }
    }

    /// True when `query` (case-insensitive) occurs in the issuer, account, tags or note,
    /// or is a prefix of the id.
    pub fn matches(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        self.id.starts_with(&q)
            || self.issuer.to_lowercase().contains(&q)
            || self.account.to_lowercase().contains(&q)
            || self.label().to_lowercase().contains(&q)
            || self.tags.iter().any(|t| t.to_lowercase().contains(&q))
            || self.note.to_lowercase().contains(&q)
    }

    /// Same account in another app's export: same secret, kind and parameters.
    pub fn same_account(&self, other: &Entry) -> bool {
        self.secret == other.secret
            && self.kind == other.kind
            && self.algorithm == other.algorithm
            && self.digits == other.digits
            && (self.kind == Kind::Hotp || self.period == other.period)
    }

    /// A copy without bookkeeping (id, stamps), as it travels in shares and exports.
    pub fn portable(&self) -> Entry {
        let mut e = self.clone();
        e.id = String::new();
        e.created = 0;
        e.updated = Stamp::default();
        e.favorite = false;
        e
    }
}

/// A deleted entry, kept so other devices delete it too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Id of the deleted entry.
    pub id: String,
    /// When it was deleted.
    pub deleted: Stamp,
    /// HOTP counter of the deleted entry, so a later edit that brings it back elsewhere
    /// cannot move the counter back.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub counter: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Prefix of the [`Tombstone`] ids that remember the counter of an HOTP secret its entry no
/// longer has: `hotp:<hash of the secret>:<entry id>`. Every version keeps, merges and syncs
/// them like any other tombstone (no entry has such an id).
const HOTP_MARK: &str = "hotp:";

/// The part of an HOTP marker's id that is the same for every entry with this secret.
fn hotp_mark(secret: &[u8]) -> String {
    let mut material = b"otpx hotp counter\0".to_vec();
    material.extend_from_slice(secret);
    let hash = crate::crypto::sha256_hex(&material);
    material.zeroize();
    format!("{HOTP_MARK}{hash}:")
}

/// What [`VaultData::add_unique`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// A new entry.
    New,
    /// The account was there with a lower HOTP counter: it moved on to the one given.
    Advanced,
    /// The account was already there: nothing changed.
    Same,
}

/// A `pqbox-max` KEM identity (ML-KEM-1024 + ECDH P-384), shared by every device of the vault
/// so shares sealed to it open anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    /// The pqbox KEM secret key (base64).
    pub secret: String,
    /// The pqbox KEM public key (base64), what others seal shares to.
    #[zeroize(skip)]
    pub public: String,
    /// Creation time (ms); the oldest identity is the one others encrypt to.
    #[zeroize(skip)]
    pub created: u64,
}

/// Synced preferences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Lock the web app after this many seconds without activity.
    #[serde(default = "default_auto_lock")]
    pub auto_lock_secs: u32,
    /// Clear the clipboard this many seconds after a copy.
    #[serde(default = "default_clipboard")]
    pub clipboard_clear_secs: u32,
    /// Last change.
    #[serde(default)]
    pub updated: Stamp,
}

fn default_auto_lock() -> u32 {
    300
}

fn default_clipboard() -> u32 {
    20
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            auto_lock_secs: default_auto_lock(),
            clipboard_clear_secs: default_clipboard(),
            updated: Stamp::default(),
        }
    }
}

/// The decrypted vault content.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultData {
    /// Accounts.
    #[serde(default)]
    pub entries: Vec<Entry>,
    /// Deletions still propagating.
    #[serde(default)]
    pub tombstones: Vec<Tombstone>,
    /// Sharing identities.
    #[serde(default)]
    pub identities: Vec<Identity>,
    /// Preferences.
    #[serde(default)]
    pub settings: Settings,
    /// Data keys this vault rotated away from, so a later rotation can be endorsed by each of
    /// them (devices still on an older key then accept it). Secret: only inside the content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<OldKey>,
}

/// A retired data key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct OldKey {
    /// Its key id.
    #[zeroize(skip)]
    pub id: String,
    /// The key (base64).
    pub key: String,
}

/// Random lowercase hex id of `bytes` bytes.
pub fn random_id(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    crate::crypto::fill_random(&mut buf)?;
    Ok(data_encoding::HEXLOWER.encode(&buf))
}

impl VaultData {
    /// The newest stamp in the data.
    pub fn max_stamp(&self) -> Stamp {
        let mut m = self.settings.updated.clone();
        for e in &self.entries {
            if e.updated > m {
                m = e.updated.clone();
            }
        }
        for t in &self.tombstones {
            if t.deleted > m {
                m = t.deleted.clone();
            }
        }
        m
    }

    /// A fresh stamp for a change made now by `device`.
    pub fn stamp(&self, now_ms: u64, device: &str) -> Stamp {
        Stamp::next(&self.max_stamp(), now_ms, device)
    }

    /// The lowest HOTP counter whose code was not given yet for this secret, as far as this vault
    /// knows: the highest counter of the entries that have it, and of those that had it.
    pub fn hotp_floor(&self, secret: &[u8]) -> u64 {
        let live = self
            .entries
            .iter()
            .filter(|e| e.kind == Kind::Hotp && e.secret == secret)
            .map(|e| e.counter)
            .max()
            .unwrap_or(0);
        if !self.tombstones.iter().any(|t| t.id.starts_with(HOTP_MARK)) {
            return live;
        }
        let mark = hotp_mark(secret);
        let gone = self.tombstones.iter().filter_map(|t| {
            let id = t.id.strip_prefix(&mark)?;
            // The entry may have moved on elsewhere before its deletion got there.
            let own = self.tombstones.iter().find(|x| x.id == id);
            Some(t.counter.max(own.map_or(0, |x| x.counter)))
        });
        gone.fold(live, u64::max)
    }

    /// Moves every HOTP entry to the highest counter known for its secret, so two entries of one
    /// account, or an account that came back under another id, never repeat a code. Counters
    /// merge on their own (the highest wins), so no stamp changes. Returns whether one moved.
    pub fn level_counters(&mut self) -> bool {
        let mut moved = false;
        for i in 0..self.entries.len() {
            if self.entries[i].kind == Kind::Hotp {
                let floor = self.hotp_floor(&self.entries[i].secret);
                moved |= self.entries[i].counter != floor;
                self.entries[i].counter = floor;
            }
        }
        moved
    }

    /// Remembers the counter of an HOTP entry that goes away (or gets another secret). Zero too:
    /// another device may have used codes of this entry, and the marker leads to its tombstone,
    /// where a merge puts the highest counter.
    fn mark_counter(&mut self, entry: &Entry, deleted: Stamp) {
        if entry.kind != Kind::Hotp {
            return;
        }
        let id = format!("{}{}", hotp_mark(&entry.secret), entry.id);
        self.tombstones.retain(|t| t.id != id);
        self.tombstones.push(Tombstone {
            id,
            deleted,
            counter: entry.counter,
        });
    }

    /// Adds an entry (validated, with a new id and stamps). Returns its id. An HOTP counter
    /// already used for this secret is not used again: the entry starts after it.
    pub fn add(&mut self, mut entry: Entry, now_ms: u64, device: &str) -> Result<String> {
        entry.validate()?;
        entry.id = random_id(16)?;
        entry.created = now_ms;
        entry.updated = self.stamp(now_ms, device);
        let id = entry.id.clone();
        self.entries.push(entry);
        self.level_counters();
        Ok(id)
    }

    /// Adds `entry` unless an entry for the same account exists. An HOTP account that comes with
    /// a higher counter moves on to it: the codes before it were used elsewhere. That is not an
    /// edit, so what another device changed in the account stays.
    pub fn add_unique(&mut self, entry: Entry, now_ms: u64, device: &str) -> Result<Added> {
        if let Some(e) = self.entries.iter_mut().find(|e| e.same_account(&entry)) {
            if e.kind != Kind::Hotp || entry.counter <= e.counter {
                return Ok(Added::Same);
            }
            e.counter = entry.counter;
            self.level_counters();
            return Ok(Added::Advanced);
        }
        self.add(entry, now_ms, device)?;
        Ok(Added::New)
    }

    /// Brings `old`, an entry of an earlier state of this vault, back as it was, with its id.
    /// Used HOTP codes stay used: the counter is the highest one known. Returns whether
    /// anything changed.
    pub fn restore(&mut self, old: &Entry, now_ms: u64, device: &str) -> Result<bool> {
        let mut back = old.clone();
        if let Some(current) = self.entries.iter().find(|e| e.id == old.id) {
            back.created = current.created;
            back.updated = current.updated.clone();
            back.counter = back.counter.max(current.counter);
            if back.kind == Kind::Hotp {
                back.counter = back.counter.max(self.hotp_floor(&back.secret));
            }
            if back == *current {
                return Ok(false);
            }
            self.update(back, now_ms, device)?;
            return Ok(true);
        }
        // A new stamp, so it wins over the deletion everywhere.
        back.updated = self.stamp(now_ms, device);
        // Versions before the markers left the counter in the tombstone of the entry only.
        if let Some(t) = self.tombstones.iter().find(|t| t.id == old.id) {
            back.counter = back.counter.max(t.counter);
        }
        self.tombstones.retain(|t| t.id != old.id);
        self.entries.push(back);
        self.level_counters();
        Ok(true)
    }

    /// Replaces the entry with the same id (validated, new stamp).
    pub fn update(&mut self, mut entry: Entry, now_ms: u64, device: &str) -> Result<()> {
        entry.validate()?;
        let stamp = self.stamp(now_ms, device);
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == entry.id)
            .ok_or_else(|| Error::Entry(format!("no entry with id {}", entry.id)))?;
        // A counter left alone goes up with the ones known for the secret; a lower one asked for
        // is refused.
        if entry.kind == Kind::Hotp && entry.counter != self.entries[pos].counter {
            // A merge keeps the highest counter of the entry too, whatever its secret was.
            let own = match self.entries[pos].kind {
                Kind::Hotp => self.entries[pos].counter,
                _ => 0,
            };
            let floor = self.hotp_floor(&entry.secret).max(own);
            if entry.counter < floor {
                return Err(Error::Entry(format!(
                    "an HOTP counter only moves forward (it is at {floor}): every device keeps the highest one"
                )));
            }
        }
        entry.created = self.entries[pos].created;
        entry.updated = stamp.clone();
        let old = std::mem::replace(&mut self.entries[pos], entry);
        let now = &self.entries[pos];
        if now.kind != Kind::Hotp || now.secret != old.secret {
            self.mark_counter(&old, stamp);
        }
        self.level_counters();
        Ok(())
    }

    /// Deletes an entry, leaving a tombstone. Returns the removed entry.
    pub fn remove(&mut self, id: &str, now_ms: u64, device: &str) -> Result<Entry> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| Error::Entry(format!("no entry with id {id}")))?;
        let deleted = self.stamp(now_ms, device);
        let entry = self.entries.remove(pos);
        self.tombstones.retain(|t| t.id != id);
        self.tombstones.push(Tombstone {
            id: id.to_owned(),
            deleted: deleted.clone(),
            counter: entry.counter,
        });
        self.mark_counter(&entry, deleted);
        Ok(entry)
    }

    /// HOTP: the current code, its counter moved on so it is not given again.
    pub fn use_hotp(&mut self, id: &str) -> Result<Code> {
        self.level_counters();
        let code = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| Error::Entry(format!("no entry with id {id}")))?
            .code_at(0);
        self.advance_counter(id)?;
        Ok(code)
    }

    /// HOTP: moves to the next counter and returns the new current code. Counters merge on their
    /// own (the highest wins): using a code is not an edit of the account, so no stamp changes.
    pub fn advance_counter(&mut self, id: &str) -> Result<Code> {
        let e = self
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or_else(|| Error::Entry(format!("no entry with id {id}")))?;
        if e.kind != Kind::Hotp {
            return Err(Error::Entry("only HOTP entries have a counter".into()));
        }
        e.counter = e.counter.saturating_add(1);
        let code = e.code_at(0);
        self.level_counters();
        Ok(code)
    }

    /// Entries matching `query`, favorites first, then by label.
    pub fn find(&self, query: &str) -> Vec<&Entry> {
        let mut v: Vec<&Entry> = self.entries.iter().filter(|e| e.matches(query)).collect();
        sort_entries(&mut v);
        v
    }

    /// The single entry `query` designates: an exact id or label wins over partial matches.
    pub fn resolve(&self, query: &str) -> std::result::Result<&Entry, Vec<&Entry>> {
        let q = query.trim().to_lowercase();
        let exact: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| {
                e.id == q
                    || e.label().to_lowercase() == q
                    || e.issuer.to_lowercase() == q
                    || e.account.to_lowercase() == q
            })
            .collect();
        if exact.len() == 1 {
            return Ok(exact[0]);
        }
        let found = if exact.is_empty() {
            self.find(query)
        } else {
            exact
        };
        if found.len() == 1 {
            Ok(found[0])
        } else {
            Err(found)
        }
    }

    /// The identity others encrypt to (the oldest one).
    pub fn primary_identity(&self) -> Option<&Identity> {
        self.identities
            .iter()
            .min_by_key(|i| (i.created, &i.public))
    }
}

/// Favorites first, then issuer, account and id (case-insensitive).
pub fn sort_entries(v: &mut [&Entry]) {
    v.sort_by(|a, b| {
        b.favorite
            .cmp(&a.favorite)
            .then_with(|| a.issuer.to_lowercase().cmp(&b.issuer.to_lowercase()))
            .then_with(|| a.account.to_lowercase().cmp(&b.account.to_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(issuer: &str, account: &str) -> Entry {
        Entry::new(issuer, account, b"12345678901234567890".to_vec())
    }

    #[test]
    fn add_update_remove() {
        let mut v = VaultData::default();
        let id = v.add(entry("GitHub", "me"), 1000, "a").unwrap();
        assert_eq!(v.entries[0].updated.t, 1000);
        let mut e = v.entries[0].clone();
        e.note = "work".into();
        // A clock that went backwards still yields a newer stamp.
        v.update(e, 500, "a").unwrap();
        assert!(
            v.entries[0].updated
                > Stamp {
                    t: 1000,
                    c: 0,
                    d: "a".into()
                }
        );
        assert_eq!(v.entries[0].created, 1000);
        v.remove(&id, 2000, "a").unwrap();
        assert!(v.entries.is_empty());
        assert_eq!(v.tombstones.len(), 1);
    }

    #[test]
    fn resolve_prefers_exact() {
        let mut v = VaultData::default();
        v.add(entry("Git", "me"), 1, "a").unwrap();
        v.add(entry("GitHub", "me"), 2, "a").unwrap();
        assert_eq!(v.resolve("git").unwrap().issuer, "Git");
        assert!(v.resolve("me").is_err());
        assert!(v.resolve("nothing").unwrap_err().is_empty());
    }

    #[test]
    fn duplicates_are_skipped() {
        let mut v = VaultData::default();
        assert_eq!(v.add_unique(entry("A", "x"), 1, "a").unwrap(), Added::New);
        assert_eq!(v.add_unique(entry("B", "y"), 2, "a").unwrap(), Added::Same);
    }

    #[test]
    fn hotp_counter() {
        let mut v = VaultData::default();
        let mut e = entry("Bank", "me");
        e.kind = Kind::Hotp;
        let id = v.add(e, 1, "a").unwrap();
        assert_eq!(v.entries[0].code_at(0).code, "755224");
        assert_eq!(v.advance_counter(&id).unwrap().code, "287082");
    }

    #[test]
    fn hotp_counter_cannot_go_back() {
        let mut v = VaultData::default();
        let mut e = entry("Bank", "me");
        e.kind = Kind::Hotp;
        e.counter = 9;
        let id = v.add(e, 1, "a").unwrap();
        let mut lower = v.entries[0].clone();
        lower.counter = 3;
        assert!(v.update(lower, 2, "a").is_err());
        let mut higher = v.entries[0].clone();
        higher.counter = 12;
        v.update(higher, 3, "a").unwrap();
        assert_eq!(v.entries.iter().find(|e| e.id == id).unwrap().counter, 12);
    }

    fn hotp(issuer: &str, counter: u64) -> Entry {
        let mut e = entry(issuer, "me");
        e.kind = Kind::Hotp;
        e.counter = counter;
        e
    }

    #[test]
    fn a_deleted_account_comes_back_after_its_used_codes() {
        let mut v = VaultData::default();
        let id = v.add(hotp("Bank", 7), 1, "a").unwrap();
        let snapshot = v.entries[0].clone();
        v.remove(&id, 2, "a").unwrap();
        // Another export of the account, older than what was used here.
        let second = v.add(hotp("Bank", 3), 3, "a").unwrap();
        assert_eq!(v.entries[0].counter, 7);
        let used = v.use_hotp(&second).unwrap();
        assert_eq!(used.code, snapshot.code_at(0).code);
        // The snapshot's entry has another id.
        assert!(v.restore(&snapshot, 5, "a").unwrap());
        v.remove(&second, 6, "a").unwrap();
        assert_eq!(
            (v.entries[0].id.as_str(), v.entries[0].counter),
            (id.as_str(), 8)
        );
        assert_ne!(v.use_hotp(&id).unwrap().code, used.code);
        // Its own id again, after a deletion that a merge moved on.
        v.remove(&id, 8, "a").unwrap();
        assert!(v.restore(&snapshot, 9, "a").unwrap());
        assert_eq!(v.entries[0].counter, 9);
        // The deletions made by older versions left the counter with the entry's id only.
        v.remove(&id, 10, "a").unwrap();
        v.tombstones.retain(|t| !t.id.starts_with(HOTP_MARK));
        assert!(v.restore(&snapshot, 11, "a").unwrap());
        assert_eq!(v.entries[0].counter, 9);
    }

    #[test]
    fn two_entries_of_one_hotp_account_never_repeat_a_code() {
        let mut v = VaultData::default();
        let a = v.add(hotp("Bank", 0), 1, "a").unwrap();
        // Not "the same account" for an import: 8 digits.
        let mut twin = hotp("Bank", 0);
        twin.digits = 8;
        let b = v.add(twin, 2, "a").unwrap();
        v.use_hotp(&a).unwrap();
        v.use_hotp(&b).unwrap();
        assert!(v.entries.iter().all(|e| e.counter == 2));
        // Another secret has its own counter.
        let mut other = hotp("Bank", 0);
        other.secret = b"another secret, 20 b".to_vec();
        v.add(other, 5, "a").unwrap();
        assert_eq!(v.entries[2].counter, 0);
    }

    #[test]
    fn an_import_with_a_higher_counter_moves_the_account_on() {
        let mut v = VaultData::default();
        v.add(hotp("Bank", 4), 1, "a").unwrap();
        assert_eq!(v.add_unique(hotp("Bank", 2), 2, "a").unwrap(), Added::Same);
        assert_eq!(v.entries[0].counter, 4);
        assert_eq!(
            v.add_unique(hotp("Other name", 6), 3, "a").unwrap(),
            Added::Advanced
        );
        assert_eq!((v.entries.len(), v.entries[0].counter), (1, 6));
        assert_eq!(v.entries[0].updated.t, 1);
    }

    #[test]
    fn a_change_of_type_or_secret_does_not_forget_the_counter() {
        let mut v = VaultData::default();
        v.add(hotp("Bank", 5), 1, "a").unwrap();
        let mut e = v.entries[0].clone();
        e.kind = Kind::Totp;
        e.counter = 0;
        v.update(e.clone(), 2, "a").unwrap();
        e.kind = Kind::Hotp;
        v.update(e.clone(), 3, "a").unwrap();
        assert_eq!(v.entries[0].counter, 5);
        e = v.entries[0].clone();
        e.secret = b"another secret, 20 b".to_vec();
        e.counter = 9;
        v.update(e.clone(), 4, "a").unwrap();
        e.secret = b"12345678901234567890".to_vec();
        e.counter = 6;
        assert!(v.update(e.clone(), 5, "a").is_err());
        e.kind = Kind::Totp;
        v.update(e.clone(), 6, "a").unwrap();
        e.kind = Kind::Hotp;
        e.counter = 4;
        assert!(v.update(e.clone(), 7, "a").is_err());
        e.counter = 5;
        v.update(e, 8, "a").unwrap();
        assert_eq!(v.entries[0].counter, 5);
    }

    #[test]
    fn a_deletion_that_missed_uses_elsewhere_still_counts_them() {
        let mut here = VaultData::default();
        let id = here.add(hotp("Bank", 0), 1, "a").unwrap();
        let mut there = here.clone();
        for _ in 0..4 {
            there.use_hotp(&id).unwrap();
        }
        here.use_hotp(&id).unwrap();
        here.remove(&id, 8, "a").unwrap();
        let mut both = crate::merge::merge(&here, &there, 9);
        assert!(both.entries.is_empty());
        both.add(hotp("Bank", 0), 10, "a").unwrap();
        assert_eq!(both.entries[0].counter, 4);
    }

    #[test]
    fn moving_a_counter_is_not_an_edit_of_the_account() {
        let mut here = VaultData::default();
        let id = here.add(hotp("Bank", 2), 1, "a").unwrap();
        let mut there = here.clone();
        let mut renamed = here.entries[0].clone();
        renamed.issuer = "My bank".into();
        renamed.note = "branch 12".into();
        here.update(renamed, 2, "a").unwrap();
        // Later, without that change: an older list that is further on, then a code.
        assert_eq!(
            there.add_unique(hotp("Bank", 5), 3, "b").unwrap(),
            Added::Advanced
        );
        there.use_hotp(&id).unwrap();
        for both in [
            crate::merge::merge(&here, &there, 5),
            crate::merge::merge(&there, &here, 5),
        ] {
            let e = &both.entries[0];
            assert_eq!(
                (e.issuer.as_str(), e.note.as_str(), e.counter),
                ("My bank", "branch 12", 6)
            );
        }
    }

    #[test]
    fn a_deletion_of_an_unused_account_still_counts_uses_elsewhere() {
        let mut here = VaultData::default();
        let id = here.add(hotp("Bank", 0), 1, "a").unwrap();
        let mut there = here.clone();
        let used = there.use_hotp(&id).unwrap();
        here.remove(&id, 3, "a").unwrap();
        for (a, b) in [(&here, &there), (&there, &here)] {
            let mut both = crate::merge::merge(a, b, 4);
            assert!(both.entries.is_empty());
            // The account again, from its first QR code.
            let back = both.add(hotp("Bank", 0), 5, "a").unwrap();
            assert_ne!(both.use_hotp(&back).unwrap().code, used.code);
        }
    }

    #[test]
    fn validation() {
        let mut e = entry("A", "");
        e.digits = 12;
        assert!(e.validate().is_err());
        let mut s = entry("Steam", "me");
        s.kind = Kind::Steam;
        s.digits = 6;
        s.validate().unwrap();
        assert_eq!(s.digits, 5);
        assert!(Entry::new("", "", vec![1]).validate().is_err());
    }
}
