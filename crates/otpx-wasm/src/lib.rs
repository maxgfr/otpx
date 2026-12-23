//! otpx in the browser: a thin wasm-bindgen layer over `otpx-core`, so the web app runs the
//! very same code as the CLI for OTP, crypto, merge, formats, QR and shares. Structured
//! values cross the boundary as JSON strings.

use otpx_core::formats::{self, ExportFormat, Format};
use otpx_core::model::{Added, Entry, Kind, Settings, sort_entries};
use otpx_core::vault::{KeyringChange, Trust, Unlocked, VaultFile};
use otpx_core::{share, uri};
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

fn err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn ms(now: f64) -> u64 {
    if now.is_finite() && now > 0.0 {
        now as u64
    } else {
        0
    }
}

/// Version of the core.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Hex SHA-256 (pqbox) of `text`: the version of a synced file, to detect changes.
#[wasm_bindgen(js_name = contentVersion)]
pub fn content_version(text: &str) -> String {
    otpx_core::crypto::sha256_hex(text.as_bytes())
}

/// True when `text` is an otpx vault file.
#[wasm_bindgen(js_name = isVault)]
pub fn is_vault(text: &str) -> bool {
    VaultFile::sniff(text) && VaultFile::parse(text).is_ok()
}

/// Id of a vault file.
#[wasm_bindgen(js_name = vaultId)]
pub fn vault_id(text: &str) -> Result<String, JsError> {
    Ok(VaultFile::parse(text).map_err(err)?.id)
}

/// `[[credentialId, prfSalt], …]` of the passkeys that open a vault file.
#[wasm_bindgen]
pub fn passkeys(text: &str) -> Result<String, JsError> {
    Ok(json!(VaultFile::parse(text).map_err(err)?.passkeys()).to_string())
}

/// QR codes found in an RGBA frame (camera).
#[wasm_bindgen(js_name = decodeQrRgba)]
pub fn decode_qr_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<String, JsError> {
    Ok(json!(otpx_core::qr::decode_rgba(width, height, rgba).map_err(err)?).to_string())
}

/// QR codes found in an image file.
#[wasm_bindgen(js_name = decodeQrImage)]
pub fn decode_qr_image(bytes: &[u8]) -> Result<String, JsError> {
    Ok(json!(otpx_core::qr::decode_image(bytes).map_err(err)?).to_string())
}

/// An SVG QR code of `text`.
#[wasm_bindgen(js_name = qrSvg)]
pub fn qr_svg(text: &str) -> Result<String, JsError> {
    otpx_core::qr::svg(text).map_err(err)
}

/// Whether a share link needs a passphrase.
#[wasm_bindgen(js_name = linkNeedsPassphrase)]
pub fn link_needs_passphrase(link: &str) -> bool {
    share::link_needs_passphrase(link)
}

fn entry_json(e: &Entry) -> Value {
    json!({
        "id": e.id, "issuer": e.issuer, "account": e.account, "label": e.label(),
        "type": e.kind.as_str(), "algorithm": e.algorithm.as_str(), "digits": e.digits,
        "period": e.period, "counter": e.counter, "tags": e.tags, "note": e.note,
        "favorite": e.favorite, "created": e.created,
    })
}

/// Opens a share link: `{entries: [...], device, expires, share}` (the share kept for
/// [`Vault::add_shared`]).
#[wasm_bindgen(js_name = openLink)]
pub fn open_link(link: &str, passphrase: Option<String>, now: f64) -> Result<String, JsError> {
    let s = share::open_link(link, passphrase.as_deref(), ms(now)).map_err(err)?;
    Ok(json!({
        "entries": s.entries.iter().map(entry_json).collect::<Vec<_>>(),
        "device": s.device,
        "expires": s.expires,
        "share": serde_json::to_string(&s).map_err(err)?,
    })
    .to_string())
}

/// The QR codes missing from the Google transfers of `batches` (those of several imports, as a
/// JSON array): `[{codes: [numbers from 1], of}]`.
#[wasm_bindgen(js_name = missingCodes)]
pub fn missing_codes(batches: &str) -> Result<String, JsError> {
    let read: Vec<formats::Batch> = serde_json::from_str(batches).map_err(err)?;
    Ok(json!(formats::missing_codes(&read)).to_string())
}

/// Every export format: `[[name, description], …]`.
#[wasm_bindgen(js_name = exportFormats)]
pub fn export_formats() -> String {
    json!(
        ExportFormat::ALL
            .iter()
            .map(|(n, _, d)| [*n, *d])
            .collect::<Vec<_>>()
    )
    .to_string()
}

/// Whether the vault file still has the device slot `name`.
#[wasm_bindgen(js_name = hasDevice)]
pub fn has_device(file: &str, name: &str) -> bool {
    VaultFile::parse(file).is_ok_and(|f| f.device_slot(name).is_some())
}

/// An open vault.
#[wasm_bindgen]
pub struct Vault {
    inner: Unlocked,
    recovery: Option<String>,
}

fn opened(inner: Unlocked) -> Vault {
    Vault {
        inner,
        recovery: None,
    }
}

#[wasm_bindgen]
impl Vault {
    /// A new vault.
    pub fn create(password: &str, now: f64, device: &str) -> Result<Vault, JsError> {
        let c = Unlocked::create(password, ms(now), device).map_err(err)?;
        let mut inner = c.vault;
        inner
            .data
            .identities
            .push(share::new_identity(ms(now)).map_err(err)?);
        Ok(Vault {
            inner,
            recovery: Some(c.recovery_code),
        })
    }

    /// Opens a vault file with the master password.
    #[wasm_bindgen(js_name = unlockPassword)]
    pub fn unlock_password(file: &str, password: &str) -> Result<Vault, JsError> {
        Ok(opened(
            VaultFile::parse(file)
                .map_err(err)?
                .unlock_password(password)
                .map_err(err)?,
        ))
    }

    /// Opens a vault file with the recovery code.
    #[wasm_bindgen(js_name = unlockRecovery)]
    pub fn unlock_recovery(file: &str, code: &str) -> Result<Vault, JsError> {
        Ok(opened(
            VaultFile::parse(file)
                .map_err(err)?
                .unlock_recovery(code)
                .map_err(err)?,
        ))
    }

    /// Opens a vault file with a passkey's PRF output.
    #[wasm_bindgen(js_name = unlockPasskey)]
    pub fn unlock_passkey(file: &str, credential: &str, prf: &[u8]) -> Result<Vault, JsError> {
        Ok(opened(
            VaultFile::parse(file)
                .map_err(err)?
                .unlock_passkey(credential, prf)
                .map_err(err)?,
        ))
    }

    /// Opens a vault file with a device key (and its PIN). Throws `no-slot` when this device's
    /// quick unlock was removed; any other error is a wrong PIN or key.
    #[wasm_bindgen(js_name = unlockDevice)]
    pub fn unlock_device(
        file: &str,
        name: &str,
        key: &[u8],
        pin: Option<String>,
    ) -> Result<Vault, JsError> {
        let f = VaultFile::parse(file).map_err(err)?;
        if f.device_slot(name).is_none() {
            return Err(err("no-slot"));
        }
        Ok(opened(
            f.unlock_device(name, key, pin.as_deref()).map_err(err)?,
        ))
    }

    /// The recovery code of a vault just created (once).
    #[wasm_bindgen(js_name = takeRecoveryCode)]
    pub fn take_recovery_code(&mut self) -> Option<String> {
        self.recovery.take()
    }

    /// Vault id.
    pub fn id(&self) -> String {
        self.inner.id.clone()
    }

    /// Id of the current vault key (changes when the key rotates).
    #[wasm_bindgen(js_name = keyId)]
    pub fn key_id(&self) -> String {
        self.inner.key_id().to_owned()
    }

    /// The encrypted vault file.
    pub fn seal(&self) -> Result<String, JsError> {
        Ok(self.inner.seal().map_err(err)?.to_json())
    }

    /// Accounts, sorted (favorites first), without secrets.
    pub fn entries(&self) -> String {
        let mut v: Vec<&Entry> = self.inner.data.entries.iter().collect();
        sort_entries(&mut v);
        json!(v.iter().map(|e| entry_json(e)).collect::<Vec<_>>()).to_string()
    }

    /// Current codes: `[{id, code, remaining, period, next}]` at `now` seconds.
    pub fn codes(&self, now_secs: f64) -> String {
        let t = ms(now_secs);
        json!(self
            .inner
            .data
            .entries
            .iter()
            .map(|e| {
                let c = e.code_at(t);
                let next = (e.kind != Kind::Hotp).then(|| e.next_code_at(t).code);
                json!({ "id": e.id, "code": c.code, "remaining": c.remaining, "period": c.period, "next": next })
            })
            .collect::<Vec<_>>())
        .to_string()
    }

    /// HOTP: the code to use now, and the counter moves on.
    #[wasm_bindgen(js_name = useHotp)]
    pub fn use_hotp(&mut self, id: &str, now: f64, device: &str) -> Result<String, JsError> {
        let c = self.inner.data.use_hotp(id, ms(now), device).map_err(err)?;
        Ok(c.code)
    }

    /// Adds every account found in `text` (URIs, transfer links).
    #[wasm_bindgen(js_name = addText)]
    pub fn add_text(&mut self, text: &str, now: f64, device: &str) -> Result<String, JsError> {
        let got = formats::import(text.as_bytes(), Format::Uris, None).map_err(err)?;
        self.absorb_import(got, now, device)
    }

    /// Adds an account from fields `{issuer, account, secret, type, algorithm, digits, period, counter, tags, note}`.
    #[wasm_bindgen(js_name = addManual)]
    pub fn add_manual(&mut self, fields: &str, now: f64, device: &str) -> Result<String, JsError> {
        let v: Value = serde_json::from_str(fields).map_err(err)?;
        let secret = otpx_core::b32::decode(v["secret"].as_str().unwrap_or("")).map_err(err)?;
        let mut e = Entry::new(
            v["issuer"].as_str().unwrap_or(""),
            v["account"].as_str().unwrap_or(""),
            secret,
        );
        apply(&mut e, &v)?;
        if self.inner.data.entries.iter().any(|x| x.same_account(&e)) {
            return Err(err("this account is already in the vault"));
        }
        self.inner.data.add(e, ms(now), device).map_err(err)
    }

    /// Changes an account: `{id, issuer?, account?, tags?, note?, favorite?, digits?, period?, algorithm?, counter?}`.
    pub fn update(&mut self, fields: &str, now: f64, device: &str) -> Result<(), JsError> {
        let v: Value = serde_json::from_str(fields).map_err(err)?;
        let id = v["id"].as_str().unwrap_or("");
        let mut e = self
            .inner
            .data
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .ok_or_else(|| err("no such account"))?;
        if let Some(s) = v["issuer"].as_str() {
            e.issuer = s.trim().to_owned();
        }
        if let Some(s) = v["account"].as_str() {
            e.account = s.trim().to_owned();
        }
        apply(&mut e, &v)?;
        self.inner.data.update(e, ms(now), device).map_err(err)
    }

    /// Deletes an account.
    pub fn remove(&mut self, id: &str, now: f64, device: &str) -> Result<(), JsError> {
        self.inner
            .data
            .remove(id, ms(now), device)
            .map(|_| ())
            .map_err(err)
    }

    /// The `otpauth://` URI of an account (for its QR code).
    pub fn uri(&self, id: &str) -> Result<String, JsError> {
        let e = self
            .inner
            .data
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| err("no such account"))?;
        Ok(uri::to_uri(e))
    }

    /// The base32 secret of an account (shown on demand).
    pub fn secret(&self, id: &str) -> Result<String, JsError> {
        let e = self
            .inner
            .data
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| err("no such account"))?;
        Ok(e.secret_b32())
    }

    /// Imports a file of any supported format: `{format, added, duplicates, advanced, skipped,
    /// batches, missing}` (see [`missing_codes`] for the last two). `advanced` are the duplicates
    /// whose HOTP counter moved on: the vault changed, save it.
    /// Errors starting with `needs-password:` ask for the backup's password.
    #[wasm_bindgen(js_name = importBytes)]
    pub fn import_bytes(
        &mut self,
        bytes: &[u8],
        format: &str,
        password: Option<String>,
        now: f64,
        device: &str,
    ) -> Result<String, JsError> {
        let f = Format::parse(format).unwrap_or(Format::Auto);
        let got = formats::import(bytes, f, password.as_deref()).map_err(|e| match e {
            otpx_core::Error::NeedsPassword(w) => err(format!("needs-password:{w}")),
            otpx_core::Error::Costly { factor, .. }
                if factor <= formats::totpcli::MAX_FACTOR_COSTLY =>
            {
                err(format!(
                    "{e}; the command line can open it: `otpx import --allow-costly FILE`"
                ))
            }
            e => err(e),
        })?;
        self.absorb_import(got, now, device)
    }

    fn absorb_import(
        &mut self,
        got: formats::Imported,
        now: f64,
        device: &str,
    ) -> Result<String, JsError> {
        let missing = formats::missing_codes(&got.batches);
        let (mut added, mut dup, mut advanced) = (0, 0, 0);
        for e in got.entries {
            match self
                .inner
                .data
                .add_unique(e, ms(now), device)
                .map_err(err)?
            {
                Added::New => added += 1,
                Added::Same => dup += 1,
                Added::Advanced => {
                    dup += 1;
                    advanced += 1;
                }
            }
        }
        Ok(json!({ "format": got.format, "added": added, "duplicates": dup, "advanced": advanced, "skipped": got.skipped, "batches": got.batches, "missing": missing }).to_string())
    }

    /// Exports accounts (`ids` JSON array, empty for all) in `format`; `password` encrypts Aegis.
    pub fn export(
        &self,
        format: &str,
        ids: &str,
        password: Option<String>,
        now: f64,
    ) -> Result<String, JsError> {
        if format == "otpx" {
            if !ids.trim().is_empty() {
                return Err(err("the otpx format is the whole vault, not some accounts"));
            }
            return self.seal();
        }
        let picked = self.pick(ids)?;
        let f =
            ExportFormat::parse(format).ok_or_else(|| err(format!("unknown format {format}")))?;
        if f == ExportFormat::Paper {
            return formats::paper::export(&picked, None, ms(now)).map_err(err);
        }
        formats::export(&picked, f, password.as_deref(), ms(now)).map_err(err)
    }

    /// What an export would leave out: `{tags: ["label [tag, …]"], notes: [label]}`.
    pub fn dropped(&self, format: &str, ids: &str) -> Result<String, JsError> {
        let f =
            ExportFormat::parse(format).ok_or_else(|| err(format!("unknown format {format}")))?;
        Ok(json!(formats::dropped(&self.pick(ids)?, f)).to_string())
    }

    /// Google Authenticator transfer URIs (one per QR code) and the labels left out.
    #[wasm_bindgen(js_name = googleTransfer)]
    pub fn google_transfer(&self, ids: &str) -> Result<String, JsError> {
        let picked = self.pick(ids)?;
        Ok(json!({ "codes": formats::google::export(&picked).map_err(err)?, "left_out": formats::google::not_exportable(&picked) }).to_string())
    }

    fn pick(&self, ids: &str) -> Result<Vec<Entry>, JsError> {
        let ids: Vec<String> = if ids.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(ids).map_err(err)?
        };
        let mut v: Vec<Entry> = self
            .inner
            .data
            .entries
            .iter()
            .filter(|e| ids.is_empty() || ids.contains(&e.id))
            .cloned()
            .collect();
        v.sort_by_key(|e| e.label().to_lowercase());
        Ok(v)
    }

    /// Merges another copy of this vault (from a remote): `{changed, differs, keyring}`.
    /// `changed` when it brought something, `differs` when the remote needs the merged result,
    /// `keyring` when the password, recovery code or devices changed elsewhere. Throws
    /// `other-vault`; `key-changed` (re-keyed by a device holding this key: unlock the remote
    /// file with the current password, then `absorbRotated`); `key-changed-concurrent` (both
    /// re-keyed: same, after the user confirms both changes were theirs); `untrusted-key`
    /// (a new key nothing here vouches for: refuse).
    pub fn absorb(&mut self, file: &str, now: f64) -> Result<String, JsError> {
        let f = VaultFile::parse(file).map_err(err)?;
        if f.id != self.inner.id {
            return Err(err("other-vault: the remote holds another vault"));
        }
        match f.trust(&self.inner) {
            Trust::Same => {}
            Trust::Stale => {
                return Ok(
                    json!({ "changed": false, "differs": true, "keyring": false }).to_string(),
                );
            }
            Trust::Endorsed => return Err(err("key-changed")),
            Trust::Concurrent => return Err(err("key-changed-concurrent")),
            Trust::Untrusted => return Err(err("untrusted-key")),
        }
        let other = f.unlock_dek(self.inner.dek()).map_err(err)?;
        let before = (self.inner.data.clone(), self.inner.keyring.clone());
        let change = self.inner.absorb(&other, ms(now)).map_err(err)?;
        let changed = before.0 != self.inner.data || before.1 != self.inner.keyring;
        let differs = self.inner.data != other.data || self.inner.keyring != other.keyring;
        Ok(json!({ "changed": changed, "differs": differs, "keyring": change == KeyringChange::Adopted }).to_string())
    }

    /// Ways to unlock that taking `newer`'s keyring would add (JSON array of labels): show them
    /// and ask before [`Vault::absorb_rotated`].
    #[wasm_bindgen(js_name = keyringChanges)]
    pub fn keyring_changes(&self, newer: &Vault, now: f64) -> String {
        json!(self.inner.keyring_changes(&newer.inner, ms(now))).to_string()
    }

    /// Takes a copy re-keyed elsewhere (opened with the current password); this vault's
    /// entries and slots are kept, and it moves to the new key (or a fresh one when both
    /// re-keyed).
    #[wasm_bindgen(js_name = absorbRotated)]
    pub fn absorb_rotated(&mut self, newer: &Vault, now: f64, device: &str) -> Result<(), JsError> {
        self.inner
            .absorb_rotated(&newer.inner, ms(now), device)
            .map(|_| ())
            .map_err(err)
    }

    /// Changes the master password (the key rotates).
    #[wasm_bindgen(js_name = setPassword)]
    pub fn set_password(&mut self, password: &str, now: f64, device: &str) -> Result<(), JsError> {
        self.inner
            .set_password(password, ms(now), device)
            .map_err(err)
    }

    /// Makes a new recovery code (returned; the key rotates).
    #[wasm_bindgen(js_name = resetRecovery)]
    pub fn reset_recovery(&mut self, now: f64, device: &str) -> Result<String, JsError> {
        self.inner.reset_recovery(ms(now), device).map_err(err)
    }

    /// Adds a passkey slot.
    #[wasm_bindgen(js_name = addPasskey)]
    pub fn add_passkey(
        &mut self,
        credential: &str,
        prf_salt: &str,
        prf: &[u8],
        label: &str,
        now: f64,
        device: &str,
    ) -> Result<String, JsError> {
        self.inner
            .add_passkey(credential, prf_salt, prf, label, ms(now), device)
            .map_err(err)
    }

    /// Removes a slot (not the last password; the key rotates).
    #[wasm_bindgen(js_name = removeSlot)]
    pub fn remove_slot(&mut self, id: &str, now: f64, device: &str) -> Result<(), JsError> {
        self.inner.remove_slot(id, ms(now), device).map_err(err)
    }

    /// Adds (or replaces) the quick-unlock slot `name`; returns the device key to keep.
    #[wasm_bindgen(js_name = addDevice)]
    pub fn add_device(
        &mut self,
        name: &str,
        label: &str,
        pin: Option<String>,
        now: f64,
        device: &str,
    ) -> Result<Vec<u8>, JsError> {
        Ok(self
            .inner
            .add_device(name, label, pin.as_deref(), ms(now), device)
            .map_err(err)?
            .to_vec())
    }

    /// Removes the quick-unlock slot `name` (the key rotates). Returns whether it existed.
    #[wasm_bindgen(js_name = removeDevice)]
    pub fn remove_device(&mut self, name: &str, now: f64, device: &str) -> Result<bool, JsError> {
        self.inner.remove_device(name, ms(now), device).map_err(err)
    }

    /// Slots: `[{id, type, label, created, credential, device}]`.
    pub fn slots(&self) -> String {
        json!(self
            .inner
            .keyring
            .slots
            .iter()
            .map(|s| json!({ "id": s.id, "type": s.kind, "label": s.label, "created": s.created, "credential": s.credential, "device": s.device }))
            .collect::<Vec<_>>())
        .to_string()
    }

    /// Encrypts device-local data (sync settings, tokens).
    #[wasm_bindgen(js_name = sealLocal)]
    pub fn seal_local(&self, plain: &str) -> Result<String, JsError> {
        self.inner.seal_local(plain.as_bytes()).map_err(err)
    }

    /// Decrypts device-local data.
    #[wasm_bindgen(js_name = openLocal)]
    pub fn open_local(&self, sealed: &str) -> Result<String, JsError> {
        let p = self.inner.open_local(sealed).map_err(err)?;
        String::from_utf8(p.to_vec()).map_err(err)
    }

    /// A share link for the accounts `ids` (JSON array).
    #[wasm_bindgen(js_name = shareLink)]
    pub fn share_link(
        &self,
        base: &str,
        ids: &str,
        expires: f64,
        passphrase: Option<String>,
    ) -> Result<String, JsError> {
        let picked = self.pick(ids)?;
        if picked.is_empty() {
            return Err(err("choose at least one account"));
        }
        share::create_link(
            base,
            &share::Share::accounts(&picked, ms(expires)),
            passphrase.as_deref().filter(|p| !p.is_empty()),
        )
        .map_err(err)
    }

    /// A device setup link carrying `device` (JSON), passphrase required.
    #[wasm_bindgen(js_name = deviceLink)]
    pub fn device_link(
        &self,
        base: &str,
        device: &str,
        expires: f64,
        passphrase: &str,
    ) -> Result<String, JsError> {
        if passphrase.chars().count() < 6 {
            return Err(err("use a passphrase of 6 characters or more"));
        }
        let d: Value = serde_json::from_str(device).map_err(err)?;
        let s = share::Share {
            v: 1,
            entries: Vec::new(),
            device: Some(d),
            expires: ms(expires),
            note: String::new(),
        };
        share::create_link(base, &s, Some(passphrase)).map_err(err)
    }

    /// Adds the accounts of a share opened with [`open_link`] (its `share` field).
    #[wasm_bindgen(js_name = addShared)]
    pub fn add_shared(
        &mut self,
        share_json: &str,
        now: f64,
        device: &str,
    ) -> Result<String, JsError> {
        let s: share::Share = serde_json::from_str(share_json).map_err(err)?;
        let got = formats::Imported {
            format: "share",
            entries: s.entries,
            ..Default::default()
        };
        self.absorb_import(got, now, device)
    }

    /// Opens a share box (pqbox sealed boxes) with this vault's identities and adds its
    /// accounts.
    #[wasm_bindgen(js_name = receiveBox)]
    pub fn receive_box(&mut self, text: &str, now: f64, device: &str) -> Result<String, JsError> {
        let s = share::box_decrypt(&self.inner.data.identities, text.as_bytes(), ms(now))
            .map_err(err)?;
        let got = formats::Imported {
            format: "share box",
            entries: s.entries,
            ..Default::default()
        };
        self.absorb_import(got, now, device)
    }

    /// The share box of accounts `ids` for `recipients` (JSON array of base64 pqbox-max KEM
    /// public keys).
    #[wasm_bindgen(js_name = shareBox)]
    pub fn share_box(&self, ids: &str, recipients: &str) -> Result<String, JsError> {
        let picked = self.pick(ids)?;
        let r: Vec<String> = serde_json::from_str(recipients).map_err(err)?;
        let refs: Vec<&str> = r.iter().map(String::as_str).collect();
        share::box_encrypt(&refs, &share::Share::accounts(&picked, 0)).map_err(err)
    }

    /// This vault's public key for share boxes (a base64 pqbox-max KEM public key, created on
    /// first use).
    pub fn identity(&mut self, now: f64) -> Result<String, JsError> {
        if self.inner.data.identities.is_empty() {
            let id = share::new_identity(ms(now)).map_err(err)?;
            self.inner.data.identities.push(id);
        }
        Ok(self
            .inner
            .data
            .primary_identity()
            .map(|i| i.public.clone())
            .unwrap_or_default())
    }

    /// Synced settings `{auto_lock_secs, clipboard_clear_secs}`.
    pub fn settings(&self) -> String {
        let s = &self.inner.data.settings;
        json!({ "auto_lock_secs": s.auto_lock_secs, "clipboard_clear_secs": s.clipboard_clear_secs }).to_string()
    }

    /// Changes synced settings.
    #[wasm_bindgen(js_name = setSettings)]
    pub fn set_settings(&mut self, fields: &str, now: f64, device: &str) -> Result<(), JsError> {
        let v: Value = serde_json::from_str(fields).map_err(err)?;
        let stamp = self.inner.data.stamp(ms(now), device);
        let cur = &self.inner.data.settings;
        let n = |k: &str, d: u32| {
            v[k].as_u64()
                .and_then(|x| u32::try_from(x).ok())
                .unwrap_or(d)
        };
        self.inner.data.settings = Settings {
            auto_lock_secs: n("auto_lock_secs", cur.auto_lock_secs).clamp(30, 86_400),
            clipboard_clear_secs: n("clipboard_clear_secs", cur.clipboard_clear_secs).min(600),
            updated: stamp,
        };
        Ok(())
    }
}

fn apply(e: &mut Entry, v: &Value) -> Result<(), JsError> {
    if let Some(k) = v["type"].as_str() {
        e.kind = match k {
            "totp" => Kind::Totp,
            "hotp" => Kind::Hotp,
            "steam" => Kind::Steam,
            _ => return Err(err("type is totp, hotp or steam")),
        };
    }
    if let Some(a) = v["algorithm"].as_str() {
        e.algorithm = otpx_core::Algorithm::parse(a)
            .ok_or_else(|| err("algorithm is SHA1, SHA256 or SHA512"))?;
    }
    if let Some(d) = v["digits"].as_u64() {
        e.digits = u8::try_from(d).map_err(err)?;
    }
    if let Some(p) = v["period"].as_u64() {
        e.period = u32::try_from(p).map_err(err)?;
    }
    if let Some(c) = v["counter"].as_u64() {
        e.counter = c;
    }
    if let Some(t) = v["tags"].as_array() {
        e.tags = t
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_owned()))
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(n) = v["note"].as_str() {
        e.note = n.to_owned();
    }
    if let Some(f) = v["favorite"].as_bool() {
        e.favorite = f;
    }
    e.validate().map_err(err)
}
