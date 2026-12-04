//! otpx's cryptography, all through [pqbox](https://github.com/maxgfr/pqbox) and its default
//! suite `pqbox-max`: ML-KEM-1024 + ECDH P-384 key encapsulation, sealed boxes (KEM +
//! HKDF-SHA-256 + XChaCha20-Poly1305), XChaCha20-Poly1305 and AES-256-GCM, HKDF-SHA-256,
//! HMAC-SHA-256, SHA-256 and Argon2id.
//!
//! What stays outside pqbox is imposed by others: the RFC 4226/6238 HMACs of the OTP codes
//! ([`crate::otp`]) and the key derivations of other apps' backups ([`crate::formats`]).

use pqbox::Suite;
use pqbox::aead::Algorithm as Aead;
use pqbox::kem;
use rand_core::UnwrapErr;
use zeroize::Zeroizing;

use crate::{Error, Result};

/// A 256-bit key, wiped on drop.
pub type Key = Zeroizing<[u8; 32]>;

/// The suite of every key otpx makes.
pub const SUITE: Suite = Suite::Max;

/// The system CSPRNG (`crypto.getRandomValues` in browsers), as pqbox takes it.
pub fn rng() -> UnwrapErr<getrandom::SysRng> {
    UnwrapErr(getrandom::SysRng)
}

/// Fills `buf` from the system random source.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// `n` random bytes.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    fill_random(&mut v)?;
    Ok(v)
}

/// A random 256-bit key.
pub fn random_key() -> Result<Key> {
    let mut k = Zeroizing::new([0u8; 32]);
    fill_random(k.as_mut())?;
    Ok(k)
}

/// Maps a pqbox failure: anything that fails to authenticate or parse reads as a wrong key or
/// modified data.
fn decrypt_err(_: pqbox::Error) -> Error {
    Error::Decrypt
}

/// Argon2id salt length (pqbox's).
pub const SALT_LEN: usize = pqbox::password::SALT_LEN;

/// The Argon2id costs of the current formats (vault v3, share links v3): pqbox's defaults,
/// 64 MiB, 3 passes, 1 lane. They are a constant of the format version and are never read from
/// stored data, so a file cannot lower them (or ask for gigabytes); a new cost means a new
/// format version.
pub const ARGON2: pqbox::password::Params = pqbox::password::Params {
    m_cost: pqbox::password::DEFAULT_M_COST,
    t_cost: pqbox::password::DEFAULT_T_COST,
    p_cost: pqbox::password::DEFAULT_P_COST,
};

/// What this build derives with: [`ARGON2`], except in this crate's own unit tests.
#[cfg(not(test))]
const ARGON2_IN_USE: pqbox::password::Params = ARGON2;
#[cfg(test)]
const ARGON2_IN_USE: pqbox::password::Params = pqbox::password::Params {
    m_cost: 64,
    t_cost: 1,
    p_cost: 1,
};

/// A fresh random Argon2id salt (pqbox).
pub fn new_salt() -> Vec<u8> {
    pqbox::password::generate_salt(&mut rng()).to_vec()
}

/// Argon2id (pqbox `password::derive_key`, the format's fixed costs) of `secret` with `salt`
/// (16 bytes) into a 256-bit key.
pub fn argon2id(secret: &[u8], salt: &[u8]) -> Result<Key> {
    argon2id_with(secret, salt, ARGON2_IN_USE)
}

fn argon2id_with(secret: &[u8], salt: &[u8], params: pqbox::password::Params) -> Result<Key> {
    if salt.len() != SALT_LEN {
        return Err(Error::format("vault", "Argon2 salt is not 16 bytes"));
    }
    let key = pqbox::password::derive_key(secret, salt, params, 32)
        .map_err(|e| Error::format("vault", format!("Argon2: {e}")))?;
    let out: [u8; 32] = key
        .as_bytes()
        .try_into()
        .map_err(|_| Error::format("vault", "Argon2: unexpected output length"))?;
    Ok(Zeroizing::new(out))
}

/// HMAC-SHA-256 (pqbox) of `msg` with `key`.
pub fn hmac(key: &[u8], msg: &[u8]) -> Result<[u8; 32]> {
    pqbox::kdf::hmac_sha256(key, msg).map_err(|e| Error::format("HMAC", e))
}

/// HKDF-SHA-256 (pqbox) of `ikm` with `salt` and `info` into `out`.
pub fn hkdf_into(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    pqbox::kdf::hkdf_sha256_into(ikm, salt, &[info], out).map_err(|e| Error::format("HKDF", e))
}

/// HKDF-SHA-256 (pqbox) of `ikm` with `salt` and `info` into a 256-bit key.
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8]) -> Key {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_into(ikm, salt, info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA-256 output length");
    out
}

/// SHA-256 (pqbox).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    pqbox::hash::sha256(data)
}

/// Lowercase hex SHA-256 (pqbox), for content versions and fingerprints.
pub fn sha256_hex(data: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(&sha256(data))
}

/// Encrypts `plain` with `key` (XChaCha20-Poly1305, random 192-bit nonce) into a pqbox AEAD
/// ciphertext: `header || nonce || ciphertext || tag`, the header bound as associated data.
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    pqbox::aead::encrypt(Aead::XChaCha20Poly1305, key, plain, aad, &mut rng())
        .map_err(|e| Error::format("encryption", e))
}

/// Decrypts what [`seal`] produced (XChaCha20-Poly1305 only).
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // `"PQB" || version || type || cipher`: refuse anything but the cipher otpx writes.
    if sealed.get(5) != Some(&(Aead::XChaCha20Poly1305 as u8)) {
        return Err(Error::Decrypt);
    }
    pqbox::aead::decrypt(key, sealed, aad).map_err(decrypt_err)
}

/// AES-256-GCM decryption (pqbox) of `ct || tag` with a 12-byte nonce (other apps' backups).
pub fn aes_gcm_open(key: &[u8], nonce: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let key: &[u8; 32] = key.try_into().map_err(|_| Error::Decrypt)?;
    pqbox::aead::decrypt_raw(Aead::Aes256Gcm, key, nonce, b"", ct).map_err(decrypt_err)
}

/// AES-256-GCM encryption (pqbox) with a random 12-byte nonce: `(nonce, ct || tag)`.
pub fn aes_gcm_seal(key: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let key: &[u8; 32] = key.try_into().map_err(|_| Error::Decrypt)?;
    let nonce = random_bytes(pqbox::aead::AES_GCM_NONCE_LEN)?;
    let ct = pqbox::aead::encrypt_raw(Aead::Aes256Gcm, key, &nonce, b"", plain)
        .map_err(|e| Error::format("AES-GCM", e))?;
    Ok((nonce, ct))
}

/// Raw secret-key length of a `pqbox-max` KEM key: ML-KEM-1024 seed (64) + P-384 scalar (48).
const KEM_SEED_LEN: usize = pqbox::kem::MLKEM_SEED_LEN + pqbox::kem::P384_SCALAR_LEN;

/// A `pqbox-max` KEM key derived from high-entropy `material` (HKDF-SHA-256 with `info`):
/// the ML-KEM-1024 seed and the P-384 scalar both come from it, so the same material always
/// gives the same key pair.
pub fn kem_key_from(material: &[u8], info: &[u8]) -> Result<kem::SecretKey> {
    let mut raw = Zeroizing::new([0u8; KEM_SEED_LEN]);
    hkdf_into(material, b"", info, raw.as_mut())?;
    // A P-384 scalar out of range has probability below 2^-190: refusing it is enough.
    kem::SecretKey::from_raw(SUITE, raw.as_ref()).map_err(|e| Error::format("KEM key", e))
}

/// A fresh random `pqbox-max` KEM key.
pub fn new_kem_key() -> Result<kem::SecretKey> {
    kem::SecretKey::generate(SUITE, &mut rng()).map_err(|e| Error::format("KEM key", e))
}

/// Parses a serialized `pqbox-max` KEM public key (other suites are refused).
pub fn kem_public(bytes: &[u8]) -> Result<kem::PublicKey> {
    kem::PublicKey::from_bytes(bytes).map_err(|e| Error::format("public key", e))
}

/// Parses a serialized `pqbox-max` KEM secret key.
pub fn kem_secret(bytes: &[u8]) -> Result<kem::SecretKey> {
    kem::SecretKey::from_bytes(bytes).map_err(|e| Error::format("secret key", e))
}

/// A pqbox sealed box of `plain` to `recipient`.
pub fn seal_to(recipient: &kem::PublicKey, plain: &[u8]) -> Result<Vec<u8>> {
    pqbox::seal(recipient, plain, &mut rng()).map_err(|e| Error::format("sealed box", e))
}

/// Opens a pqbox sealed box (pqbox-max only).
pub fn open_box(key: &kem::SecretKey, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    pqbox::open(key, sealed).map_err(decrypt_err)
}

/// Standard base64 (with padding), as the vault file writes binary fields.
pub fn b64(bytes: &[u8]) -> String {
    data_encoding::BASE64.encode(bytes)
}

/// Reads standard or URL-safe base64, padded or not.
pub fn unb64(text: &str) -> Result<Vec<u8>> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.trim_end_matches('=');
    let std = t.replace('-', "+").replace('_', "/");
    data_encoding::BASE64_NOPAD
        .decode(std.as_bytes())
        .map_err(|_| Error::format("base64", "invalid base64"))
}

/// URL-safe base64 without padding (links).
pub fn b64url(bytes: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(bytes)
}

/// Constant-time equality (pqbox).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    pqbox::ct_eq(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open() {
        let k = random_key().unwrap();
        let ct = seal(&k, b"aad", b"hello").unwrap();
        assert!(ct.starts_with(b"PQB"));
        assert_eq!(open(&k, b"aad", &ct).unwrap().as_slice(), b"hello");
        assert!(open(&k, b"other", &ct).is_err());
        assert!(open(&random_key().unwrap(), b"aad", &ct).is_err());
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(open(&k, b"aad", &bad).is_err(), "bit flip at {i}");
        }
        assert!(open(&k, b"aad", &ct[..ct.len() - 1]).is_err());
    }

    fn params(m_cost: u32, t_cost: u32) -> pqbox::password::Params {
        pqbox::password::Params {
            m_cost,
            t_cost,
            p_cost: 1,
        }
    }

    #[test]
    fn argon2id_is_deterministic_and_salt_bound() {
        let a = argon2id(b"password", b"somesaltsomesalt").unwrap();
        let b = argon2id(b"password", b"somesaltsomesalt").unwrap();
        let c = argon2id(b"password", b"somesaltsomesalT").unwrap();
        let d = argon2id(b"passworD", b"somesaltsomesalt").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        assert!(argon2id(b"x", b"short").is_err());
        // Above pqbox's limits: refused before anything is allocated.
        assert!(argon2id_with(b"x", b"somesaltsomesalt", params(512 * 1024, 2)).is_err());
        assert_eq!(
            (ARGON2.m_cost, ARGON2.t_cost, ARGON2.p_cost),
            (65_536, 3, 1)
        );
    }

    /// Known answers from an independent implementation (OpenSSL 3.5, Node's
    /// `crypto.argon2Sync`): the key derived through pqbox is plain Argon2id v1.3, so a change
    /// that altered derived keys (and locked every vault out) fails here. The last one uses the
    /// costs of the current formats.
    #[test]
    fn argon2id_known_answers() {
        let hex = |k: Key| data_encoding::HEXLOWER.encode(k.as_ref());
        let k = argon2id_with(b"password", b"somesaltsomesalt", params(64, 1)).unwrap();
        assert_eq!(
            hex(k),
            "e793d64ef75d58f503d4631b2b149f7f80127c5f3993d89b1c9b781e51d0b413"
        );
        let k = argon2id_with(
            b"correct horse battery staple",
            &[0xa5; 16],
            params(19_456, 2),
        )
        .unwrap();
        assert_eq!(
            hex(k),
            "5e4ea96b30c59933732a981dd6ea518818505842499bf1f351901e6ff58b0879"
        );
        let k = argon2id_with(b"golden password", &[0x5a; 16], ARGON2).unwrap();
        assert_eq!(
            hex(k),
            "fc31ccb35b9dea63e0a38218b8136c5fb6a603229e072d09b3b5889d2832d65c"
        );
    }

    #[test]
    fn kem_keys_from_material() {
        let a = kem_key_from(&[7u8; 32], b"info").unwrap();
        let b = kem_key_from(&[7u8; 32], b"info").unwrap();
        let c = kem_key_from(&[7u8; 32], b"other").unwrap();
        assert_eq!(a.public_key().to_bytes(), b.public_key().to_bytes());
        assert_ne!(a.public_key().to_bytes(), c.public_key().to_bytes());
        assert_eq!(a.suite(), Suite::Max);
        let pk = kem_public(&a.public_key().to_bytes()).unwrap();
        let sealed = seal_to(&pk, b"dek").unwrap();
        assert_eq!(open_box(&b, &sealed).unwrap().as_slice(), b"dek");
        assert!(open_box(&c, &sealed).is_err());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open_box(&a, &bad).is_err());
    }

    #[test]
    fn aes_gcm_round_trip() {
        let k = [3u8; 32];
        let (n, ct) = aes_gcm_seal(&k, b"backup").unwrap();
        assert_eq!(aes_gcm_open(&k, &n, &ct).unwrap().as_slice(), b"backup");
        assert!(aes_gcm_open(&[4u8; 32], &n, &ct).is_err());
    }

    #[test]
    fn base64_variants() {
        assert_eq!(unb64("aGk=").unwrap(), b"hi");
        assert_eq!(unb64("aGk").unwrap(), b"hi");
        assert_eq!(unb64(&b64url(&[0xfb, 0xff])).unwrap(), vec![0xfb, 0xff]);
    }
}
