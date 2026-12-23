# Security model (short)

- Cryptography: pqbox, suite pqbox-max. Vault: random 256-bit key encrypts the content
  (XChaCha20-Poly1305), sealed with hybrid post-quantum key slots (ML-KEM-1024 + ECDH
  P-384) to each way to unlock (master password via Argon2id 64 MiB × 3, recovery code,
  passkeys, device keys for Touch ID / PIN) in an HMAC-authenticated keyring. Remotes only
  ever see ciphertext. The OTP codes themselves are RFC 4226/6238 HMACs, as services define.
- Changing the password / recovery code / devices rotates the key. Other devices then
  exit 3 on `otpx sync` with "the vault key changed": ask the user to run `! otpx sync`
  and type the current master password once.
- Unlock caching (`otpx config unlock-mode`): `keychain-ttl` (default 15 min in
  the macOS Keychain / Secret Service), `keychain-persistent`, `always-ask`.
  Touch ID (`otpx quick-unlock enable touchid`) gates the keychain read; a PIN
  works on that device only and is erased after 5 wrong tries.
- Clipboard copies are cleared after 20 s (vault setting). The CLI marks them as secrets for
  clipboard histories, and keeps them on this Mac (no Universal Clipboard); the web app cannot.
- `otpx backup restore` of a snapshot from before a password change stops and says which password
  opens it: the user runs the `otpx import <snapshot>` it prints, in their own terminal.
- The web app at otpx.maxgfr.fr has an origin of its own; it stores only
  ciphertext and locks after inactivity. `otpx web` serves the same app from
  localhost. A passkey made at the old address (maxgfr.github.io/otpx) does not
  work at the new one: unlock with the password, then add it again.
- Lost password: `! otpx unlock --recovery`, then `! otpx passwd`.
