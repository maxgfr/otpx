# Security

## Reporting

Please report vulnerabilities privately through GitHub's *Report a vulnerability* on
https://github.com/maxgfr/otpx/security, not in a public issue.

## Model

**What is protected.** The OTP secrets (and their labels, notes and tags) in the vault.

**Cryptography.** Everything otpx chooses goes through [pqbox](https://github.com/maxgfr/pqbox)
1.x (crate `pqbox`, compiled into the CLI and into the web app's WebAssembly core) and its default
suite **`pqbox-max`**:

| use | primitive (pqbox) |
|---|---|
| key slots, share boxes | hybrid KEM ML-KEM-1024 (FIPS 203) + ECDH P-384, in pqbox sealed boxes (KEM, HKDF-SHA-256, XChaCha20-Poly1305) |
| vault content, share links, synced web settings | XChaCha20-Poly1305 with 256-bit keys and random 192-bit nonces |
| master password, PINs, link passphrases | Argon2id (v1.3), 64 MiB, 3 passes, 1 lane, through `pqbox::password::derive_key` |
| key derivation, keyring and rotation MACs | HKDF-SHA-256, HMAC-SHA-256 |
| content versions, keychain scopes | SHA-256 |

The hybrid KEM stays secure as long as either ML-KEM-1024 or P-384 does. otpx makes no
signatures: the keyring and re-keys are authenticated with MACs under the data key (below).
pqbox's post-quantum dependencies (RustCrypto `ml-kem`) have not been independently audited;
see pqbox's own threat model.

Not otpx's choice, and so not post-quantum or pqbox: the codes (RFC 4226/6238 HMAC-SHA-1, -256
or -512 over the secret each service issued, Steam's variant), the formats of other apps'
backups (Aegis: scrypt + AES-256-GCM; 2FAS: PBKDF2-HMAC-SHA-256 + AES-256-GCM; andOTP:
PBKDF2-HMAC-SHA-1 or SHA-256 + AES-256-GCM; totp-cli: age with an scrypt passphrase), WebAuthn
passkeys, the OS keychain, TLS to GitHub, and the browser's non-extractable WebCrypto key that
wraps the web PIN's device key (see Quick unlock). AES-256-GCM goes through pqbox too, as the
formats require it.

**Vault file.** `{"format":"otpx-vault","v":3,"id","key_id","keyring","mac","ct"}`. Older
versions (1: before pqbox; 2: Argon2id costs stored in the file) and unknown newer ones are
refused. Every key derivation, MAC and associated data in the format is domain-separated by a
label of the form `otpx/v3/<purpose>`. The Argon2id costs are constants of the format version
(64 MiB, 3 passes, 1 lane): they are never read from a file, so a copy cannot lower them.

- A random 256-bit data key encrypts the content with XChaCha20-Poly1305 (a pqbox AEAD
  ciphertext, random 192-bit nonce per save; the vault id and key id are associated data).
- The **keyring** lists the ways to unlock. Each slot holds a `pqbox-max` KEM public key and the
  data key in a pqbox sealed box to it; inside the box, the data key is prefixed with a hash of
  the vault id, slot id, kind and public key, so a box moved to another slot or vault is refused.
  The slot's KEM key pair (ML-KEM-1024 seed and P-384 scalar) is derived with HKDF-SHA-256 from
  what unlocks it:

  | slot | key pair derived from |
  |---|---|
  | password | Argon2id of the master password (64 MiB, 3 passes, 1 lane; the salt is bound to the slot) |
  | recovery | a 256-bit random recovery code |
  | passkey | the WebAuthn PRF output of the passkey |
  | device | a 256-bit key kept on one device (OS keychain, or the browser), plus Argon2id of a PIN when it has one |

  The public keys are in every copy of the file. With the earlier X25519 slots, a large quantum
  computer could have turned a recorded copy's public key back into the slot's secret and read
  the vault without the password; with ML-KEM-1024 in the slot that path is closed, and opening a
  slot still takes its password, code, passkey or device key.
- The keyring carries a revision and the key ids it retired, and is authenticated by an
  HMAC-SHA-256 under a key derived from the data key. A remote, a backup or anyone without the data key cannot
  add, drop, replace, relabel or weaken a slot; a keyring whose key was retired is never accepted
  again, and the content of a copy under a retired key is ignored (an old key could forge it).
- **Rotation.** Changing the master password, making a new recovery code or removing a passkey or
  device draws a new data key, seals it to every remaining slot (public keys: no secret needed)
  and retires the old one. Whoever knew the old password or code, or holds an old copy of the file
  (git history, gist revisions, backups), can read those old copies, never what follows.
  Other devices then ask for the current master password once (`otpx sync` in a terminal, or the
  web app's *Unlock again*), and their unsynced changes are kept. Before rotating, otpx syncs, so
  changes other devices pushed are not left behind under the old key.
- **Who may re-key.** The public keys of the slots are in every copy of the file, so anyone could
  seal a key of their own to them, and your password would open it. A device therefore accepts a
  new key only when it carries an **endorsement** (an HMAC) made with the key that device holds
  now: the rotating device endorses the new key with every key it rotated away from (those keys
  travel inside the encrypted content). A remote without a key cannot endorse anything; someone
  who knew an old password can only fool a device that is still on that old key. When two devices
  re-keyed at the same time, otpx asks you to confirm both changes were yours, merges the keyrings
  slot by slot (newest password, newest recovery code, every device; removals stick) and rotates
  once more. A copy re-keyed by anything else is refused and nothing is sent to it.
- Accepting a re-key also requires that the password typed is the **current** one of that copy (a
  copy whose newest password is someone else's is refused), and lists every way to unlock it adds
  (passkeys, devices, a new recovery code) for confirmation; scripts (`OTPX_PASSWORD`) and agents
  cannot confirm, so they stop with exit code 3. A re-key endorsed only by an older key is refused
  outright once the remote has held this device's current key.
- **New devices** trust the first vault they fetch (there is nothing to compare it with yet):
  set them up from your own repository, or from a device link you made yourself.

**Residual risks, stated plainly.**

- Whoever learns an old master password *and* controls a remote can still present a forged re-key
  to a device that has not synced since that password was changed. That device asks for the
  current password and shows any added way to unlock; answer "no" if it lists a device or passkey
  you did not add. After changing a leaked password, sync every device you use.
- A rotation retires copies under the old key: an entry another device pushed in the seconds
  between otpx's sync and the rotation comes back only when that device syncs again.
- Gists have no conditional write: a write can replace one that otpx has not read. otpx then
  merges every revision written since the one it started from, and a sync that cannot read them
  fails and looks again the next time. A device that never syncs again after such a failure leaves
  the change it replaced in the gist's history only (GitHub repositories do not have this limit).
- Used HOTP codes are remembered for an account that is deleted, for 3 years like its deletion. An
  otpx before this rule does not record it: an account deleted there and imported again can repeat
  codes.
- An HOTP code is given after reading the counters on the remotes (3 seconds at most, not with
  `--offline` or auto-sync off), and the new counter is sent at once. Two devices that cannot reach
  a remote, or that ask at the same moment, can give the same code: otpx says when a remote did
  not answer.
- The vault id is not secret: a device link pointing at a repository seeded with an old copy of
  your vault passes the id check. Only use device links you made yourself.

**Quick unlock (device slots).**

- **Touch ID (CLI, macOS)**: the device key sits in the login keychain and otpx reads it only after
  LocalAuthentication confirms a fingerprint. A command-line tool cannot carry the entitlement that
  makes the keychain itself enforce biometrics, so another process running as you could read that
  item after a system prompt. Use `always-ask` and no quick unlock if that matters to you.
- **PIN (CLI)**: the device key is in the OS keychain; the PIN is stretched with Argon2id (64 MiB,
  3 passes, 1 lane). Each try is counted in the keychain before it is made, under the vault lock; five wrong
  PINs erase the device key. otpx refuses quick unlock when the keychain is off (`OTPX_KEYCHAIN=0`),
  since a key in a file next to the vault would let a disk copy try every PIN.
- **PIN (web app)**: the device key is encrypted by a non-extractable WebCrypto key in IndexedDB;
  tries are counted before they are made, across tabs. A script running on the same origin could
  use that WebCrypto key and try PINs itself: a passkey has no such limit.
- **Passkeys (web app)** belong to the address they were made at. One made when the app was at
  `maxgfr.github.io/otpx` does not open the vault at `otpx.maxgfr.fr`: unlock with the password or
  the recovery code, then add a passkey again.
- Device slots survive rotations; removing one rotates the key.

**Unlock cache (CLI).** `keychain-ttl` keeps the data key in the OS keychain for 15 minutes by
default; `keychain-persistent` until `otpx lock`; `always-ask` never. Changing the mode or the TTL
drops the cache. A key rotated elsewhere makes the cache useless; otpx then asks again.

**Sync.** Remotes receive only the encrypted file. A file that does not decrypt, or whose keyring
fails its MAC, is refused. A remote can withhold updates or serve an older copy: entries merge by
timestamp, and what it hides comes back from the next device that syncs. Deletions are remembered
for 3 years: a device offline longer than that can bring a deleted account back. GitHub writes are
conditional on the file's sha; gists have no conditional write, so otpx merges what its write
replaced (see above). A remote that cannot be set up never takes the place of one that works, nor
its token. GitHub tokens are stored in the keychain (CLI) or encrypted with a
key derived from the data key (web app).

**Device links** (`otpx link`) carry remotes and tokens: they always need a passphrase, show their
targets before anything is applied, never replace an existing remote of the same name, and are
refused when the remote holds another vault than the device's.

**Files otpx writes.** An export, a QR code or a share file never replaces the vault, a snapshot, a
lock file, the configuration, the secrets file or the vault of a folder remote, under any name of
these files (links, relative paths, letter case). These files are written atomically, mode 0600.

**Untrusted input.** Imported backups and vault files are attacker-controlled: scrypt (Aegis
≤ 2^18, totp-cli's age ≤ 2^18, or ≤ 2^20, 1 GiB, with `otpx import --allow-costly`), PBKDF2 (≤ 1 M iterations), image size (≤ 8192 px, 256 MiB),
Google transfer batches (≤ 100 codes) and the password slots tried per unlock are bounded. Vault
files carry no Argon2id costs (see above).

**Shares.** Link (`#s=3.`): XChaCha20-Poly1305 (pqbox) with a random 256-bit key carried in the
URL fragment (never sent by browsers); an optional passphrase is mixed in through Argon2id
(64 MiB, 3 passes) and HKDF-SHA-256. Expiry is checked when the link is opened; without a
server, a link cannot be destroyed after use. Links made by older versions (`#s=1.`, `#s=2.`)
are refused. Share boxes: one pqbox-max sealed box per recipient (ML-KEM-1024 + ECDH P-384),
whose content starts with a format version byte (3; other versions are refused), sealed to the
vault's identity, a
`pqbox-max` KEM key pair kept inside the encrypted vault and synced, so every device can open
shares. Sealed boxes are anonymous: they do not prove who sent them, so `otpx receive` lists what
it adds and asks first.

**Web app.** Strict CSP in a `<meta>` tag (`default-src 'none'`, scripts from the page's own
origin with Subresource Integrity, `connect-src` limited to `api.github.com` and
`gist.githubusercontent.com`), Trusted Types with no policy (no HTML sinks), no third-party
code. It stores only the encrypted vault, a sealed blob of device settings and non-secret
preferences in IndexedDB, locks after inactivity (5 minutes by default) and on demand.

**Known limit of the hosted web app.** `otpx.maxgfr.fr` serves this app only. The app was at
`maxgfr.github.io/otpx` before, an origin shared with other projects, and what a browser saved
there stays there: a compromised page of `maxgfr.github.io` could still read that IndexedDB (the
encrypted vault and, if a PIN was set, enough to try PINs). Once the vault opens at the new address,
delete that copy from the window `otpx.maxgfr.fr/move.html` opens; do not clear the data of
`maxgfr.github.io` in the browser, which would erase the other projects' too. `otpx web` serves the app from localhost, with
no web host involved. The app only talks to `otpx web`'s local API when served from localhost.

**Clipboard.** Codes (and recovery codes and links, after 60 s) copied by otpx are cleared after
20 seconds (setting). The CLI and Chromium clear only if the clipboard still holds that text;
browsers that do not let the page read the clipboard get cleared whatever it holds by then, and
only when the page has focus (a clear that comes due in the background happens when it is back).

What the CLI copies is also marked as a secret, for clipboard histories to leave it out:

- macOS: the `org.nspasteboard` concealed and transient types, a convention clipboard managers
  follow, and a pasteboard limited to this Mac, so Universal Clipboard does not offer it to your
  other devices;
- Linux: `x-kde-passwordManagerHint`, which Klipper and some other managers follow. With clearing
  off, the helper serves the text until something else is copied. GNOME extensions and managers
  that ignore the hint can still record it.

These marks are requests: a program that reads the clipboard can ignore them. Browsers have no
equivalent, so what the **web app** copies can enter a clipboard history or Universal Clipboard
until it is cleared, and stay in a history after that. Copy with the CLI when that matters.

**`otpx web`.** The web app gets the token of the local API in the URL fragment. Other users of the
machine can read the arguments of the browser's process, so it is started with the path of a page
only you can read, which redirects to that URL. The page is removed once the token was used, or
after a minute. The token dies with `otpx web`.

**Not protected against.** Malware running as you while the vault is unlocked; someone who
knows your master password or holds your recovery code; a phishing site you type codes into.

## Supply chain

Releases are built by GitHub Actions from a tagged commit, with SHA256SUMS and build
provenance attestations (`gh attestation verify otpx-<target> --repo maxgfr/otpx`). CI runs
`cargo deny` and `cargo audit`; Dependabot proposes dependency updates (pqbox included) daily,
once a release is 3 days old. The web app has no runtime npm dependency: pqbox reaches it
compiled into the WebAssembly core.
