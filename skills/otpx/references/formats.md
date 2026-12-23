# Import and export formats

Import (`otpx import <files…> [--format F] [--dry-run]`, detection is automatic):

| source | what to give |
|---|---|
| Google Authenticator | screenshots of the Transfer accounts QR codes (PNG/JPEG), or the `otpauth-migration://` text |
| Microsoft Authenticator | no export; rooted Android `PhoneFactor` SQLite file |
| Aegis | `aegis-export-*.json`, plain or encrypted (asks for the password) |
| 2FAS | `.2fas`, plain or encrypted |
| andOTP | `.json` or `.json.aes` |
| Bitwarden | unencrypted JSON export (items with a TOTP) |
| totp-cli | `~/.config/totp-cli/credentials` (asks for its password; `--allow-costly` when it says the file is too costly and the user trusts it) |
| any | text with `otpauth://` links, CSV with a header, QR code images, another otpx vault |

Duplicates (same secret and parameters) are skipped; an HOTP duplicate that is further on moves
the counter of the account forward, never back. An account otpx cannot read is reported and left
out (`skipped` counts them in the `imported` event): pass it on. A file with nothing readable in it
is exit 2 and nothing is imported, not even from the other files of the command. A Google transfer read in part is imported
with a warning naming the missing QR codes (`missing` in the `imported` event: `[{"codes":[2],"of":3}]`):
ask the user for those screenshots and import them too.

Export (`otpx export --format F --out FILE`; files are written 0600):

| format | for |
|---|---|
| `uris` | any app: one `otpauth://` per line |
| `google` | back to a phone: `otpx export --format google --qr` shows the transfer QR codes one by one in the terminal (Steam, 7-digit and non-30 s accounts cannot go) |
| `aegis` | Aegis; `--encrypt` asks for a password (the only encrypted third-party format) |
| `2fas`, `andotp`, `bitwarden`, `csv` | those apps |
| `paper` | printable HTML: a QR code and the secret per account |
| `otpx` | the encrypted vault itself, always whole: account queries are refused (exit 2) |

Tags and notes: `otpx`, `aegis` and `csv` keep both. `andotp` drops notes, `bitwarden`
drops tags, `2fas`, `uris`, `google` and `paper` drop both. The export warns first and names the
accounts concerned: pass that on to the user.

An export that would hold no account is not written (exit 4, or 2 when Google Authenticator can
take none of them), and none can replace a file of otpx itself (exit 2).

Everything except `otpx` and `aegis --encrypt` holds secrets in clear: tell the
user to delete the file after use. Prefer `--out` to `--stdout`.
