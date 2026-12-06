# Cryptography

The native vault uses PQBox's stable suite and versioned XChaCha20-Poly1305.
TOTP and HOTP use their standard RFC-defined algorithms. Exporting/importing
other authenticators' existing formats is an explicit compatibility
exception: their original AES-GCM layout and KDF are required by those
formats. Do not generate new native vaults in those external formats.
Reference: https://github.com/maxgfr/pqbox/blob/main/docs/INTEGRATION.md
