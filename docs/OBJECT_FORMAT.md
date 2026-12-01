# Object format (VAULT 3)

Normative text: VAULT3_FORMAT.md, sections 3 and 5. Summary:

| Field | Bytes | Notes |
|---|---|---|
| nonce | 24 | random per write (XChaCha20) |
| owner tag | 16 | HMAC(K_owner, vault ID ‖ object ID), lets garbage collection prove an object is this key's without decrypting |
| ciphertext | bucket − 56 | header (8) ‖ body ‖ zero padding |
| tag | 16 | Poly1305 |

Associated data: `"vault3 object\0" ‖ vault ID ‖ object ID ‖ class ‖ owner tag`.

Classes: root (1), page (2), chunk (3); each has its own key. The plaintext
header carries version 1, the class again, flags (bit 0: zstd) and the body
length; anything else is refused after authentication.

Sizes are buckets (balanced: eighths of each power of two from 32 KiB,
conservative: powers of two). The largest object is 4 MiB. Key records are
16 KiB and hold a VAULT 2 Fury ciphertext of the identity root key.

Implementation: `src/v3/crypto.rs` (`Keys::seal`, `Keys::open`), tests in
the same file (every substitution fails: class, ID, vault, key, bit flip).
