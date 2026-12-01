# Cryptographic design (VAULT 3)

This page explains the choices in `VAULT3_FORMAT.md`. It has had no
independent review; that review is a release gate (see SECURITY.md).

## Primitives (unchanged from VAULT 2)

- Hybrid KEM: FrodoKEM-640-SHAKE and ML-KEM-768 (suite `0x0001`), only to
  seal each identity's root key (the key record).
- XChaCha20-Poly1305 for every object, with a fresh random 192-bit nonce
  per write. Random nonces of that length make a collision negligible
  (2⁻⁹⁶ after 2⁴⁸ writes under one key), so no nonce state is kept and a
  retried or recovered write cannot reuse one.
- HKDF-SHA256 for key derivation, HMAC-SHA256 for locators, ownership tags
  and fingerprints. Argon2id still protects the key file.
- zstd for compression (through the `zstd` crate's bindings to the
  reference library).

No new algorithm is introduced.

## What changes from VAULT 2, and what it costs

VAULT 2 seals every object with its own file key, wrapped by the hybrid
KEM: compromise of one object's key exposes one object, and nothing
symmetric is shared between objects. VAULT 3 seals one random root key
per identity with the KEM and derives symmetric keys from it. This makes
writes cheap (no KEM operation per chunk) and permits sharing chunks.

The compromise scope changes: anyone who obtains an identity's root key
(from process memory while mounted, say) can decrypt everything that
identity has stored, past and future, until the identity is re-keyed. In
VAULT 2 the same attacker needed the KEM private key, which is equally
present in a mounted session, so in practice the exposure of a live
session is the same; the difference is that VAULT 3's symmetric keys are
a second secret worth protecting. Both are held in locked memory in the
mount worker and zeroed on release. The post-quantum property is
preserved: the root key is only ever transported under the hybrid KEM.

No claim is made that VAULT 3 has identical security properties to
VAULT 2; the differences are this one and those in INFORMATION_LEAKAGE.md.

## Domain separation

Each purpose key is HKDF output with its own label (`vault3 root v1`,
`… page v1`, `… chunk v1`, `… owner v1`, `… dedup v1`) and the vault ID
as salt. The locator key comes from the KEM seed with `vault3 locator
v1`, a label no VAULT 2 derivation uses. An object's associated data
names the format, vault ID, object ID, class and ownership tag, and each
class has its own key, so:

- a chunk cannot be presented as a page or root (different key and class);
- an object cannot be moved to another ID or vault (ID and vault ID in the
  AAD);
- one identity's object cannot be accepted by another (different keys).

## Integrity of the tree

Pages and chunks are referenced by ID, and IDs are never reused, so a
reference pins exactly one authenticated plaintext: the B+tree is
authenticated end to end by the AEAD on each node, like a Merkle tree
keyed by the identity. A shared chunk is not bound to a file or offset:
that relationship lives in the (authenticated) chunk map, as required for
deduplication and copy-on-write sharing.

## Freshness

Integrity is not freshness. Someone who can replace the whole vault, or
both root slots, with an older valid copy rolls it back undetectably by
the format alone. `vault` keeps, optionally, the highest generation it
has seen for each vault and identity in local state (`freshness` setting),
and warns when a root is older; that is detection on this computer only,
never prevention, and it is off by default so a vault stays portable.

## Discovery and deniability

Root and key records sit at HMAC locators under a key only the identity
can derive, among other objects of the same sizes, so an observer cannot
find or count identities by name. `init` writes filler in every bucket
size used by key records, roots, pages and chunks. Limits are in
INFORMATION_LEAKAGE.md.

## Bounded parsing

Every decoder works on a buffer already authenticated, checks lengths
before slicing, rejects unknown versions, limits recursion (tree depth,
JSON size), and never allocates more than the bucket it read. zstd output
is bounded by the chunk size given to the decompressor.

## Secrets in memory

Key-record plaintext, the root key and purpose keys are `SecretArray`s;
decrypted chunks and pages are `SecretVec`s (from the mount's locked
arena where mounted), zeroed when dropped. Fingerprints are kept only in
the encrypted index and in transient memory.
