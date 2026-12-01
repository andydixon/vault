# Storage format

The on-disk format is frozen and shared with the Go implementation;
`COMPATIBILITY.md` is the byte-level specification and `tests/vectors`
(from the Go oracle) pins it. This page is the overview, plus a design
for a possible next version.

## Version 2 (current)

```
VAULT_DIR/
  vault.json        marker
  vault.lock        lock file (fcntl locks)
  records/          one 4096-byte Fury file per stored version
  objects/00 … ff/  objects sharded by the first byte of their ID
```

- A **record** is fixed-size encrypted JSON: name, size, mode, times,
  `added`, and the version's 32-byte object seed.
- An **object** holds up to 4 MiB of a file. Its ID is
  `HMAC-SHA256(seed, index)[:16]`; its plaintext starts with that ID, then
  the data, padded to a power-of-two bucket.
- Every ciphertext and shard directory has its times pinned to the epoch;
  `init` writes filler sealed to a discarded key.
- Encryption: Fury (age-like header, hybrid FrodoKEM-640 + ML-KEM-768
  stanza, STREAM with XChaCha20-Poly1305).

Mounts and the Sentinel added nothing to this format.

## Design: version 3 (not implemented)

Version 2 costs a writable mount one thing: a commit re-encrypts every
object of the file, because the object ID binds the version's seed and the
index, so a new version cannot reuse an unchanged object. Editing 1 byte of
a 1 GiB file rewrites 1 GiB.

Proposal, for discussion only:

- Each record carries, besides the seed, a list of per-object
  *generations* `g[i]` (one byte or varint each, inside the fixed record
  size up to a limit, with an overflow record for very large files).
- Object ID = `HMAC(seed, "v3" ‖ i ‖ g[i])[:16]`; the plaintext still
  starts with its own ID, so it stays bound to its record and position.
- A commit bumps `g[i]` only for changed objects and writes only those;
  the old version's objects with other generations are reclaimed as now.
- `cp` and rename keep sharing the seed, as in version 2.

Costs and risks: the storage host sees how many objects change per save
(version 2 shows the whole file rewritten, which hides which parts
changed); a mitigation is to rewrite a random number of extra objects.
Records would need a new JSON field, so the Go version could not read
version 3 vaults, and `vault migrate` would need a v2 → v3 path with
oracle vectors. Version history (keeping older records and their objects
instead of reclaiming) fits the same scheme but grows the vault without
bound and needs an explicit retention policy; it is not planned.

Nothing here is to be built without first updating `COMPATIBILITY.md` and
the oracle vectors.
