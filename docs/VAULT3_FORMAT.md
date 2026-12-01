# VAULT 3 storage format, version 1

This is the normative specification of the VAULT 3 on-disk format,
independent of the Rust implementation (`src/v3/`). Multi-byte integers are
little-endian unless stated; "hex" is lowercase. `||` is concatenation.
Test vectors are in `tests/vectors/v3/` (see the end).

## 1. Directory

```
DIR/.vault                marker (section 2)
DIR/.lock                 lock file (fcntl/LockFileEx, as VAULT 2)
DIR/objects/00 … ff/      every object, named by 32 hex digits of its ID,
                          sharded by the first byte
DIR/legacy/               only after an upgrade: the complete VAULT 2 tree
```

Nothing else is written. Every object file and shard directory has its
modification time set to the Unix epoch. Temporary files are created in
the shard as `.pending-*` and renamed into place.

## 2. Marker

Exactly 44 bytes: `VAULT 3\n` then `id ` and the 16-byte vault ID as 32 hex
digits and `\n`. The vault ID is random, made at `init`, and is public: it
binds objects to this vault. Anything else is not a VAULT 3 vault.

VAULT 2 executables (Rust and Go) accept only `VAULT 2\n` and refuse to
`init` over an existing marker, so they refuse VAULT 3 vaults without
writing anything (beyond, at most, the lock file).

## 3. Object files

Every object file is exactly one *bucket* long:

```
nonce[24] || owner[16] || ciphertext[n] || tag[16]       n = bucket − 56
```

- `nonce`: 24 random bytes from the operating system for each write.
- `owner`: `HMAC-SHA256(K_owner, vault_id || object_id)[0..16]`.
- `ciphertext || tag`: XChaCha20-Poly1305 (RFC 8439 with the 192-bit
  nonce extension) under the class key, with associated data

  ```
  aad = "vault3 object\0" || vault_id[16] || object_id[16] || class[1] || owner[16]
  ```

The plaintext is a header, the body and zero padding:

```
version[1] = 1 || class[1] || flags[1] || reserved[1] = 0 || body_len u32 || body || 0…
```

`flags` bit 0: the body is a zstd frame (content chunks only). A reader
rejects a version other than 1, a class other than expected, a
`body_len` larger than `n − 8`, or any unknown flag.

| Class | Value | Key | Body |
|---|---|---|---|
| root | 1 | `K_root` | JSON, section 6 |
| page | 2 | `K_page` | B+tree node, section 7 |
| chunk | 3 | `K_chunk` | file data, possibly compressed |

Filler objects are random bytes of bucket sizes and decrypt under no key.

**Buckets.** Sizes in bytes. *Conservative* padding uses powers of two
from 4096 to 4194304. *Balanced* padding uses powers of two up to 32768,
then for each power of two `p` from 32768 to 2097152 the eight sizes
`p + k·p/8` (k = 0…7), then 4194304. A writer picks the smallest bucket
≥ `body_len + 64`. The maximum object is 4 MiB.

**Key records** are the exception (section 5): `len u32 || fury || random`
padded to 16384 bytes, where `fury` is a VAULT 2 Fury ciphertext.

## 4. Keys

For an identity with KEM seed `S` (32 bytes, from the key file):

```
K_loc  = HKDF-SHA256(salt = vault_id, ikm = S,   info = "vault3 locator v1")
K_id   = 32 random bytes, sealed in the key record
K_x    = HKDF-SHA256(salt = vault_id, ikm = K_id, info = "vault3 " x " v1")
         for x in root, page, chunk, owner, dedup
```

All keys are 32 bytes. A locator is `HMAC-SHA256(K_loc, label)[0..16]`,
used as an object ID, for the labels `key/0`, `key/1`, `root/0`, `root/1`.
Other object IDs are 16 random bytes.

## 5. Key record

At both `key/0` and `key/1` (identical content, for redundancy):

```
plaintext = "VAULT3-KEY" || 0x01 || K_id[32] || created_ns i64
file      = len u32 || Fury(recipient of S, plaintext) || random padding to 16384
```

Written once, when the identity first writes to the vault.

## 6. Root

Two root slots, at locators `root/0` and `root/1`. Generation `g` is
written to slot `g mod 2`, by writing a temporary file, syncing it,
renaming it over the slot and syncing the shard directory. A reader takes
the valid slot with the higher generation; the other is the previous
commit. The body is JSON (at most 3500 bytes):

```json
{"v":1, "gen":7, "tree":"<page id hex>|null", "created":0, "time":0,
 "next_ino":12, "next_seq":30,
 "settings":{"chunk":1048576, "padding":"balanced", "compress":"balanced",
             "dedup":true, "history":{…}, "trash":{…}, "quota":{…}},
 "stats":{"logical":0, "files":0, "dirs":0},
 "intent":null}
```

`gen` increases by one per commit. `intent` records a multi-step operation
in progress (`import`, `restore`, `collect`) so it can be resumed.

## 7. B+tree pages

```
kind[1] (1 leaf, 2 branch) || level[1] || count u16 || gen u64 || entries
leaf entry:   klen u16 || key || vlen u32 || value
branch entry: klen u16 || key || child_id[16]
```

Keys sort bytewise. A branch's first key is empty; child `i` holds keys in
`[key_i, key_{i+1})`. Limits: key ≤ 1024 bytes, value ≤ 16384 bytes, body
≤ 61440 bytes, depth ≤ 16, `level` of a child is one less than its parent
and leaves are level 0. Readers reject anything outside these limits,
unsorted keys, and a page reached twice on one path.

## 8. Metadata tree keys

| Key | Value (JSON unless stated) |
|---|---|
| `"i"` ino u64 BE | inode: `{"k":"f"/"d","mode","mtime","ctime","size","parent","name","map"}` |
| `"d"` parent u64 BE name | child ino, u64 BE (8 bytes, not JSON) |
| `"h"` ino u64 BE seq u64 BE | version: `{"time","size","mtime","mode","map","label","pinned","why"}` |
| `"t"` seq u64 BE | recycle-bin item: `{"path","time","inode"}` |
| `"s"` seq u64 BE | snapshot: `{"name","desc","time","gen","tree"}` |
| `"f"` fingerprint[32] | deduplication index: a chunk reference |
| `"m"` | import state (upgrade): `{"legacy","done","records":[…]}` |

Inode 1 is the root directory. `name` and `parent` in an inode repeat
what the `"d"` entry says, so recovery can rebuild paths from inode pages
alone; the `"d"` entry is authoritative.

A **chunk map** is `{"inline":{"<index>":chunk,…}}` (at most 32 entries)
or `{"tree":"<page id>"}`, a separate B+tree from index (u64 BE) to chunk.
A **chunk** is `{"o":"<object id>","n":data_len,"z":0|1}`. Missing indexes
are holes and read as zeros; bytes past a chunk's `n` up to the chunk size
read as zeros; the file's `size` bounds everything.

The chunk size (data bytes per chunk) is the bucket named in settings
minus 64: 262080, 1048512 or 4194240 bytes.

## 9. Fingerprints

`HMAC-SHA256(K_dedup, plaintext chunk data)`. Before a write reuses the
chunk an index entry names, the writer decrypts it and compares bytes.

## 10. Compatibility rules

- A reader refuses a root `v`, object `version` or page `kind` it does not
  know. New optional JSON fields may be added; unknown fields are
  ignored.
- Executables never upgrade a vault by opening it.
- The VAULT 2 format inside `legacy/` is unchanged and specified by
  `COMPATIBILITY.md`.

## 11. Test vectors

`tests/vectors/v3/` holds, for a fixed vault ID, seed and nonces: the
derived keys, locators, an encrypted page, chunk and root, and a small
vault directory. `cargo test v3::vectors` checks them.
