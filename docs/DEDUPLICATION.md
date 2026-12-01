# Deduplication

Within one key only. Each stored chunk's fingerprint is
HMAC-SHA256(K_dedup, data), kept in the key's encrypted tree (`f`
entries). Before reusing a chunk the fingerprint names, the writer
decrypts it and compares every byte; a mismatch (a damaged or stale index)
stores a new chunk instead. No convergent encryption: identical data under
two keys, or even two writes under one key with deduplication off, gives
unrelated ciphertexts.

Copies (`vault cp`, `snapshot restore`, `history copy`) share chunks by
reference whether or not deduplication is on.

Leakage: a storage observer who can make you store known data sees that
no new object appears. Off in hardened and maximum profiles; `vault
settings set dedup off` at any time (existing sharing stays). `vault gc`
removes index entries whose chunk is gone. `vault storage` reports the
space saved.
