# Compression

Each chunk is compressed separately with zstd before encryption when the
setting is not `off` and the result is smaller; the chunk map and the
object's authenticated flags record it. Decompression happens only after
authentication, into a buffer of the chunk's recorded size: a hostile
object cannot make it allocate more.

| Setting | zstd level |
|---|---|
| off | – (hardened and maximum profiles) |
| fast | 1 |
| balanced | 3 (default) |
| maximum | 19 |

Never across files or chunks. Changing the setting affects new writes
only.

**Side channels.** A compressed chunk lands in a smaller bucket, so the
storage host learns roughly how compressible each chunk is. Where an
attacker can get chosen data stored next to secret data *in the same
chunk* and watch sizes, this is the CRIME/BREACH pattern. Turn
compression off (`vault settings set compress off`, or `init --profile
hardened`) when that matters. See INFORMATION_LEAKAGE.md.

Measured (1 MiB chunks, this machine): see PERFORMANCE.md.
