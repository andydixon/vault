# Information leakage (VAULT 3)

What each mechanism lets someone learn, beyond the existence of a vault.
"Storage observer" means someone who can read the vault directory,
possibly repeatedly over time (a cloud-sync provider, a backup host). "One
passphrase" means someone who holds one valid passphrase and key file.

Common to everything: the number and sizes (buckets) of objects, their
creation and removal times as seen by an observer who looks repeatedly,
and the total space used. The vault ID is public. Nothing names an
identity, a file or a purpose.

| Mechanism | Observable | Attacker | Mitigation | Remaining | Controls | Cost |
|---|---|---|---|---|---|---|
| Object sizes | bucket of each object | storage | padding to buckets (balanced: eighths; conservative: powers of two) | about 3 bits of size (balanced), 1 bit per doubling (conservative) | `padding` setting; hardened uses conservative | conservative wastes up to half of each object |
| Compression | a compressed chunk lands in a smaller bucket, revealing compressibility | storage, plus anyone who can make you store chosen content alongside secrets in the same chunk | per chunk, never across files; buckets | compressibility class of each chunk | `compress` off (hardened default) | more space |
| Deduplication | a second write of known content creates no new object | storage observer who can also cause writes (shared folder) | identity-scoped keyed fingerprints; no cross-identity sharing; byte comparison | equality/existence of chunks within one identity | `dedup` off (hardened default) | more space |
| Sparse files | few objects for a large logical file | storage | logical sizes are inside the encryption | allocation pattern | none (holes are never written) | – |
| Root publication | two objects are rewritten in place at every commit | storage over time | locators look like other names; fixed size | which objects are roots of an active identity, commit frequency | none; documented | – |
| Snapshots, versions | retained objects are not removed | storage over time | everything encrypted | growth without matching deletions | retention policies | – |
| Journals and intent | none written separately; intent lives in the root | – | – | – | – | – |
| Index updates | new page objects per commit (path to the changed leaves) | storage over time | pages padded | rough size of each change | – | – |
| Garbage collection | a batch of deletions | storage over time | runs only when asked or scheduled | amount and timing of reclamation | `vault gc` is explicit | – |
| Backups | identity backups contain only one identity's objects | whoever holds the backup | opaque mode copies everything | which subset was selected (size, count) | choose opaque mode | larger backups |
| Upgrade | `legacy/` exists; a v3 namespace grows as identities import | storage | the legacy layer is kept whole, including foreign data and filler | that the vault was upgraded; when each import happened | – | legacy space is kept |
| Key records, roots | constant-size objects that never change (key) or change at each commit (roots) | storage | filler of the same sizes at `init` | an identity that never writes leaves no key record: an observer who sees one appear learns a new identity started writing | write with every identity early | – |
| Quotas, statistics | nothing on disk; computed in memory | one passphrase | identity-scoped figures only | free space on the host reveals total use, including other identities | – | – |

## One passphrase

Someone with one passphrase sees that identity's files and can compute
which objects are its own (ownership tags). Everything else (other
identities, filler, legacy data) is unexplained bytes. As in VAULT 2,
unexplained storage is a hint that something else may be there; filler
makes "something else" plausible but not certain. VAULT 3 does not change
that, and does not claim perfect deniability.

## Historical copies

An observer with copies from different times can tell which objects are
new, which were deleted and which root slots changed. With several
identities active at different times, the alternation of root rewrites is
visible. Compared with VAULT 2 (where every save rewrote whole files), a
small change now rewrites few objects: the observer learns the size of the
change more precisely.

## Not provided

Cover traffic (writing filler continuously) is not implemented: it costs
space and wear, and would need explicit configuration and measurement.
