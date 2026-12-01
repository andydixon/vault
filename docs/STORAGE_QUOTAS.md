# Storage quotas

Per key, in the key's root (`vault settings set quota.logical SIZE`,
`quota.physical SIZE`, `quota.warn PERCENT`; 0 = none).

- **Logical**: total size of live files. A write or truncate that would
  exceed it fails with "the logical quota is full" (ENOSPC in a mount).
- **Physical**: bytes of objects this key has written and not collected
  (an estimate kept at each commit and reduced by `vault gc`; `vault
  storage` measures exactly).
- **Warning**: after each CLI commit, when either is at or above the
  percentage, a warning is printed.

Never does reaching a quota delete anything: versions, the bin and
snapshots are only reduced by their own policies, by `vault gc` and by
explicit commands. Snapshot, version and bin limits are those policies
(`history.*`, `trash.days`); they are not counted in the logical quota.

Not provided: quotas shared between keys (each key cannot see the
others).
