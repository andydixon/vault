# Backup format

```
DEST/.vault-backup             VAULT BACKUP 1\n
DEST/blobs/ab/<sha256>         one copy of each distinct file content
DEST/generations/<n>.json      manifest: {v, generation, mode, created,
                               source (marker text), entries: [{path,
                               size, sha256}]}
DEST/verified                  generations that passed verification
DEST/.lock                     empty; locked exclusively by create and
                               prune (as a vault's lock file)
```

Blobs are the vault's files exactly as stored (ciphertext, filler,
markers). Manifests list relative paths; readers reject absolute paths,
`..`, empty components and malformed hashes. A manifest is written (to a
temporary file, synced, renamed without replacing) only after every blob
it names is durable, so a generation either exists completely or not at
all, and is never overwritten. `create` and `prune` hold `.lock` for the
whole run, so two backups cannot choose the same generation and a prune
cannot remove blobs a running backup is about to name. A blob already
present is reused if its size matches; its content is checked by `verify`.

Modes: `opaque` (every file of the vault directory, either format) and
`identity` (VAULT 3: the marker plus the objects one key's committed state
references). An identity backup restores to a vault that only that key
can use; it reveals to the backup's holder which objects belong together.
