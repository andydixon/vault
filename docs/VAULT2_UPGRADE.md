# Upgrading from VAULT 2

`vault upgrade` never changes the VAULT 2 vault. It builds a new VAULT 3
vault next to it.

```
vault upgrade --dry-run -o DEST     what would be copied and imported, space
vault upgrade --to 3 -o DEST        copy and verify the legacy layer, import this key
vault upgrade --resume -o DEST      continue, or import another key (decoy)
vault upgrade --status -o DEST      progress for this key; legacy copy intact?
vault upgrade --verify -o DEST      compare every imported file with the original
vault upgrade --activate -o DEST    only after --verify passes
vault upgrade --cancel -o DEST      remove what this key imported
vault upgrade --to 2 -o OUT         VAULT 3 → a new VAULT 2 vault (the way back)
```

1. **Legacy copy.** Every file of the VAULT 2 directory — both keys'
   records and objects, filler, the marker — is copied byte for byte into
   `DEST/legacy/`, each checked by SHA-256 against the source;
   `DEST/legacy.manifest` (hash, size, path per file) is written last.
   This keeps every key's data, including keys that have not been
   upgraded yet and data no key here can read. A second run re-checks
   and copies only what differs.
2. **Import, per key.** With one passphrase, that key's files are read
   from the legacy copy and written into its VAULT 3 tree in batches; each
   batch commits together with the key's encrypted import state (which
   names are done), so an interruption resumes exactly. Writes by that
   key are refused until its import finishes. Names VAULT 3 cannot hold at
   their own path (VAULT 2 allows a file `a` and a file `a/b`) get a
   suffix and are listed in the state; so are names with a component over
   255 bytes, which is cut and ends in a hash of the whole component.
3. **Verify**: plaintext SHA-256 of every imported file against the
   legacy original.
4. **Activate**: recorded per key; then point `VAULT_DIR` at DEST.

The decoy key upgrades separately, whenever its holder runs `--resume`
with its passphrase. Until then its data exists only in `legacy/`
(indistinguishable from the rest). `vault ls` on DEST with a key that has
not imported says so.

Rollback: the VAULT 2 vault is untouched — keep using it. Or `--to 2`
writes a VAULT 3 key's files into a fresh VAULT 2 vault (no history,
snapshots or empty directories: VAULT 2 has no form for them).

Old executables refuse DEST (its marker is not `VAULT 2`), including the
Go version (tested).
