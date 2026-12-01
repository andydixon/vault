# Backup and restore

```
vault backup create DEST [--identity] [--dry-run]
vault backup list DEST
vault backup verify DEST [GEN]
vault backup restore DEST GEN OUT
vault backup prune DEST --keep N [--dry-run]
```

- **No key needed** for opaque backups (VAULT 2 or 3): the vault is
  copied as ciphertext under a shared lock. `--identity` (VAULT 3) unlocks
  the key to choose that key's objects.
- **Incremental**: a blob already in DEST is not copied again; an object
  that did not change costs nothing in a new generation.
- **Resumable**: an interrupted run leaves only complete blobs; the next
  run reuses them.
- **Verify** re-hashes every blob of a generation and records success.
- **Restore** only into a new or empty directory; each file is checked
  against its hash as written; shard directories and mtimes are restored
  to the vault's conventions. Restoring never touches the source vault.
- **Prune** keeps the newest N generations (at least one) and always the
  newest verified one, then removes blobs no remaining generation names. A
  manifest that cannot be read stops pruning (its blobs are unknown).

Encryption of backups: the content is the vault's own ciphertext, so a
backup is as protected as the vault, with the same metadata visible
(object sizes, counts). Backups to untrusted storage leak what the vault
directory leaks, plus the generation times.

Tests: `src/backup.rs` and `tests/cli.rs` (`v3_upgrade_backup_and_recover`).
