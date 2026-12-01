# Snapshots

A snapshot records a committed tree root under a name (`s` entries in the
tree). Because pages are never changed after writing, the snapshot sees
exactly the state at its commit, for no extra space until files change.

```
vault snapshot create NAME [--label TEXT]
vault snapshot list
vault snapshot show NAME            files and directories in it
vault snapshot diff A [B]           + added, - removed, M modified (B: now)
vault snapshot restore NAME [PATH] [-o DIR]
vault snapshot delete NAME          vault gc then reclaims what only it held
```

**Restore** is a new transaction, never a rewind: it first takes a
protective snapshot (`before-restore-<time>`), then writes the chosen
files (one file, a directory, or everything) back. Live files in the way
go to the recycle bin; files the snapshot lacks are left alone; with `-o
DIR` the restored tree goes under DIR instead. No data is copied: restored
files share the snapshot's chunks.

**Read-only access**: `Vault::open_view` opens any root read-only (used
by Lifeboat). A `vault snapshot mount` command is not implemented; use
`snapshot show`, `snapshot restore -o DIR` or `vault get` after a restore.

**Retention**: snapshots are kept until deleted; nothing removes them
automatically. Their space appears under "snapshots only" in `vault
storage`.

Tests: `src/v3/ops/tests.rs` (`snapshots_diff_and_restore`), `tests/cli.rs`
(`v3_files_directories_history_bin_and_snapshots`).
