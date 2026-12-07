# Lifeboat

Recovery for damaged VAULT 3 vaults: `vault recover`, or the separate
`vault-lifeboat` program (the same code, small, built with
`./build.sh --lifeboat`), useful when the main program will not start or
is a different version.

```
vault recover --scan                   classify, change nothing
vault recover --dry-run                plan, list partial files
vault recover -o OUT                   save into a new VAULT 3 vault (same key)
vault recover -o OUT --plain           save as ordinary files in OUT
```

The source is opened read-only (objects are never written; a shared lock
is taken where possible, none on read-only media). The key record must be
readable (either of its two copies); without it nothing can be decrypted.

**Scan** reads every object and classifies it: not this key's (other keys,
filler), root, page, chunk, or damaged (this key's tag, fails
authentication). It reports the newest *intact* generation (tree and
every chunk present) and the newest with complete metadata.

**Recovery** uses, in order: the newest intact root; the newest root
whose metadata is complete (files with missing chunks are partial); or,
with no usable root, a namespace rebuilt from every readable leaf page,
taking for each inode the copy from the page with the highest generation
(files whose parent is lost go under `lost+found/<ino>`).

Partial files keep their size; missing ranges read as zeros and are listed
("missing OFFSET+LENGTH") in the output and in `LIFEBOAT-REPORT.txt` in
the new vault. Output is encrypted (a new VAULT 3 vault for the same key)
unless `--plain`, which writes plaintext — on a disk you trust. Plain
output is confined to OUT as `get -r` is: every name must be a plain path
component and no symlink below OUT is followed.

Tests: `src/v3/lifeboat.rs` (intact, lost chunk, both roots lost),
`tests/cli.rs` (the separate program).
