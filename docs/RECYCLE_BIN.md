# Recycle bin

On VAULT 3, removing a file (`vault rm`, or unlink in a mount) moves it to
the recycle bin unless the bin is off or `--permanent` is given; `vault
rm` says which happened ("moved to the recycle bin" or "removed"), so the
change from VAULT 2's behaviour is never silent. A file replaced by a
rename also goes there.

```
vault trash [list]                number, time removed, size, old path
vault trash restore N [PATH]      back to its old path, or to PATH
vault trash remove N...           for good
vault trash empty [-f]            asks first unless -f
```

Settings: `trash` (on/off, default on), `trash.days` (default 30; `vault gc`
removes older items; 0 keeps them until emptied). Items keep their inode
(and history); restoring brings both back. Space is reclaimed only by
`vault gc` after items are removed.

Directories are not kept in the bin: `rm -r` moves each file and removes
the (then empty) directories.
