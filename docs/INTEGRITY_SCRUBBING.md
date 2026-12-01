# Integrity scrubbing

`vault scrub` (and `vault verify` on VAULT 3) reads and authenticates
everything this key references:

- every metadata page (live tree, chunk-map trees, snapshots), decoded
  with the same bounded parser as normal reads;
- unless `--metadata`, every chunk of every live file, version, bin item
  and snapshot, each once, decompressed and size-checked.

Problems are classified **Missing** (object absent), **Corrupt**
(authentication or decoding failed) or **Unreadable** (I/O error), with
every file path that needs the object. Exit status 1 if any.

Options: `--rate SIZE` (bytes per second), `--budget SIZE` with `--resume`
(incremental: stop after SIZE, record where in the tree, continue next
time), `--json`. Cancelling (Ctrl-C) loses nothing; with `--resume` the
cursor is kept. Pause/resume in the desktop is the same cursor.

Scrubbing does not repair. For damage: `vault recover` saves what remains;
`vault backup restore` brings back a verified copy.
