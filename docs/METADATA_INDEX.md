# Metadata index (VAULT 3)

Each key's metadata is one copy-on-write B+tree (`src/v3/tree.rs`) whose
nodes are encrypted pages (class 2). Keys sort bytewise; values are small
JSON documents or big-endian integers (VAULT3_FORMAT.md, section 8):

| Prefix | Entry |
|---|---|
| `i` + ino | inode: kind, mode, times, size, parent and name, chunk map |
| `d` + parent + name | directory entry → ino (authoritative for paths) |
| `h` + ino + seq | a version of a file |
| `t` + seq | a recycle-bin item |
| `s` + seq | a snapshot (generation and tree root) |
| `f` + fingerprint | deduplication index → chunk |
| `m` | upgrade import state |
| `x` | where an incremental scrub stopped |

A file's chunk map is inline in its inode up to 32 chunks, then its own
B+tree (index → chunk), so a 4 KiB write to a huge file changes one leaf.

## Copy-on-write

A change loads the path from the root to the leaf into memory and edits it
there. `flush` writes changed nodes bottom-up as new pages; pages already
written are never modified. An older root (the previous slot, a snapshot)
still describes its whole tree, which is what makes snapshots free.

## Inode numbers

Allocated from `next_ino` in the root, never reused, stable across
renames, remounts and snapshots; the mount uses them directly.

## Limits and checks

Keys at most 1024 bytes, values 16 KiB, pages 60 KiB, depth 16. Reading a
page checks its length, kind, level (each child exactly one below its
parent, leaves at 0), sorted unique keys and that nothing trails the
entries. Walks have depth bounds, so a malicious tree cannot loop: a page
reached twice on one path would need a level to repeat.

## Who can see what

| Observer | Sees |
|---|---|
| storage host | object count and bucket sizes, which change at each commit |
| another key's holder | the same; cannot tell this key's pages from filler |
| this key's holder | everything in this key's tree |

Splitting and merging: leaves split at half their encoded size; a branch
whose child becomes empty drops it; an empty tree or a one-child root
shrinks. Underfull nodes are not rebalanced (space, not correctness).
