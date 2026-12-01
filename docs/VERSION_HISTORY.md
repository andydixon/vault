# Version history

When a file that exists in the last commit is first changed in a
transaction (written, truncated, replaced by a restore), its previous
inode — size, times, mode and chunk map — is kept as a version (`h`
entry). Versions share chunks with each other and the live file; only
changed chunks cost space.

```
vault history PATH                  list: number, time, size, why, pinned
vault history show PATH N [-o FILE] details, or export the content
vault history restore PATH N        the current content becomes a version
vault history copy PATH N NEWPATH   restore as a new file
vault history pin|unpin PATH N [--label TEXT]
vault history remove PATH N
```

Policy (`vault settings set …`):

| Setting | Default | Meaning |
|---|---|---|
| `history.keep` | 10 | latest N unpinned versions per file; 0 turns history off |
| `history.days` | 0 | older versions may be removed by `vault gc` (0: no age limit) |
| `history.budget` | 0 | total size of versions; `vault gc` removes the oldest beyond it |
| `history.coalesce` | 300 | seconds: changes within this time of the last version add none |

Pinned versions are never removed by a policy. Removing versions does not
free space until `vault gc`. Versions of a removed file go with it when it
is removed permanently (not when it goes to the recycle bin).
