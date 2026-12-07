# Privacy and host artefacts

What using vault leaves on the computer outside the vault directory.
Vault itself writes plaintext file contents to disk in two cases only:
files you extract with `get`, and the staging file of a download (below).
It never writes plaintext names. The rest of this page is what it, the
operating system and other programs do leave.

## Written by vault

| Artefact | Where | Contains | Avoid |
|---|---|---|---|
| Key file | `$VAULT_KEY` (`~/.vault/key`) | Argon2id-wrapped key slots | keep it off the storage host |
| Activity log | `$XDG_STATE_HOME/vault/activity.log` (`~/.local/state/…`), 0600, at most 256 KiB | times mounts started and ended, profile, why they ended, unavailable protections, watchdog actions; never names, paths, keys or anything identity-specific | off by default under hardened and maximum; `--log=false` |
| Device registry | `$XDG_CONFIG_HOME/vault/devices.json`, 0600 | names you gave devices and their USB identifiers | `vault devices remove` |
| Runtime sockets | `$XDG_RUNTIME_DIR/vault-UID/` (RAM on most systems) | sockets named by a hash of the mount point | removed on lock |
| Download staging file | the temp directory (`$TMPDIR`), 0600; unlinked as soon as it is created on Unix, removed on every normal path elsewhere | the plaintext of one `vault add URL` or `vault mirror` download while it is being stored (its size must be known first) | point `TMPDIR` at a RAM disk; download inside a mount instead |
| Support bundle | only where you save it, after showing it to you | versions, platform, checks, recent activity log | do not create one |

## Visible to other local users while mounted

- **The mount table** (`/proc/mounts`, `mount`, `findmnt`): the mount
  point path and filesystem type `fuse.vault`. Choose a mount point whose
  name says nothing.
- **Process list** (`ps`): the worker's command line holds the vault
  directory, the mount point, the socket path and the session options
  (never a key). The watchdog's holds its worker's PID, the socket and the
  mount point.

## Left by the system and other programs

- **Thumbnails** (`~/.cache/thumbnails`), **search indexes** (Tracker,
  Baloo), **recently used lists** (`recently-used.xbel`), **editor
  swap, undo and backup files** kept outside the file's folder, **shell
  history** of commands naming files, **clipboard managers**: all can copy
  names or contents out of the mount. Exclude the mount point from
  indexers and thumbnailers, and configure editors to keep swap files
  beside the file or not at all.
- **Swap and hibernation**: unlocked memory of any program, including
  applications reading the mount, may be written to disk. `vault doctor`
  reports both. Use encrypted swap and full-disk encryption.
- **System logs**: the kernel and `fusermount3` may log mount and unmount
  events with the mount point.
- **`$VAULT_PASSPHRASE`** is visible in the environment of the process and
  its children for their lifetime; prefer the prompt or the agent.

## Forensic mounts

`vault mount --forensic` reads without writing anything to the vault
directory (no lock file, no access times), for examining a copy. The host
artefacts above still apply.
