# Control protocol (IPC v1)

Each mount worker listens on a Unix stream socket,
`$XDG_RUNTIME_DIR/vault-UID/mount-HASH` (falling back to a 0700 directory
under the temporary directory), where `HASH` is derived from the
canonical mount point. The socket is 0600 in a 0700 directory, and every
connection's peer credentials (`SO_PEERCRED` on Linux, `getpeereid` on
macOS and FreeBSD) must match the worker's user, or the connection is
closed without a reply.

On Windows (unverified) the endpoint is the named pipe
`\\.\pipe\vault-USER-mount-HASH`, `USER` being a hash of the user's SID.
Its security descriptor has one entry, full access for that SID; remote
clients are rejected; the worker creates it as the first instance (so a
pipe of that name made by anyone else makes the mount fail) and always
keeps a spare instance, so the name is never free for another process to
take. Pipes have no read deadline: a client waits for the reply on a
thread it abandons after the deadline, and the worker cancels a request
that has not arrived in time (`CancelIoEx` from a timer thread). A reply
fits the pipe's 32 KiB output buffer, and waiting for the client to read it
before disconnecting happens on a thread of its own, so a client that
never reads its reply holds up only that thread, not the worker's loop.

Every connection is read on its own thread (with the deadline), and only
a complete request reaches the worker's loop, so a slow client cannot
hold up enforcement.

## Framing

One request per connection: a single line of at most 512 bytes, ending
in `\n`, starting with the protocol version `v1 `. One reply line: `ok`
with an optional payload, or `error MESSAGE`. A client reads up to 16 KiB
of reply: `status` carries the mount point, which may be a long path. A request without the
version prefix is answered `error unsupported protocol version`. Reads and
writes time out after a few seconds.

## Requests

| Request | Reply | Effect |
|---|---|---|
| `v1 ping` | `ok pong` | liveness (the watchdog) |
| `v1 status` | `ok` + tab-separated `key=value` fields | see below |
| `v1 touch` | `ok` | counts as use when the idle source is `desktop` |
| `v1 challenge` | `ok NONCE` (32 hex digits) | a fresh nonce for one `extend`, valid 60 s, single use |
| `v1 extend SECS` | `ok LEFT` | adds time if the rule is `click` |
| `v1 extend SECS PROOF` | `ok LEFT` | adds time after proof of the passphrase |
| `v1 lock` | `ok` or `error ...` | graceful lock: refused while files are open |
| `v1 emergency` | `ok` | revokes before replying, then ends |

Status fields: `mnt` (escaped: `\\`, `\t`, `\n`), `left` and `idle`
(seconds or `-`), `sleep`, `rw`, `forensic` (0/1), `profile`, `phase`
(`mounted`, `locking`, `revoked`), `extend` (`click`, `passphrase`,
`never`) and one `p.NAME=STATUS` per protection. Unknown fields must be
ignored by clients; a field may be added without a version change, any
other change needs `v2`.

## Re-authentication

Under the `passphrase` rule the client unlocks the key file with the
passphrase (never from the agent) and proves it without sending anything
secret:

```
K     = HKDF-SHA256(ikm = identity seed, info = "vault mount re-authentication v1")
PROOF = hex(HMAC-SHA256(K, "extend" || 0x00 || NONCE || 0x00 || SECS as u64 big-endian))
```

The worker derives `K` once, keeps it in locked memory, compares in
constant time, and accepts each nonce once. A proof binds the identity
(the decoy's key gives another `K`), the nonce and the duration.

## Clients

`vault mounts`, `status`, `extend`, `unmount`, `lock --all`, the watchdog
and Vault Desktop. `src/mount.rs` (`control`, `extend`, `Status::parse`)
is the reference client.

On macOS, the worker continues to answer `ping` and `status` while a
normal lock detaches and saves. During that interval, `status` reports
`phase=locking`. The lock reply has a longer deadline so it can cover
the worker's 20-second grace period. A successful reply means macOS
detached the volume and the vault's storage lock was released.
