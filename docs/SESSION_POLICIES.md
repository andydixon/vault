# Session policies

`vault mount --profile NAME` picks a template; every flag after it
overrides one setting.

| Setting | standard | hardened | maximum | Flag |
|---|---|---|---|---|
| Countdown | 1 h | 1 h | 15 min | `--for`, `--no-expiry` |
| Idle timeout | none | 15 min | 5 min | `--idle-timeout` |
| Idle source | filesystem | filesystem | filesystem | `--idle-source filesystem\|system\|desktop` |
| Maximum life | none | none | none | `--max-life` |
| Lock on sleep | yes | yes | yes | `--lock-on-sleep=false` |
| Lock on screen lock, switch | if available | required | required | `--lock-on-screen-lock=true\|false` |
| Extension | one click | passphrase | passphrase | `--extend click\|passphrase\|never` |
| Read cache (4 MiB objects) | 8 | 2 | 1 | `--cache N` |
| Changed objects in memory | 8 | 2 | 1 | – |
| Plaintext buffers locked | if the limit allows | if the limit allows | required | – |
| Required device | – | – | required | `--require-device NAME` |
| Activity log | on | off | off | `--log=true\|false` |

The specification proposed eight hours for the standard countdown; vault
keeps one hour, the default `vault mount` already had, so upgrading never
lengthens anyone's exposure.

## Notes

- **Idle sources.** `filesystem`: any request to the mount counts as use
  (programs that poll the mount keep it alive). `system`: logind's idle
  hint, which the desktop sets after its own idle delay. `desktop`: only
  Vault Desktop's `touch` requests.
- **Extension rules.** `click`: any process of the user may extend.
  `passphrase`: the passphrase itself is asked for every time (an unlocked
  agent is not enough) and proven to the worker by a challenge-response
  (`IPC.md`). `never`: the countdown is fixed. `--max-life` caps every
  extension.
- **Maximum** needs about 12.3 MiB of locked memory (three 4 MiB slots
  with guard pages, plus keys). With the common 8 MiB `ulimit -l` it is
  refused, with the limit named; raise `LimitMEMLOCK` or `ulimit -l`.
- **Forensic** (`--forensic`) is read-only and writes nothing to the vault
  directory, not even the lock file or access times.
