# Hardware tethering

A mount can depend on a device: remove it (or, for a security key, fail a
check) and the mount locks at once.

```sh
vault devices list                       # what is attached now
vault devices register mykey 3-2         # a USB device, by port or id (presence only)
vault devices register token --fido      # a FIDO2 security key (one touch; Linux)
vault mount ~/Private --require-device token --verify-every 30s
vault devices remove mykey
```

## Presence only: any USB device

A device is identified by vendor ID, product ID and serial number
(`usb:VVVV:PPPP:SERIAL`). Devices without a serial number cannot be
enrolled, because two of a kind cannot be told apart. Anyone can build a
device that reports the same numbers, so this is a convenience against
walking away, **not authentication**.

How removal is noticed:

| Platform | Source | Tested |
|---|---|---|
| Linux | kernel uevents (`NETLINK_KOBJECT_UEVENT`), confirmed against `/sys/bus/usb/devices`, re-read at least once a second; a deauthorised device (`authorized` = 0) counts as removed | yes (see below) |
| macOS | IOKit registry (`IOUSBHostDevice`, else `IOUSBDevice`), read twice a second | no: type-checked only |
| Windows | SetupAPI (`USB\VID_…&PID_…\SERIAL` instance IDs), read twice a second | no: type-checked only |
| FreeBSD | – | not implemented: `--require-device` is refused |

Outside Linux the device list is polled rather than notified (IOKit and
Configuration Manager notifications need a run loop or window the worker
does not otherwise have); failing to read the list counts as removal. If
the device is absent when mounting, the mount is refused. Reinsertion never
unlocks anything.

## Authenticated: a FIDO2 security key (Linux)

`vault devices register NAME --fido` asks the one attached FIDO2 key
(found by its HID report descriptor under `/dev/hidraw*`) to make a new,
non-resident ES256 credential for the relying party `vault.tether`. This
needs one touch. The registry keeps the credential ID and the public key;
neither is secret, and the private key never leaves the security key.

A mount requiring it (`--require-device NAME`):

1. finds the key holding the credential with a silent assertion
   (`up: false`), so no other key is asked for a touch, and so that a key
   which insists on a touch for every assertion is refused here rather than
   treated as continuously present;
2. asks for one touch (an assertion with user presence, 30 s to answer);
3. every `--verify-every` (default 60 s standard, 15 s hardened and
   maximum) asks for a silent assertion over a fresh challenge and must
   get an answer within `--verify-deadline` (default 5 s).

Each challenge is SHA-256 over a fixed label, a hash of the vault and
mount point, and 32 fresh random bytes, so no answer can be replayed. The
signature is verified against the enrolled public key over the
authenticator data and the challenge; the relying party hash must match;
the user-presence flag must be set where a touch was asked for; a non-zero
signature counter must increase (a counter that stalls or goes back
suggests a cloned key). Any failure, a timeout or the key disappearing
revokes the session (`required device removed`).

Not supported: keys with a PIN set that refuse to make a credential
without it (the error says so); resident credentials; attestation checking
(enrolment trusts the key in front of the user); YubiKey OTP
challenge-response and PIV (`vault doctor` reports them unsupported);
macOS and Windows (their HID access is not implemented).

Hardware-bound key unlocking (FIDO2 `hmac-secret` wrapping the vault key)
is a different feature: it would change the key file format, which is
frozen and shared with the Go version, and needs its own design and
review. It is not implemented.

## Tested

- Unit tests over a fake sysfs tree (`src/sentinel/usb.rs`) and Windows
  instance IDs (`src/platform/usbdev.rs`).
- FIDO2: CBOR encoding and bounds, and enrolment and assertion
  verification against a software authenticator's answers
  (`src/sentinel/fido.rs`). Never run against a physical security key.
- On a real kernel (QEMU USB tablet): deauthorising the device through
  `/sys/bus/usb/devices/1-1/authorized` locked the mount in 33 ms and
  logged `required device removed`. This simulates removal; a physical
  unplug has not been tested.

The registry is `$XDG_CONFIG_HOME/vault/devices.json` (0600 in a 0700
directory, under the home directory on every platform): device names, identifiers and public keys, never secrets.
